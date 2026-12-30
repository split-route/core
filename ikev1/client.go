// Package ikev1 is a client of the old Cisco-style IPsec VPNs: IKEv1 (RFC 2409) in Main or Aggressive Mode with a pre-shared key or an RSA
// certificate, a user name and password (XAUTH), an address from the server (Mode Config), and ESP inside UDP (RFC 3947 and 3948). All of
// it runs in the process: no raw socket, no system IPsec.
//
// IKEv1 is deprecated (RFC 9395). In Aggressive Mode the server's answer lets anyone who asks for it guess the pre-shared key offline, and a
// key that a group of people share lets each of them pose as the server and read the others' passwords. It is here for servers that have
// nothing better. Hybrid authentication, ESP without NAT traversal, L2TP and IPv6 inside the tunnel are not supported.
package ikev1

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Options are a client's settings.
type Options struct {
	Server            string // a name or an address
	Port, NATPort     uint16 // 0: 500 and 4500
	Mode              string // "main", "aggressive", or "" for the one the sign-in calls for
	Group             string // the group's name, which goes with its key
	LocalID, RemoteID string
	PreSharedKey      string
	ClientCertificate string // PEM, followed by the ones it is signed by
	ClientKey         string // PEM
	Certificate       string // PEM: the authorities to trust in place of RootCAs
	RootCAs           *x509.CertPool
	XAuth             bool
	Username          string
	Password          string
	IKEProposals      []string
	ESPProposals      []string
	WeakCrypto        bool // allow 3DES, MD5 and 1024-bit groups
	MTU               int
	DPDInterval       time.Duration
	IKELifetime       time.Duration
	ChildLifetime     time.Duration

	Dial     func(ctx context.Context, server netip.AddrPort) (net.Conn, error) // UDP
	Lookup   func(ctx context.Context, name string) ([]netip.Addr, error)
	OnConfig func(Config) error // before the tunnel counts as up, and again when a new session changes something
	Deliver  func(packet []byte)
}

// Config is what the server gave.
type Config struct {
	Address netip.Addr
	DNS     []netip.Addr
	Domains []string       // names its resolvers are for
	Routes  []netip.Prefix // the networks behind it; none means everything
	MTU     int
}

// Status is where the client is.
type Status struct {
	Ready       bool
	LastError   error // why the last try ended; the client goes on
	Terminal    error // why the client gave up
	Config      Config
	Cipher      string
	Remote      netip.AddrPort
	Local       netip.AddrPort
	Established time.Time
}

// ErrNotReady: there is no tunnel to put a packet in.
var ErrNotReady = errors.New("the tunnel is not up")

// Client keeps one tunnel up.
type Client struct {
	o      Options
	ike    []proposal
	esp    []proposal
	groups []uint16 // of Aggressive Mode, which offers one at a time; a refused one is taken out
	group  int
	silent int  // how many offers of a group got no answer
	everUp bool // the group is the right one then
	certs  []*x509.Certificate
	rsaKey *rsa.PrivateKey
	roots  *x509.CertPool
	every  time.Duration

	cancel  context.CancelFunc
	done    chan struct{}
	restart chan struct{}
	active  atomic.Pointer[transport]

	mu      sync.Mutex
	status  Status
	updated chan struct{}
}

// Check says why a client can't run with these options, or nil. The sign-in and the functions may be missing.
func Check(o Options) error {
	_, err := newClient(o)
	return err
}

// New makes a client. Start runs it.
func New(o Options) (*Client, error) { return newClient(o) }

func newClient(o Options) (*Client, error) {
	c := &Client{o: o, roots: o.RootCAs, every: time.Second, done: make(chan struct{}), restart: make(chan struct{}, 1), updated: make(chan struct{})}
	if o.Server == "" {
		return nil, errors.New("the server's address is missing")
	}
	def := func(d *time.Duration, v, least time.Duration) error {
		if *d == 0 {
			*d = v
		}
		if *d < least || *d > 30*24*time.Hour {
			return fmt.Errorf("a lifetime or interval of %s is out of range", *d)
		}
		return nil
	}
	if err := errors.Join(def(&c.o.DPDInterval, 30*time.Second, time.Second), def(&c.o.IKELifetime, 24*time.Hour, 5*time.Minute), def(&c.o.ChildLifetime, time.Hour, 2*time.Minute)); err != nil {
		return nil, err
	}
	if c.o.Port == 0 {
		c.o.Port = 500
	}
	if c.o.NATPort == 0 {
		c.o.NATPort = 4500
	}
	if o.MTU != 0 && (o.MTU < 576 || o.MTU > 9000) {
		return nil, errors.New("the MTU must be between 576 and 9000")
	}
	switch o.Mode {
	case "", "main", "aggressive":
	default:
		return nil, fmt.Errorf("the mode %q isn't main or aggressive", o.Mode)
	}
	for _, s := range []string{o.Group, o.LocalID, o.RemoteID, o.PreSharedKey} {
		if len(s) > 1024 {
			return nil, errors.New("a name or key is too long")
		}
	}
	var err error
	if c.ike, err = parseProposals(o.IKEProposals, defaultIKE(o.WeakCrypto), true, o.WeakCrypto); err != nil {
		return nil, fmt.Errorf("IKE proposal %w", err)
	}
	if c.esp, err = parseProposals(o.ESPProposals, defaultESP(o.WeakCrypto), false, o.WeakCrypto); err != nil {
		return nil, fmt.Errorf("ESP proposal %w", err)
	}
	for _, p := range c.esp {
		if p.group.id != c.esp[0].group.id {
			return nil, errors.New("all ESP proposals must have the same group, or none")
		}
	}
	for _, p := range c.ike {
		if !slices.Contains(c.groups, p.group.id) {
			c.groups = append(c.groups, p.group.id)
		}
	}
	certificate := o.ClientCertificate != "" || o.ClientKey != ""
	switch {
	case certificate && o.PreSharedKey != "":
		return nil, errors.New("a pre-shared key and a client certificate can't both be set")
	case certificate:
		if err := c.loadIdentity(); err != nil {
			return nil, err
		}
	case o.PreSharedKey == "":
		return nil, errors.New("it needs a pre-shared key or a client certificate")
	}
	if o.Certificate != "" {
		c.roots = x509.NewCertPool()
		if !c.roots.AppendCertsFromPEM([]byte(o.Certificate)) {
			return nil, errors.New("the server's certificate authority isn't a PEM certificate")
		}
	}
	return c, nil
}

func (c *Client) loadIdentity() error {
	for rest := []byte(c.o.ClientCertificate); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		x, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return errors.New("the client certificate isn't valid")
		}
		c.certs = append(c.certs, x)
	}
	if len(c.certs) == 0 {
		return errors.New("the client certificate isn't PEM")
	}
	b, _ := pem.Decode([]byte(c.o.ClientKey))
	if b == nil {
		return errors.New("the client key isn't PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		key, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	}
	k, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok {
		return errors.New("the client key isn't an unencrypted RSA key")
	}
	if k.N.BitLen() < 1024 {
		return errors.New("the client key is too short")
	}
	if !k.PublicKey.Equal(c.certs[0].PublicKey) {
		return errors.New("the client key is not the certificate's")
	}
	c.rsaKey = k
	return nil
}

// aggressive is whether phase 1 is in Aggressive Mode. A group's name needs it with a shared key: in Main Mode the server must know the key
// before it learns the name.
func (c *Client) aggressive() bool {
	return c.o.Mode == "aggressive" || c.o.Mode == "" && c.o.Group != "" && c.rsaKey == nil
}

func (c *Client) offered() []proposal {
	if !c.aggressive() {
		return c.ike
	}
	var out []proposal
	for _, p := range c.ike {
		if p.group.id == c.groups[c.group] {
			out = append(out, p)
		}
	}
	return out
}

// hurried is whether an offer is given up on early, for the next group's turn: once for each group, and then with all the patience there is.
func (c *Client) hurried() bool {
	return c.aggressive() && !c.everUp && len(c.groups) > 1 && c.silent < len(c.groups)
}

func (c *Client) tick() time.Duration { return c.every }

// Start connects, and keeps connected until Close.
func (c *Client) Start() error {
	if c.o.Dial == nil || c.o.Lookup == nil || c.o.Deliver == nil {
		return errors.New("the client has no way out")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.run(ctx)
	return nil
}

// Close logs out and waits for the end.
func (c *Client) Close() error {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
	return nil
}

// UpdateNetwork starts a new session: IKEv1 can't move one to another network.
func (c *Client) UpdateNetwork() {
	select {
	case c.restart <- struct{}{}:
	default:
	}
}

// Status is the client's state now.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// Updated is closed at the next change of the status.
func (c *Client) Updated() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updated
}

func (c *Client) set(change func(*Status)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(&c.status)
	close(c.updated)
	c.updated = make(chan struct{})
}

// Write sends an IPv4 packet through the tunnel.
func (c *Client) Write(packet []byte) error {
	if len(packet) < minimumIPv4 || packet[0]>>4 != 4 {
		return errors.New("only IPv4 goes through this tunnel")
	}
	t := c.active.Load()
	if t == nil {
		return ErrNotReady
	}
	ch := t.current.Load()
	if ch == nil {
		return ErrNotReady
	}
	b, err := ch.seal(packet)
	if err != nil {
		return err
	}
	return t.natt.write(b)
}

var errRestart = errors.New("the network changed")

func (c *Client) run(ctx context.Context) {
	defer close(c.done)
	wait := time.Second
	for try := 0; ctx.Err() == nil; try++ {
		s, err := c.connect(ctx, try)
		if err == nil {
			wait, c.everUp = time.Second, true
			err = c.keep(ctx, s)
		}
		if ctx.Err() != nil {
			return
		}
		var end terminalError
		switch {
		case errors.As(err, &end):
			c.set(func(st *Status) { *st = Status{Terminal: end.error, LastError: end.error} })
			return
		case errors.Is(err, errNoProposal) && c.aggressive() && len(c.groups) > 1:
			c.groups = slices.Delete(c.groups, c.group, c.group+1)
			c.group %= len(c.groups)
			try-- // the next group, at once and at the same address
			continue
		case errors.Is(err, errIgnored) && !c.everUp && len(c.groups) > 1:
			// A server may drop an offer it doesn't take instead of refusing it.
			c.group = (c.group + 1) % len(c.groups)
			if c.silent++; c.silent%len(c.groups) != 0 {
				c.set(func(st *Status) { *st = Status{LastError: err} })
				try--
				continue
			}
		case (errors.Is(err, errNoProposal) || errors.Is(err, errSilent)) && !c.everUp:
			c.set(func(st *Status) { *st = Status{Terminal: err, LastError: err} })
			return
		}
		c.set(func(st *Status) { *st = Status{LastError: err} })
		if errors.Is(err, errRestart) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-c.restart:
		case <-time.After(wait):
			wait = min(wait*2, 30*time.Second)
		}
	}
}

// keep holds the tunnel up, one session after another, until it breaks. A session that is due for renewal carries the traffic until the
// next one is up.
func (c *Client) keep(ctx context.Context, s *session) error {
	for {
		inner, cancel := context.WithCancelCause(ctx)
		stop := make(chan struct{})
		go func() {
			select {
			case <-c.restart:
				cancel(errRestart)
			case <-stop:
			}
		}()
		err := s.maintain(inner)
		close(stop)
		if cause := context.Cause(inner); errors.Is(cause, errRestart) && ctx.Err() == nil {
			err = errRestart
		}
		cancel(nil)
		if !errors.Is(err, errExpired) {
			c.active.CompareAndSwap(s.t, nil)
			if !errors.Is(err, errClosed) && !errors.Is(err, errDead) {
				s.close()
			}
			s.t.close()
			return err
		}
		next, err := c.connect(ctx, 0)
		s.close()
		s.t.close()
		if err != nil {
			c.active.CompareAndSwap(s.t, nil)
			return err
		}
		s = next
	}
}

// connect opens a session and puts it to use.
func (c *Client) connect(ctx context.Context, try int) (*session, error) {
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(c.o.Server); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = c.o.Lookup(ctx, c.o.Server); err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no address", c.o.Server)
	}
	s := &session{c: c, in: make(chan []byte, 64), ivs: map[uint32][]byte{}, replies: map[[32]byte][]byte{}, pending: map[uint32]*pendingChild{}}
	t, err := newTransport(ctx, c, addrs[try%len(addrs)].Unmap(), s.in)
	if err != nil {
		return nil, err
	}
	s.t = t
	if err := s.establish(ctx); err != nil {
		s.close()
		t.close()
		return nil, err
	}
	s.config.MTU = c.mtu(s)
	if c.o.OnConfig != nil {
		if err := c.o.OnConfig(s.config); err != nil {
			s.close()
			t.close()
			return nil, err
		}
	}
	c.active.Store(t)
	c.set(func(st *Status) {
		*st = Status{Ready: true, Config: s.config, Cipher: s.current.name, Remote: t.natt.remote, Local: t.natt.local(), Established: time.Now()}
	})
	return s, nil
}

func (c *Client) mtu(s *session) int {
	if c.o.MTU != 0 {
		return c.o.MTU
	}
	most := 0
	for _, p := range c.esp {
		most = max(most, espOverhead(p))
	}
	if s.t.remote.Addr().Is6() {
		most += 20
	}
	return min(1400, 1500-most)
}

// ---- the sockets

type socket struct {
	net.Conn
	remote netip.AddrPort
}

func (s *socket) write(b []byte) error {
	_, err := s.Conn.Write(b)
	return err
}

func (s *socket) local() netip.AddrPort {
	if a, ok := s.LocalAddr().(*net.UDPAddr); ok {
		return a.AddrPort()
	}
	return netip.AddrPort{}
}

// transport is a session's two ways to the server: port 500 for its first messages, and 4500 for the rest and for ESP.
type transport struct {
	ctx    context.Context
	c      *Client
	remote netip.AddrPort // port 500
	ike    *socket
	natt   *socket
	in     chan<- []byte

	children atomic.Pointer[map[uint32]*child] // by the SPI of what comes in
	current  atomic.Pointer[child]
	last     atomic.Int64 // when ESP last came in, in Unix nanoseconds

	once   sync.Once
	failed chan struct{}
	reason error
	closed atomic.Bool
}

func newTransport(ctx context.Context, c *Client, server netip.Addr, in chan<- []byte) (*transport, error) {
	t := &transport{ctx: ctx, c: c, remote: netip.AddrPortFrom(server, c.o.Port), in: in, failed: make(chan struct{})}
	conn, err := c.o.Dial(ctx, t.remote)
	if err != nil {
		return nil, err
	}
	t.ike = &socket{conn, t.remote}
	go t.read(t.ike, false)
	return t, nil
}

// float moves the session to port 4500.
func (t *transport) float() error {
	remote := netip.AddrPortFrom(t.remote.Addr(), t.c.o.NATPort)
	conn, err := t.c.o.Dial(t.ctx, remote)
	if err != nil {
		return err
	}
	t.natt = &socket{conn, remote}
	go t.read(t.natt, true)
	return nil
}

func (t *transport) sendIKE(b []byte) error {
	if t.natt != nil {
		return t.natt.write(append(make([]byte, 4, 4+len(b)), b...)) // four zeros where ESP has its SPI
	}
	return t.ike.write(b)
}

func (t *transport) fail(err error) {
	t.once.Do(func() {
		t.reason = err
		close(t.failed)
	})
}

func (t *transport) err() error { return t.reason }

func (t *transport) close() {
	t.closed.Store(true)
	_ = t.ike.Close()
	if t.natt != nil {
		_ = t.natt.Close()
	}
}

func (t *transport) heard() time.Time { return time.Unix(0, t.last.Load()) }

func (t *transport) setChildren(list []*child, current *child) {
	m := make(map[uint32]*child, len(list))
	for _, c := range list {
		m[c.in.spi] = c
	}
	t.children.Store(&m)
	t.current.Store(current)
}

func (t *transport) read(s *socket, natt bool) {
	buf := make([]byte, 65535)
	failures := 0
	for {
		n, err := s.Read(buf)
		if err != nil {
			// A refused port shows up as an error of a connected UDP socket, once per packet: the server may only be starting.
			if failures++; t.closed.Load() || errors.Is(err, net.ErrClosed) || failures > 20 {
				t.fail(err)
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		failures = 0
		b := buf[:n]
		if natt {
			if n < 4 {
				continue // a keepalive
			}
			if spi := [4]byte(b); spi != [4]byte{} {
				t.esp(b)
				continue
			}
			b = b[4:]
		}
		select {
		case t.in <- slices.Clone(b):
		default: // a flood; the server sends again what mattered
		}
	}
}

func (t *transport) esp(b []byte) {
	m := t.children.Load()
	if m == nil || len(b) < espHeader {
		return
	}
	c := (*m)[uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3])]
	if c == nil {
		return
	}
	packet, err := c.open(b)
	if err != nil {
		return
	}
	t.last.Store(time.Now().UnixNano())
	t.c.o.Deliver(packet)
}
