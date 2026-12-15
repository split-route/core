package core

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/split-route/core/config"
)

// The system's resolver (config.ResolverSystem) asks the DNS servers set on the physical interface itself, each from a socket bound to
// that interface, and the system resolver (sing-box's "local") last.
//
// Not "local" alone: on macOS it hands the question to mDNSResponder, which is not root, so the kill switch's pf rules drop its
// packets and the lookup hangs until the engine gives up. The engine's own sockets are root's and pass.

// SystemResolvers returns the DNS servers set on the network interface named iface (the physical one, in the order the system asks
// them), or nil when the platform can't say. It is the platform's to provide: the root package imports no platform code, so
// cmd/splitrouted sets it before an engine starts. Without it the system's resolver is "local" alone.
var SystemResolvers func(iface string) []netip.Addr

// systemServersTTL is how long the list of servers is kept: it follows a change of network within a few seconds, and a lookup never
// runs the platform's command.
const systemServersTTL = 5 * time.Second

// maxSystemServers is how many of the interface's servers are asked.
const maxSystemServers = 4

type systemOptions struct{}

func newSystemDNS(ctx context.Context, logger log.ContextLogger, tag string, _ systemOptions) (adapter.DNSTransport, error) {
	return &systemDNS{
		TransportAdapter: boxDNS.NewTransportAdapter(config.SystemDNSType, tag, []string{"local"}),
		ctx:              ctx, logger: logger, byAddr: map[netip.Addr]adapter.DNSTransport{},
	}, nil
}

// systemDNS is the system's resolver: the interface's servers in turn (exchangeChainWith), then "local".
type systemDNS struct {
	boxDNS.TransportAdapter
	ctx    context.Context
	logger log.ContextLogger

	mu      sync.Mutex
	scope   *adapter.Scope // what the per-server transports register to be closed with
	stage   int            // the stages the engine has taken this transport through; -1 before the first
	started bool
	byAddr  map[netip.Addr]adapter.DNSTransport
	addrs   []netip.Addr
	at      time.Time
}

func (s *systemDNS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scope == nil {
		s.scope = adapter.NewScope(s.ctx, s.logger)
	}
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.scope.Close()
		})
	}
	for _, t := range s.byAddr {
		if err := t.Start(stage, s.scope); err != nil {
			return err
		}
	}
	s.stage, s.started = int(stage), true
	return nil
}

func (s *systemDNS) Reset() {
	s.mu.Lock()
	ts := make([]adapter.DNSTransport, 0, len(s.byAddr))
	for _, t := range s.byAddr {
		ts = append(ts, t)
	}
	s.at = time.Time{} // the network changed: read the servers again
	s.mu.Unlock()
	for _, t := range ts {
		t.Reset()
	}
	if l := s.local(); l != nil {
		l.Reset()
	}
}

func (s *systemDNS) local() adapter.DNSTransport {
	if m := service.FromContext[adapter.DNSTransportManager](s.ctx); m != nil {
		if t, ok := m.Transport("local"); ok {
			return t
		}
	}
	return nil
}

// servers are the interface's servers that are worth asking (askable), read again every systemServersTTL.
func (s *systemDNS) servers() []netip.Addr {
	if SystemResolvers == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsZero() && time.Since(s.at) < systemServersTTL {
		return s.addrs
	}
	s.at = time.Now()
	s.addrs = s.addrs[:0:0]
	nm := service.FromContext[adapter.NetworkManager](s.ctx)
	if nm == nil || nm.InterfaceMonitor() == nil {
		return nil
	}
	def := nm.InterfaceMonitor().DefaultInterface()
	if def == nil {
		return nil
	}
	s.addrs = askable(SystemResolvers(def.Name))
	return s.addrs
}

// askable keeps the servers worth asking, at most maxSystemServers: not an address of the tun (the system resolver is pointed at it
// while the VPN is up, and asking it would send the question back to the engine), loopback, unspecified or multicast.
func askable(in []netip.Addr) []netip.Addr {
	tun := netip.MustParsePrefix(config.TunAddress).Masked()
	var out []netip.Addr
	for _, a := range in {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || tun.Contains(a) || slices.Contains(out, a) || len(out) == maxSystemServers {
			continue
		}
		out = append(out, a)
	}
	return out
}

// member is the transport for one server, built the first time it is asked and taken through the stages the engine has done.
func (s *systemDNS) member(a netip.Addr) (adapter.DNSTransport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.byAddr[a]; ok {
		return t, nil
	}
	if !s.started {
		return nil, errors.New("dns: the system resolver is not started")
	}
	reg := service.FromContext[adapter.DNSTransportRegistry](s.ctx)
	opts, ok := reg.CreateOptions("udp")
	if !ok {
		return nil, errors.New("dns: no udp resolver type")
	}
	raw, _ := stdjson.Marshal(map[string]any{"server": a.String()})
	if err := json.UnmarshalContext(s.ctx, raw, opts); err != nil {
		return nil, err
	}
	t, err := reg.CreateDNSTransport(s.ctx, s.logger, s.Tag(), "udp", opts)
	if err != nil {
		return nil, err
	}
	for st := adapter.StartStateInitialize; int(st) <= s.stage; st++ {
		if err := t.Start(st, s.scope); err != nil {
			return nil, err
		}
	}
	s.byAddr[a] = t
	return t, nil
}

func (s *systemDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	var ex []func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)
	for _, a := range s.servers() {
		if t, err := s.member(a); err == nil {
			ex = append(ex, t.Exchange)
		}
	}
	if l := s.local(); l != nil {
		ex = append(ex, l.Exchange)
	}
	if len(ex) == 0 {
		return nil, errors.New("dns: no system resolver")
	}
	return exchangeChainWith(ctx, m, ex, chainStagger, nil, answered) // the interface's servers change, so an index can't be kept
}

func (s *systemDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, cb func(*mDNS.Msg, error)) {
	go func() { cb(s.Exchange(ctx, m)) }()
}
