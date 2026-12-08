package supervisor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/openvpn"
	"github.com/split-route/core/supervisor/api"
)

// TCP and ping tests time the tunnel's own server, outside the tunnel: they say whether the server is up and how far it
// is, not how fast the tunnel is. They need no engine. While the engine runs, its tun takes the Mac's traffic, so a plain
// socket would measure the tunnel (or loop back into it): the sockets here are bound to the physical interface instead.

// rememberEndpoints keeps where every tunnel's server is, for the tests above. An address that can't be read is left out.
func (a *Supervisor) rememberEndpoints(ts []api.TunnelSpec) {
	m := make(map[string]config.Endpoint, len(ts))
	for _, t := range ts {
		if ep, err := tunnelEndpoint(t); err == nil {
			m[t.ID] = ep
		}
	}
	a.mu.Lock()
	a.endpoints = m
	a.mu.Unlock()
}

// tunnelEndpoint reads a tunnel's server. An OpenVPN profile is parsed again, as options() does, so the address is the
// one the engine will dial.
func tunnelEndpoint(t api.TunnelSpec) (config.Endpoint, error) {
	if t.Protocol != api.ProtocolOpenVPN {
		return config.TunnelEndpoint(t.Protocol, t.Options)
	}
	p, err := openvpn.Parse([]byte(t.Profile))
	if err != nil {
		return config.Endpoint{}, err
	}
	p.KeyEncrypted = false // only the address is wanted: placeholders stand for the credentials the profile asks for
	ep, err := openvpn.Endpoint(p, "x", "x", "x", "")
	if err != nil {
		return config.Endpoint{}, err
	}
	b, err := json.Marshal(ep)
	if err != nil {
		return config.Endpoint{}, err
	}
	return config.TunnelEndpoint(t.Protocol, b)
}

// probe runs a TCP or ping test on each tunnel, a few at a time.
func (a *Supervisor) probe(ids []string, o api.TestOptions) map[string]api.TestResult {
	return a.probeCtx(context.Background(), ids, o, nil)
}

// probeCtx is probe with each result handed to each as it is ready; see host.testCtx for what a cancelled ctx drops.
func (a *Supervisor) probeCtx(parent context.Context, ids []string, o api.TestOptions, each func(string, api.TestResult)) map[string]api.TestResult {
	timeout := o.Timeout(a.host.testTimeout)
	a.mu.Lock()
	eps := a.endpoints
	a.mu.Unlock()
	up := a.host.engineUp()
	bound := 0
	var boundErr error
	if up {
		bound, boundErr = a.net.PhysicalInterface()
	}
	armed, _ := a.ks.Status()
	out := make(map[string]api.TestResult, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, testParallelism)
	for _, id := range ids {
		ep, ok := eps[id]
		var fail string
		switch {
		case !ok:
			fail = "No address"
		case o.Method == api.TestTCP && ep.UDP:
			fail = "UDP only"
		case o.Method == api.TestICMP && armed:
			fail = "Blocked by the kill switch" // pf passes root's TCP and UDP, not ICMP
		case boundErr != nil:
			fail = "No network"
		}
		if fail != "" {
			mu.Lock()
			out[id] = api.TestResult{Error: fail}
			mu.Unlock()
			if each != nil {
				each(id, out[id])
			}
			continue
		}
		wg.Add(1)
		select {
		case sem <- struct{}{}:
		case <-parent.Done():
			wg.Done()
			continue
		}
		go func() {
			defer func() { <-sem; wg.Done() }()
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			r := probeOne(ctx, a.net, o.Method, ep, bound)
			if parent.Err() != nil {
				return
			}
			mu.Lock()
			out[id] = r
			mu.Unlock()
			if each != nil {
				each(id, r)
			}
		}()
	}
	wg.Wait()
	return out
}

func probeOne(ctx context.Context, n Network, method string, ep config.Endpoint, bound int) api.TestResult {
	ip, err := resolveServer(ctx, n, ep.Host, bound)
	var d time.Duration
	if err == nil {
		if method == api.TestICMP {
			d, err = n.Ping(ctx, ip, bound)
		} else {
			d, err = tcpConnect(ctx, n, ip, ep.Port, bound)
		}
	}
	if err != nil {
		return testFailure(ctx, err)
	}
	return api.TestResult{MS: max(int(d.Milliseconds()), 1)} // under a millisecond still answered
}

// resolveServer is the server's address. A name is looked up by the system resolver while the engine is off; while it
// runs (bound set) the system's lookup goes into the tun, so the name is asked of public resolvers over DoH, from the
// physical interface, outside the engine. IPv4 first: a ping is IPv4 only, and most servers have one.
func resolveServer(ctx context.Context, n Network, host string, bound int) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	var ips []netip.Addr
	var err error
	if bound == 0 {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	} else {
		steps := make([]func() ([]netip.Addr, error), 0, len(dohResolvers)+1)
		for _, r := range dohResolvers {
			steps = append(steps, func() ([]netip.Addr, error) { return dohLookup(ctx, n, host, bound, r) })
		}
		ips, err = lookupVia(append(steps, func() ([]netip.Addr, error) { return boundSystemLookup(ctx, n, host, bound) })...)
	}
	if err != nil {
		return netip.Addr{}, fmt.Errorf("the server's name can't be looked up: %w", err)
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	if len(ips) > 0 {
		return ips[0], nil
	}
	return netip.Addr{}, errors.New("the server's name has no address")
}

// dohResolvers are asked in turn while the engine runs, then the system resolver (a network that blocks every public one).
var dohResolvers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

// probeTimeout bounds each step of a lookup made outside the engine.
const probeTimeout = 1500 * time.Millisecond

// lookupVia asks each step in turn and returns the first that finds an address; without one, the first error.
func lookupVia(steps ...func() ([]netip.Addr, error)) ([]netip.Addr, error) {
	var first error
	for _, step := range steps {
		ips, err := step()
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = errors.New("no address")
	}
	return nil, first
}

// boundSystemLookup asks the resolvers the system lists (/etc/resolv.conf) with its sockets bound to the physical
// interface, so the question never goes into the engine's tun.
func boundSystemLookup(ctx context.Context, n Network, host string, bound int) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: probeTimeout, Control: n.BindControl(bound)}
		return d.DialContext(ctx, network, address)
	}}
	return r.LookupNetIP(ctx, "ip4", host)
}

// dohLookup asks the DoH server at the address resolver for A records. It
// speaks RFC 8484's wire format, the one every candidate serves at /dns-query: the JSON form is Cloudflare's own (Google's is
// at another path and Quad9's at another port), so a lookup that used it failed whenever the automatic choice was not 1.1.1.1.
func dohLookup(ctx context.Context, n Network, host string, bound int, resolver string) ([]netip.Addr, error) {
	if _, err := netip.ParseAddr(resolver); err != nil {
		return nil, errors.New("the resolver isn't an address")
	}
	query, err := dohQuery(host)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: probeTimeout * 2,
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: probeTimeout, Control: n.BindControl(bound)}).DialContext,
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+resolver+"/dns-query?dns="+query, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the resolver answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	return dohAddrs(body)
}

// dohQuery is the base64url (no padding) DNS message that asks for host's A records.
func dohQuery(host string) (string, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return "", fmt.Errorf("the server's name isn't valid: %w", err)
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	b, err := msg.Pack()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// dohAddrs is the A records in a DNS answer (a CNAME chain in front of them is the resolver's to follow).
func dohAddrs(body []byte) ([]netip.Addr, error) {
	var m dnsmessage.Message
	if err := m.Unpack(body); err != nil {
		return nil, fmt.Errorf("the resolver's answer isn't a DNS message: %w", err)
	}
	if m.Header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("the resolver answered %v", m.Header.RCode)
	}
	var ips []netip.Addr
	for _, r := range m.Answers {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, netip.AddrFrom4(a.A))
		}
	}
	return ips, nil
}

// tcpConnect times one connection to ip:port, bound to the physical interface when bound is set.
func tcpConnect(ctx context.Context, n Network, ip netip.Addr, port, bound int) (time.Duration, error) {
	d := net.Dialer{Control: n.BindControl(bound)}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	_ = c.Close()
	return took, nil
}
