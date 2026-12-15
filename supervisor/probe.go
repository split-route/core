package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/split-route/core"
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

// resolveServer is the server's address, found as the engine finds it (core.BootstrapLookup), so a test measures the host the
// tunnel will dial. While the engine runs (bound set) the sockets are bound to the physical interface, so no question enters the
// tun. IPv4 first: a ping is IPv4 only, and most servers have one.
func resolveServer(ctx context.Context, n Network, host string, bound int) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	var control func(network, address string, c syscall.RawConn) error
	if bound != 0 {
		control = n.BindControl(bound)
	}
	ips, err := core.BootstrapLookup(ctx, host, control)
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
