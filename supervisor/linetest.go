package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/split-route/core/speedtest"
	"github.com/split-route/core/supervisor/api"
	"github.com/split-route/core/warp"
)

// dialer is an engine that opens connections through a tunnel (core's Instance does).
type dialer interface {
	Dial(ctx context.Context, id, network, addr string) (net.Conn, error)
}

// testCounter is an engine that counts what a speed test moves (core's Instance does).
type testCounter interface {
	CountTest(conn net.Conn, id, addr string) net.Conn
}

// SpeedTest measures the line through the default tunnel, whatever the rules say of the test server; with the VPN off, without one.
func (a *Supervisor) SpeedTest(ctx context.Context, emit func(api.SpeedResult)) error {
	return a.speedTest(ctx, speedtest.New, emit)
}

func (a *Supervisor) speedTest(ctx context.Context, test func(speedtest.Dial) speedtest.Test, emit func(api.SpeedResult)) error {
	// One that was just stopped takes a moment to end.
	for wait := time.Now().Add(2 * time.Second); !a.speeding.TryLock(); time.Sleep(50 * time.Millisecond) {
		if ctx.Err() != nil || time.Now().After(wait) {
			return errors.New("a speed test is already running")
		}
	}
	defer a.speeding.Unlock()
	h := a.host
	h.mu.Lock()
	eng, on, stop, id, behindWarp := h.eng, h.vpnOn, h.testStop, h.selected, h.warp != nil && h.warp.After
	h.mu.Unlock()
	if h.pooled() {
		id = "" // the pool shares the connections out, as it does for everything else
	}
	through := id
	if behindWarp {
		through = "" // the default route: into WARP, as everything else goes
	}
	dial := (&net.Dialer{}).DialContext
	if on {
		d, ok := eng.(dialer)
		if !ok {
			return errors.New("the connection isn't up yet")
		}
		// The tunnel is fixed for the whole test: Auto moving to another one halfway would mix two servers in one number.
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := d.Dial(ctx, through, network, addr)
			if t, ok := eng.(testCounter); ok && err == nil {
				c = t.CountTest(c, id, addr)
			}
			return c, err
		}
		// The VPN turning off ends it.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(stop, cancel)()
	} else {
		id = ""
	}
	err := test(dial).Run(ctx, func(r speedtest.Result) { emit(api.SpeedResult{Result: r, Tunnel: id, Direct: !on}) })
	if err != nil && on && stop.Err() != nil {
		return errors.New("the VPN was turned off")
	}
	return err
}

// DirectIP asks an address service from the physical interface, outside the tun, for the address that the VPN is there to hide.
func (a *Supervisor) DirectIP(ctx context.Context) (api.ExitIP, error) {
	bound := 0
	if a.host.engineUp() {
		var err error
		if bound, err = a.net.PhysicalInterface(); err != nil {
			return api.ExitIP{}, errors.New("no network")
		}
	}
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       a.directDial(bound),
	}}
	var last error
	for _, u := range exitServices {
		e, err := directExit(ctx, client, u)
		if err == nil {
			return e, nil
		}
		if last = err; ctx.Err() != nil {
			break
		}
	}
	return api.ExitIP{}, fmt.Errorf("couldn't look up the address: %w", last)
}

func directExit(ctx context.Context, c *http.Client, link string) (api.ExitIP, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return api.ExitIP{}, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return api.ExitIP{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, exitMaxBody))
	if err != nil {
		return api.ExitIP{}, err
	}
	return parseExit(body)
}

// directDial opens connections from the physical interface bound (0: whichever the system picks), outside the tun.
func (a *Supervisor) directDial(bound int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, p, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(p)
		if err != nil {
			return nil, err
		}
		ip, err := resolveServer(ctx, a.net, host, bound) // IPv4 first
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Control: a.net.BindControl(bound)}
		return d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	}
}

const warpTimeout = 35 * time.Second // the app waits 40

// WarpAccount asks Cloudflare for a WARP account or new keys (warp.Enroll): through the default server while the VPN is on (not through
// WARP itself, whose keys may be the ones being replaced), else directly. Around a VPN that is on only while WARP is the server, or a WARP before the servers fails.
func (a *Supervisor) WarpAccount(ctx context.Context, acc warp.Account, tunnel, license string) (out warp.Account, err error) {
	err = a.askWarp(ctx, func(ctx context.Context, c *http.Client) (err error) {
		out, err = warp.Enroll(ctx, c, acc, tunnel, license)
		return err
	})
	return out, err
}

// WarpInfo is warp.Lookup, asked the way WarpAccount asks.
func (a *Supervisor) WarpInfo(ctx context.Context, acc warp.Account) (out warp.Info, err error) {
	err = a.askWarp(ctx, func(ctx context.Context, c *http.Client) (err error) {
		out, err = warp.Lookup(ctx, c, acc)
		return err
	})
	return out, err
}

// WarpRemove is warp.Remove, asked the way WarpAccount asks.
func (a *Supervisor) WarpRemove(ctx context.Context, acc warp.Account) error {
	return a.askWarp(ctx, func(ctx context.Context, c *http.Client) error { return warp.Remove(ctx, c, acc) })
}

func (a *Supervisor) askWarp(ctx context.Context, ask func(context.Context, *http.Client) error) error {
	h := a.host
	h.mu.Lock()
	eng, on, id, w := h.eng, h.vpnOn, h.selected, h.warp
	isWarp := id != "" && id == h.warpID
	h.mu.Unlock()
	dial := a.directDial(0)
	if on {
		d, ok := eng.(dialer)
		if !ok {
			return errors.New("the connection isn't up yet")
		}
		if st := a.warp.status(w); isWarp || w != nil && !w.After && st.State != warpUp {
			// WARP is the server, or the servers are reached through a WARP that doesn't work: maybe for want of the very keys that are asked
			// for. Going around it shows Cloudflare the address it has seen already, and the network what such a WARP shows it anyway.
			bound, err := a.net.PhysicalInterface()
			if err != nil {
				return errors.New("no network")
			}
			dial = a.directDial(bound)
		} else {
			dial = dialResolved(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(ctx, id, network, addr)
			})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, warpTimeout)
	defer cancel()
	t := &http.Transport{DialContext: dial, TLSHandshakeTimeout: 10 * time.Second}
	defer t.CloseIdleConnections()
	return ask(ctx, &http.Client{Transport: t})
}

// dialResolved looks names up through dial too. Left to the engine, a name goes to the resolvers of the default route, which is WARP when it
// comes after the servers: a WARP that doesn't work could never be given new keys.
func dialResolved(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []netip.Addr
		for _, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
			r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, err := dial(ctx, "tcp", server)
				if err != nil {
					return nil, err
				}
				return struct{ net.Conn }{c}, nil // only a stream, so that it is spoken to as one
			}}
			lookup, cancel := context.WithTimeout(ctx, 4*time.Second)
			ips, err = r.LookupNetIP(lookup, "ip4", strings.TrimSuffix(host, ".")+".")
			cancel()
			if err == nil && len(ips) > 0 {
				return dial(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
			}
		}
		return nil, fmt.Errorf("%s can't be looked up: %w", host, err)
	}
}
