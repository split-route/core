//go:build with_openvpn

package core

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/split-route/core/config"
	"github.com/split-route/core/internal/pool"
)

// A pool in the running engine is a switch of the selector: no restart, and turning it off goes back to the default tunnel.
func TestPoolIsASwitchOfTheSelectorNotARestart(t *testing.T) {
	cfg := config.Config{
		Tunnels: []config.Tunnel{proxyTunnel(t, "a"), proxyTunnel(t, "b"), proxyTunnel(t, "c")},
		WorkDir: shortDir(t),
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
		Default: "a",
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatalf("the engine refused the pool type: %v", err)
	}
	next := cfg
	next.Pool = &config.Pool{Strategy: "round_robin", Members: []string{"b", "c"}}
	if restarted, err := e.Reload(next); err != nil || restarted {
		t.Fatalf("a pool restarted the engine: %v %v", restarted, err)
	}
	if sel := currentSelection(t, e); sel != config.PoolTag {
		t.Errorf("selector uses %q, want the pool", sel)
	}
	if got := e.pool.picker.Members(); !slices.Equal(got, []string{"b", "c"}) {
		t.Errorf("pool members = %v", got)
	}
	// New members while it runs: still no restart, and the selector stays on the pool.
	next.Pool = &config.Pool{Strategy: "sticky", Members: []string{"a", "b", "c"}}
	if restarted, err := e.Reload(next); err != nil || restarted {
		t.Fatalf("new members restarted the engine: %v %v", restarted, err)
	}
	if got := e.pool.picker.Members(); len(got) != 3 {
		t.Errorf("pool members = %v", got)
	}
	// Off: the default tunnel again.
	next.Pool = nil
	if restarted, err := e.Reload(next); err != nil || restarted {
		t.Fatalf("turning the pool off restarted the engine: %v %v", restarted, err)
	}
	if sel := currentSelection(t, e); sel != "t-a" {
		t.Errorf("selector uses %q, want t-a", sel)
	}
}

type fakeOutbound struct {
	adapter.Outbound
	tag  string
	fail bool
	n    *[]string
}

func (f fakeOutbound) Tag() string       { return f.tag }
func (f fakeOutbound) Network() []string { return []string{N.NetworkTCP} }
func (f fakeOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	*f.n = append(*f.n, f.tag)
	if f.fail {
		return nil, errors.New("dial failed")
	}
	c, _ := net.Pipe()
	return c, nil
}

func newTestPool(strategy string, fails map[string]bool, ids ...string) (*poolOutbound, *[]string) {
	st := &poolState{picker: pool.New()}
	st.picker.Set(strategy, ids, 0)
	var dialed []string
	p := &poolOutbound{state: st, outbound: map[string]adapter.Outbound{}}
	for _, id := range ids {
		p.outbound[id] = fakeOutbound{tag: id, fail: fails[id], n: &dialed}
	}
	return p, &dialed
}

func TestPoolDialsTheNextServerWhenOneFails(t *testing.T) {
	p, dialed := newTestPool("sticky", map[string]bool{"a": true, "b": true}, "a", "b", "c")
	for range 4 {
		c, err := p.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:443"))
		if err != nil {
			t.Fatalf("a working server was never reached: %v", err)
		}
		c.Close()
	}
	if (*dialed)[len(*dialed)-1] != "c" {
		t.Fatalf("dialed %v", *dialed)
	}
	// The failed ones are tried last now: after the first connections, only c is dialed.
	before := len(*dialed)
	c, _ := p.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:443"))
	c.Close()
	if len(*dialed)-before != 1 {
		t.Fatalf("a server that just failed was tried first again: %v", (*dialed)[before:])
	}
}

func TestPoolWithEveryServerDownReturnsTheLastError(t *testing.T) {
	p, _ := newTestPool("round_robin", map[string]bool{"a": true, "b": true}, "a", "b")
	if _, err := p.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:443")); err == nil || err.Error() != "dial failed" {
		t.Fatalf("err = %v", err)
	}
	p.state.picker.Set("round_robin", nil, 0)
	if _, err := p.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:443")); !errors.Is(err, errNoMembers) {
		t.Fatalf("err = %v", err)
	}
}
