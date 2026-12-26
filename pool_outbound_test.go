//go:build with_openvpn

package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/split-route/core/config"
	"github.com/split-route/core/internal/pool"
	"github.com/split-route/core/warp"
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

// connectProxy is an HTTP proxy that says which name it was used by.
func connectProxy(t *testing.T, name string, used func(string)) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		far, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		used(name)
		w.WriteHeader(http.StatusOK)
		near, _, _ := http.NewResponseController(w).Hijack()
		go func() { _, _ = io.Copy(far, near); far.Close() }()
		_, _ = io.Copy(near, far)
		near.Close()
	}))
	t.Cleanup(s.Close)
	return fmt.Sprintf(`{"type":"http","server":"127.0.0.1","server_port":%d}`, s.Listener.Addr().(*net.TCPAddr).Port)
}

// Each connection of a pool is listed with the server that carries it, and so is what a speed test moves.
func TestAPoolsConnectionsHaveTheirServer(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // sing-box forgets the closed connections whenever Go collects garbage
	var mu sync.Mutex
	count := map[string]int{}
	used := func(n string) { mu.Lock(); count[n]++; mu.Unlock() }
	web := webPort(t)
	cfg := config.Config{
		Tunnels: []config.Tunnel{tj("a", "http", "", connectProxy(t, "a", used)), tj("b", "http", "", connectProxy(t, "b", used))},
		WorkDir: shortDir(t), Default: "a", Stats: true, Ordered: true, // ordered: no built-in rule keeps the loopback direct
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
		Pool:    &config.Pool{Strategy: "round_robin", Members: []string{"a", "b"}},
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", cfg.Inbound.Port)})}}
	for range 6 {
		resp, err := client.Get("http://127.0.0.1:" + web + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	got := map[string]int{}
	cs, _ := e.Connections(time.Time{})
	for _, c := range cs {
		if c.Pooled || c.Direct {
			t.Errorf("connection = %+v", c)
		}
		got[c.Tunnel]++
	}
	mu.Lock()
	if !maps.Equal(got, count) || len(got) != 2 {
		t.Errorf("listed by server %v, the servers carried %v", got, count)
	}
	clear(count)
	mu.Unlock()
	for range 2 {
		c, err := e.Dial(context.Background(), "", "tcp", "127.0.0.1:"+web)
		if err != nil {
			t.Fatal(err)
		}
		e.CountTest(c, "", "127.0.0.1:"+web).Close()
	}
	for _, c := range e.SpeedTests() {
		if c.Pooled || c.Tunnel == "" {
			t.Errorf("speed test = %+v", c)
		}
	}
	if n := len(e.SpeedTests()); n != 2 {
		t.Errorf("speed tests through %d servers, want 2", n)
	}
}

func TestAPoolForgetsTheConnectionsThatAreGone(t *testing.T) {
	p, _ := newTestPool("round_robin", nil, "a")
	func() {
		chain := []adapter.Outbound{p, p}
		ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{OutboundChain: chain})
		c, err := p.DialContext(ctx, "tcp", M.ParseSocksaddr("example.com:443"))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if got := p.state.tunnel(slices.Clip(chain)); got != "a" {
			t.Errorf("tunnel = %q", got)
		}
		if got := p.state.tunnel([]adapter.Outbound{p, p}); got != "" {
			t.Errorf("another connection's tunnel = %q", got)
		}
	}()
	waitFor(t, "the entry to go", func() bool {
		runtime.GC()
		n := 0
		p.state.used.Range(func(any, any) bool { n++; return true })
		return n == 0
	})
}

// WARP after a pool has one connection of its own, through one of the servers: what is inside it went through that one.
func TestWarpAfterAPoolGoesThroughOneKnownServer(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0") // a server that never answers
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var mu sync.Mutex
	last := ""
	used := func(n string) { mu.Lock(); last = n; mu.Unlock() }
	silent := func(name string) string { // takes WARP's connection over TCP, and never reaches Cloudflare
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			used(name)
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}))
		t.Cleanup(s.CloseClientConnections)
		return fmt.Sprintf(`{"type":"http","server":"127.0.0.1","server_port":%d}`, s.Listener.Addr().(*net.TCPAddr).Port)
	}
	ss := fmt.Sprintf(`{"type":"shadowsocks","server":"127.0.0.1","server_port":%d,"method":"aes-128-gcm","password":"p"}`, udp.LocalAddr().(*net.UDPAddr).Port)
	for name, c := range map[string]struct {
		w       *config.Warp
		tunnels []config.Tunnel
	}{
		"wireguard": {fakeWarp(t, warp.WireGuard, warp.Settings{After: true, Protocol: warp.WireGuard}), []config.Tunnel{tj("a", "shadowsocks", "", ss), tj("b", "shadowsocks", "", ss)}},
		"masque":    {masqueWarp(t), []config.Tunnel{tj("a", "http", "", silent("a")), tj("b", "http", "", silent("b"))}},
	} {
		t.Run(name, func(t *testing.T) {
			e, err := New(config.Config{Tunnels: c.tunnels, WorkDir: shortDir(t), Default: "b", Warp: c.w, Stats: true,
				Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}, Pool: &config.Pool{Strategy: "round_robin", Members: []string{"a", "b"}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			waitFor(t, "WARP to dial", func() bool { return e.pool.warpTunnel() != "" })
			if got := e.pool.warpTunnel(); got != "a" && got != "b" {
				t.Errorf("WARP goes through %q", got)
			}
			if name == "masque" {
				waitFor(t, "the server that is named to be the one that carries it", func() bool { mu.Lock(); defer mu.Unlock(); return last == e.pool.warpTunnel() })
			}
		})
	}
}

func masqueWarp(t *testing.T) *config.Warp {
	t.Helper()
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.PublicKey, p)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(warp.Keys{Tunnel: warp.MASQUE, PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), PeerKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), V4: "172.16.0.2"})
	w, err := warp.Settings{After: true, Protocol: "h2"}.Config(b)
	if err != nil {
		t.Fatal(err)
	}
	return w
}
