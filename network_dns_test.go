//go:build with_openvpn

package core

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
)

// Every shape of a network rule is one the engine takes, with FakeIP and server DNS too, which add their own conditions to its DNS rule.
func TestNetworkRulesStart(t *testing.T) {
	home := config.NetworkMatch{WiFiSSID: []string{"home"}, GatewayMAC: []string{"1c:3b:f3:00:11:22"}}
	both := home
	both.NetworkType = []string{"wifi", "ethernet"}
	var lists []config.List
	dir := shortDir(t)
	for i, m := range []config.RouteMatch{{NetworkMatch: home}, {NetworkMatch: both, And: true}, {NetworkMatch: both, And: true, HasSet: true}, {NetworkMatch: both, HasSet: true},
		{NetworkMatch: both, Invert: true}, {NetworkMatch: both, And: true, Protocol: []string{"ssh"}, IPVersion: 4}} {
		lists = append(lists, config.List{ID: "d" + strconv.Itoa(i), Name: "d", Action: rules.Direct, Match: &m}, config.List{ID: "t" + strconv.Itoa(i), Name: "t", Action: rules.Tunnel, Tunnel: "a", Match: &m},
			config.List{ID: "b" + strconv.Itoa(i), Name: "b", Action: rules.Block, Match: &m})
	}
	c := config.Config{Tunnels: []config.Tunnel{{ID: "a", Name: "a", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}}, WorkDir: dir, Ordered: true,
		Lists: lists, Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}, DNS: config.DNS{Stale: true, CacheSize: 2048, MDNS: true, Direct: []config.Resolver{{Type: "system"}}}}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	// The same with a tun, FakeIP and an endpoint's pushed resolvers: a tun needs root, so the config is only parsed and its rules built.
	c.Inbound = config.Inbound{Mode: "tun", Port: 0}
	c.DNS.FakeIP = true
	c.UDPNAT = config.UDPNAT{Timeout: 60, Mapping: "address_dependent", Filtering: "address_and_port_dependent", Max: 2048}
	checkBuilt(t, c)
}

// A rule by the kind of network applies on that kind and not on another, for the route and for the resolver, and the engine follows a
// rewritten rule-set without a restart.
func TestNetworkTypeRule(t *testing.T) {
	iface := outboundInterface()
	kind := interfaceKind(iface)
	if kind == "" {
		t.Skipf("no Wi-Fi or Ethernet here (%q)", iface)
	}
	web, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })}
	go srv.Serve(web)
	t.Cleanup(func() { srv.Close() })
	port := freePort(t)
	c := config.Config{Tunnels: []config.Tunnel{{ID: "a", Name: "a", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}}, WorkDir: shortDir(t),
		Lists: []config.List{{ID: "l", Name: "l", Action: rules.Direct, Match: &config.RouteMatch{NetworkMatch: config.NetworkMatch{NetworkType: []string{kind}}}}},
		// The rule sends the name here direct; with no rule it would go to a server that isn't there.
		DNS:     config.DNS{Hosts: []config.Host{{Name: "nas", Addresses: []string{"127.0.0.1"}}}},
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: port}}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	get := func() bool {
		client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port)})}}
		r, err := client.Get("http://nas:" + strconv.Itoa(web.Addr().(*net.TCPAddr).Port) + "/")
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 204
	}
	if !get() {
		t.Fatalf("the rule for %s does not apply on %s", kind, iface)
	}
	if err := os.WriteFile(ruleset.Path(ruleset.Dir(c.WorkDir), config.NetworkSet(kind)), ruleset.Nothing, 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); get(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the rule still applies after the network changed")
		}
	}
}

// Hosts answers the names it has, for every kind of question, and no other name.
func TestHostsAnswer(t *testing.T) {
	c := config.Config{Tunnels: []config.Tunnel{{ID: "a", Name: "a", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}}, WorkDir: shortDir(t),
		DNS: config.DNS{Hosts: []config.Host{{Name: "nas.home", Addresses: []string{"192.168.1.5"}}}}, Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	ask := func(name string, typ uint16) (*mDNS.Msg, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		m := new(mDNS.Msg)
		m.SetQuestion(name, typ)
		return e.dnsRouter.Exchange(ctx, m, adapter.DNSQueryOptions{})
	}
	r, err := ask("nas.home.", mDNS.TypeA)
	if err != nil || len(r.Answer) != 1 || r.Answer[0].(*mDNS.A).A.String() != "192.168.1.5" {
		t.Fatalf("A: %v, %v", r, err)
	}
	for _, typ := range []uint16{mDNS.TypeAAAA, mDNS.TypeHTTPS} {
		if r, err := ask("nas.home.", typ); err != nil || r.Rcode != mDNS.RcodeSuccess || len(r.Answer) != 0 {
			t.Errorf("%s: %v, %v", mDNS.TypeToString[typ], r, err)
		}
	}
	if r, err := ask("www.nas.home.", mDNS.TypeA); err == nil && r.Rcode == mDNS.RcodeSuccess {
		t.Errorf("a name under it was answered: %v", r)
	}
}

func TestRouteTestSaysItCantJudgeTheNetwork(t *testing.T) {
	c := config.Config{Tunnels: []config.Tunnel{{ID: "a", Name: "a", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}}, WorkDir: shortDir(t),
		Lists: []config.List{{ID: "l", Name: "l", Action: rules.Direct, Match: &config.RouteMatch{NetworkMatch: config.NetworkMatch{NetworkType: []string{"wifi"}}}}}}
	r, err := RouteTest(c, "example.com", nil)
	if err != nil || r.Kind != "default" || len(r.Notes) != 2 || r.Notes[1] != networkNote {
		t.Errorf("%+v, %v", r, err)
	}
}

// checkBuilt has sing-box read c's config and make its rules, without starting anything.
func checkBuilt(t *testing.T, c config.Config) { builtBox(t, c).Close() }

func builtBox(t *testing.T, c config.Config) *box.Box {
	t.Helper()
	built, err := config.Build(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := newContext(c.DNS)
	if err := os.MkdirAll(ruleset.Dir(c.WorkDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := followNetworkType(ruleset.Dir(c.WorkDir)); err != nil {
		t.Fatal(err)
	}
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, built)
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The engine's own rules refuse encrypted DNS that comes from the tun, and nothing else: not a site, not what came through the proxy.
func TestBlockDNSBypassMatches(t *testing.T) {
	c := config.Config{Tunnels: []config.Tunnel{{ID: "a", Name: "a", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}}, WorkDir: shortDir(t),
		BlockDNSBypass: true, Inbound: config.Inbound{Mode: "tun", Listen: "127.0.0.1", Port: freePort(t)}}
	_, origins, err := config.BuildRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	b := builtBox(t, c)
	defer b.Close()
	refused := func(in, network, dest, host string) bool {
		for i, r := range b.Router().Rules() {
			if origins[i].Kind == "dns_bypass" && r.Match(&adapter.InboundContext{Inbound: in, Network: network, Destination: M.ParseSocksaddr(dest), Domain: host}) {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct {
		in, network, dest, host string
		want                    bool
	}{
		{"tun-in", "tcp", "203.0.113.5:853", "", true},
		{"tun-in", "udp", "203.0.113.5:853", "", true},
		{"tun-in", "tcp", "8.8.8.8:443", "", true},
		{"tun-in", "udp", "1.1.1.1:443", "", true},
		{"tun-in", "tcp", "203.0.113.5:443", "dns.google", true},
		{"tun-in", "tcp", "203.0.113.5:443", "abc123.dns.nextdns.io", true},
		{"tun-in", "tcp", "203.0.113.5:443", "example.com", false},
		{"tun-in", "tcp", "8.8.8.8:80", "", false},
		{"proxy-in", "tcp", "203.0.113.5:853", "", false},
		{"proxy-in", "tcp", "8.8.8.8:443", "dns.google", false},
	} {
		if got := refused(tc.in, tc.network, tc.dest, tc.host); got != tc.want {
			t.Errorf("%+v: refused %v", tc, got)
		}
	}
}
