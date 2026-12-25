//go:build with_openvpn

package core

import (
	"context"
	stdjson "encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
	"github.com/split-route/core/srs"
	"github.com/split-route/core/status"
)

// byAddressConfig sends everything direct and blocks 127.0.0.1 by address.
func byAddressConfig(t *testing.T, ips bool) config.Config {
	t.Helper()
	c := config.Config{
		Tunnels: []config.Tunnel{{ID: "a", Name: "A", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":9}`)}},
		WorkDir: shortDir(t), Final: config.Final{Action: rules.Direct}, Ordered: true,
		Lists:   []config.List{{ID: "near", Name: "Near", Action: rules.Block, Binary: true, IPs: ips}},
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
	}
	data, err := srs.CompileRules(config.RuleSpec{IPCIDR: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := srs.RuleSetFiles("near", rules.Block, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := ruleset.WriteFiles(ruleset.Dir(c.WorkDir), "near", files); err != nil {
		t.Fatal(err)
	}
	return c
}

// webPort serves "ok" on 127.0.0.1.
func webPort(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return u.Port()
}

// localhost is the name asked for: the control needs one the system can look up too.

// reaches says whether a request for host gets the web server's answer through the proxy on proxyPort.
func reaches(proxyPort int, host, port string) bool {
	return reachesAt("127.0.0.1", proxyPort, host, port)
}

func reachesAt(proxyHost string, proxyPort int, host, port string) bool {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: fmt.Sprintf("%s:%d", proxyHost, proxyPort)})}}
	resp, err := client.Get("http://" + host + ":" + port + "/")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b) == "ok"
}

// A name that reaches the proxy and matches no list is looked up, and a list of addresses then applies to it.
func TestProxyAppliesAddressListsToNames(t *testing.T) {
	web, resolver := webPort(t), fakeDNS(t, "127.0.0.1")
	for _, ips := range []bool{false, true} { // false is the control: with no lookup the name goes on to the final route
		c := byAddressConfig(t, ips)
		e, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start(); err != nil {
			t.Fatal(err)
		}
		// Set past the config's checks, which refuse a resolver on the loopback.
		if _, err := e.dns.apply(e.dns.get(false), []config.Resolver{loopback(resolver)}); err != nil {
			t.Fatal(err)
		}
		if got := reaches(c.Inbound.Port, "localhost", web); got == ips {
			t.Errorf("list with addresses %v: reached the server %v", ips, got)
		}
		if ips {
			lookup := func(name string) ([]netip.Addr, error) { return e.Lookup(context.Background(), name) }
			if got, err := RouteTest(c, "localhost", lookup); err != nil || got.List != "Near" || got.Address != "127.0.0.1" {
				t.Errorf("the route test disagrees with the engine: %+v, %v", got, err)
			}
		}
		e.Close()
	}
}

// With FakeIP the fake address a program connects to is turned back into its name, looked up for real, and matched the same way. The tun
// needs root, so the config's tun is swapped for a proxy that is asked for the fake address.
func TestFakeIPAppliesAddressListsToNames(t *testing.T) {
	web, resolver := webPort(t), fakeDNS(t, "127.0.0.1")
	for _, ips := range []bool{false, true} {
		c := byAddressConfig(t, ips)
		port := c.Inbound.Port
		c.Inbound, c.DNS.FakeIP, c.Final = config.Inbound{}, true, config.Final{}
		built, err := config.Build(c)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := stdjson.Unmarshal(built, &m); err != nil {
			t.Fatal(err)
		}
		m["inbounds"] = []any{map[string]any{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}}
		m["route"].(map[string]any)["auto_detect_interface"] = false
		// Nothing answers behind the tunnel here: the selector's place is taken by the physical network, for names and for traffic.
		for _, o := range m["outbounds"].([]any) {
			if o := o.(map[string]any); o["tag"] == config.TunnelTag("a") {
				for k := range o {
					delete(o, k)
				}
				o["type"], o["tag"], o["connect_timeout"] = "direct", config.TunnelTag("a"), "5s" // not empty: a DNS detour refuses an empty one
			}
		}
		built, _ = stdjson.Marshal(m)
		ctx, _ := newContext(config.DNS{Remote: "127.0.0.1", Port: resolver})
		var opts option.Options
		if err := singjson.UnmarshalContext(ctx, built, &opts); err != nil {
			t.Fatal(err)
		}
		inst, err := box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: logWriter{&Instance{events: make(chan status.Event, 1)}}}) // a log writer turns the mode manager on
		if err != nil {
			t.Fatal(err)
		}
		if err := inst.Start(); err != nil {
			t.Fatal(err)
		}
		service.PtrFromContext[clashmode.Manager](ctx).SetMode(c.Mode())
		resp, err := query(t, service.FromContext[adapter.DNSRouter](ctx), ctx, "localhost.")
		if err != nil || len(resp.Answer) != 1 {
			t.Fatalf("resp=%v err=%v", resp, err)
		}
		fake := resp.Answer[0].(*dns.A).A.String()
		if !netip.MustParsePrefix(config.DefaultFakeIPRange).Contains(netip.MustParseAddr(fake)) {
			t.Fatalf("%s is not a fake address", fake)
		}
		if got := reaches(port, fake, web); got == ips {
			t.Errorf("list with addresses %v: reached the server %v", ips, got)
		}
		inst.Close()
	}
}

// DNS that answers without an address, or that there is no such name, did not fail: the route test says the name has none.
func TestLookupTellsNoAddressFromAFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		rcode int
		want  string
	}{"no records": {dns.RcodeSuccess, "no_address"}, "no such name": {dns.RcodeNameError, "no_address"}, "server failure": {dns.RcodeServerFailure, "failed"}} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetRcode(r, tc.rcode)) })}
		go func() { _ = srv.ActivateAndServe() }()
		c := byAddressConfig(t, true)
		e, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.dns.apply(e.dns.get(false), []config.Resolver{loopback(uint16(pc.LocalAddr().(*net.UDPAddr).Port))}); err != nil {
			t.Fatal(err)
		}
		got, err := RouteTest(c, "empty.example", func(n string) ([]netip.Addr, error) { return e.Lookup(context.Background(), n) })
		if err != nil || got.Unresolved != tc.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		e.Close()
		_ = srv.Shutdown()
	}
}
