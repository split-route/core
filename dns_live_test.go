//go:build with_openvpn

package core

import (
	stdjson "encoding/json"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
)

// fakeDNS answers every A question with ip (a long TTL, so a stale cached answer would show) and returns its UDP port.
func fakeDNS(t *testing.T, ip string) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip)}}
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// A change of the resolver's address is a swap in the running engine: the next question goes to the new one, and an answer the old one
// gave (cached for five minutes) is not served again.
func TestLiveDNSSwapsTheResolverWithoutRestarting(t *testing.T) {
	a, b := fakeDNS(t, "203.0.113.1"), fakeDNS(t, "203.0.113.2")
	cfg := baseConfig(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office")}
	cfg.Tunnels[0].NoServerDNS = true // the settings' resolver is the one asked
	cfg.WorkDir = shortDir(t)
	cfg.Inbound = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}
	built, err := config.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The resolver goes through the tunnel, which has nowhere to connect here: drop the detour, so it reaches the fake servers on this machine.
	var m map[string]any
	if err := stdjson.Unmarshal(built, &m); err != nil {
		t.Fatal(err)
	}
	for _, s := range m["dns"].(map[string]any)["servers"].([]any) {
		if sm := s.(map[string]any); sm["type"] == config.LiveDNSType {
			sm["detour"] = ""
		}
	}
	built, _ = stdjson.Marshal(m)
	ctx, set := newContext(config.DNS{Remote: "127.0.0.1"}) // a loopback resolver is refused in a config, and fine as a setting here
	set.tun[0].Port = a
	var opts option.Options
	if err := json.UnmarshalContext(ctx, built, &opts); err != nil {
		t.Fatal(err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	router := service.FromContext[adapter.DNSRouter](ctx)
	e := &Instance{dns: set, dnsRouter: router}
	if got := answerOf(t, router, ctx); got != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("before the swap: %v", got)
	}
	// The settings now name the other server: the next question goes there, and the answer cached from the first is gone.
	if err := e.applyDNSAt(config.DNS{Remote: "127.0.0.1"}, b); err != nil {
		t.Fatal(err)
	}
	if got := answerOf(t, router, ctx); got != netip.MustParseAddr("203.0.113.2") {
		t.Errorf("after the swap: %v, want the new resolver's", got)
	}
	// The same settings again swap nothing.
	was := e.dns.live[0].cur.Load()
	if err := e.applyDNSAt(config.DNS{Remote: "127.0.0.1"}, b); err != nil || e.dns.live[0].cur.Load() != was {
		t.Errorf("unchanged settings swapped the transport (err %v)", err)
	}
}

// Every resolver protocol the settings offer builds the transport of that type, through the tunnel it is given.
func TestLiveDNSBuildsEachProtocol(t *testing.T) {
	const cfg = `{"dns":{"servers":[{"type":"splitroute-live","tag":"d"}]},"outbounds":[{"type":"direct","tag":"direct"}]}`
	for _, typ := range append([]string{""}, config.DNSTypes[1:]...) {
		ctx, set := newContext(config.DNS{Type: typ, Remote: "9.9.9.9"})
		var opts option.Options
		if err := json.UnmarshalContext(ctx, []byte(cfg), &opts); err != nil {
			t.Fatal(err)
		}
		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Errorf("type %q: %v", typ, err)
			continue
		}
		want := typ
		if want == "" {
			want = "udp"
		}
		if err := inst.Start(); err != nil {
			t.Errorf("type %q: start: %v", typ, err)
			inst.Close()
			continue
		}
		if len(set.live) != 1 {
			t.Fatalf("type %q: %d live transports", typ, len(set.live))
		}
		if got := set.live[0].cur.Load().ts[0].Type(); got != want {
			t.Errorf("type %q built a %q transport", typ, got)
		}
		if _, err := set.apply([]config.Resolver{{Type: "gopher", Server: "9.9.9.9"}}, set.get(true)); err == nil {
			t.Error("an unknown protocol was accepted")
		}
		inst.Close()
	}
}

// A resolver that is a name, with a port and a DoH path, builds each encrypted transport: the name is looked up by the resolver the
// config names (here the engine's "local"), and the settings carry the port and the path.
func TestLiveDNSBuildsAResolverGivenByName(t *testing.T) {
	const cfg = `{"dns":{"servers":[{"type":"local","tag":"local"},{"type":"splitroute-live","tag":"d","resolver":"local"}]},"outbounds":[{"type":"direct","tag":"direct"}]}`
	for _, typ := range []string{"tls", "https", "quic"} {
		d := config.DNS{Type: typ, Remote: "dns.example.com", Port: 8443}
		if typ == "https" {
			d.Path = "/query"
		}
		ctx, set := newContext(d)
		var opts option.Options
		if err := json.UnmarshalContext(ctx, []byte(cfg), &opts); err != nil {
			t.Fatal(err)
		}
		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Errorf("type %q: %v", typ, err)
			continue
		}
		if err := inst.Start(); err != nil {
			t.Errorf("type %q: start: %v", typ, err)
			inst.Close()
			continue
		}
		if got := set.live[0].cur.Load().ts[0].Type(); got != typ {
			t.Errorf("type %q built a %q transport", typ, got)
		}
		if r := set.get(false)[0]; r.Server != "dns.example.com" || r.Port != 8443 || r.Path != d.Path {
			t.Errorf("type %q settings: %q %d %q", typ, r.Server, r.Port, r.Path)
		}
		inst.Close()
	}
}
