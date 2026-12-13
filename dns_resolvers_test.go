//go:build with_openvpn

package core

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
)

// silentDNS listens and never answers, and returns its UDP port.
func silentDNS(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func loopback(port uint16) config.Resolver {
	return config.Resolver{Type: "udp", Server: "127.0.0.1", Port: port}
}

// answerFrom asks the live resolver tagged "d" of an engine that holds only it, with the settings d.
func answerFrom(t *testing.T, cfg string, d config.DNS) netip.Addr {
	t.Helper()
	ctx, _ := newContext(d)
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(cfg), &opts); err != nil {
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
	tr, ok := service.FromContext[adapter.DNSTransportManager](ctx).Transport("d")
	if !ok {
		t.Fatal("no transport d")
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	cx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := tr.Exchange(cx, q)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	a, _ := netip.AddrFromSlice(r.Answer[0].(*dns.A).A.To4())
	return a
}

const (
	liveCfg   = `{"dns":{"servers":[{"type":"splitroute-live","tag":"d"}]},"outbounds":[{"type":"direct","tag":"direct"}]}`
	directCfg = `{"dns":{"servers":[{"type":"splitroute-live","tag":"d","direct":true}]},"outbounds":[{"type":"direct","tag":"direct"}]}`
)

// The tunnels' resolvers are asked in turn: the first never answers, so the second does.
func TestLiveDNSFallsBackToTheNextTunnelResolver(t *testing.T) {
	silent, ok := silentDNS(t), fakeDNS(t, "203.0.113.9")
	first := loopback(silent)
	d := config.DNS{Remote: first.Server, Port: first.Port, Fallback: []config.Resolver{loopback(ok)}}
	if got := answerFrom(t, liveCfg, d); got != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("answer %v, want the second resolver's", got)
	}
}

// The direct resolvers too, and an answer of 0.0.0.0 (an ad-blocking resolver's) is an answer, not a reason to ask the next.
func TestLiveDNSDirectResolversFallBackAndKeepBlockAnswers(t *testing.T) {
	silent, ok, blocker := silentDNS(t), fakeDNS(t, "203.0.113.9"), fakeDNS(t, "0.0.0.0")
	if got := answerFrom(t, directCfg, config.DNS{Direct: []config.Resolver{loopback(silent), loopback(ok)}}); got != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("fallback: %v", got)
	}
	if got := answerFrom(t, directCfg, config.DNS{Direct: []config.Resolver{loopback(blocker), loopback(ok)}}); !got.IsUnspecified() {
		t.Errorf("a block answer was passed over for %v", got)
	}
}

// Changing the lists is a swap in the running engine, like changing the one resolver was.
func TestLiveDNSSwapsTheLists(t *testing.T) {
	a, b := fakeDNS(t, "203.0.113.1"), fakeDNS(t, "203.0.113.2")
	d := config.DNS{Direct: []config.Resolver{loopback(a)}}
	ctx, set := newContext(d)
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(directCfg), &opts); err != nil {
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
	was := set.liveDirect[0].cur.Load()
	changed, err := set.apply(set.get(false), []config.Resolver{loopback(b)})
	if err != nil || !changed || set.liveDirect[0].cur.Load() == was {
		t.Fatalf("changed %v err %v: the direct transport was not swapped", changed, err)
	}
	if changed, _ := set.apply(set.get(false), []config.Resolver{loopback(b)}); changed {
		t.Error("the same lists swapped again")
	}
}
