//go:build with_openvpn

package core

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/status"
)

func request(network, source, dest, host string) *adapter.InboundContext {
	return &adapter.InboundContext{Network: network, Source: M.ParseSocksaddr(source), Destination: M.ParseSocksaddr(dest), Domain: host}
}

// A running engine's own rules are the ones watched: this fails when a sing-box upgrade hands out a copy of them. Both of its ways to
// refuse are asked: a connection it routes, and a tun's check of a first packet (UDP).
func TestBlockedRequests(t *testing.T) {
	web, resolver := webPort(t), fakeDNS(t, "127.0.0.1")
	c := byAddressConfig(t, true)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.dns.apply(e.dns.get(false), []config.Resolver{loopback(resolver)}); err != nil {
		t.Fatal(err)
	}
	if reaches(c.Inbound.Port, "localhost", web) {
		t.Fatal("the blocked site was reached")
	}
	got := e.Blocked(time.Time{})
	if len(got) == 0 {
		t.Fatal("nothing recorded: does Router.Rules still return the router's own slice?")
	}
	b := got[0]
	if later := e.Blocked(b.Last.Add(time.Millisecond)); len(later) != 0 {
		t.Errorf("blocked before the time asked for, listed anyway: %+v", later)
	}
	if b.ID == "" || b.Network != "tcp" || b.Host != "localhost" || b.Address != "127.0.0.1" || fmt.Sprint(b.Port) != web || b.Rule != "list" || b.List != "Near" || b.Count < 1 || b.Last.Before(b.First) {
		t.Errorf("blocked = %+v", b)
	}
	if th := e.Threats([]string{c.Lists[0].ID}); len(th) != 1 || th[0].ID != b.ID || th[0].List != "Near" {
		t.Errorf("threats = %+v", th)
	}
	if th := e.Threats([]string{"other"}); th != nil {
		t.Errorf("another list's threats = %+v", th)
	}
	if cs, _ := e.Connections(time.Time{}); len(cs) != 0 {
		t.Errorf("a blocked request is not a connection: %+v", cs)
	}

	res := e.inst.Router().PreMatch(*request("udp", "172.19.0.1:40000", "127.0.0.1:81", ""), []byte("hello"))
	if res.Action != adapter.PreMatchReject {
		t.Errorf("the first packet's check = %v, want a refusal", res.Action)
	}
	if got := e.Blocked(time.Time{}); len(got) != 2 || got[0].Network != "udp" || got[0].Port != 81 || got[0].Address != "127.0.0.1" || got[0].List != "Near" {
		t.Errorf("after the first packet's check: %+v", got)
	}

	// What goes out is not in it, and a restart keeps what is.
	c.Lists[0].Action = rules.Direct
	if _, err := e.Reload(c); err != nil {
		t.Fatal(err)
	}
	if !reaches(c.Inbound.Port, "127.0.0.1", web) {
		t.Fatal("the site is allowed now, and was not reached")
	}
	if got := e.Blocked(time.Time{}); len(got) != 2 {
		t.Errorf("after the reload: %+v", got)
	}
}

func TestBlockedCountsAttemptsAndForgetsTheOldest(t *testing.T) {
	b, at := newBlocked(), time.Unix(1700000000, 0)
	origin := config.RuleOrigin{Kind: "list", List: "ads"}
	add := func(after time.Duration, source, host string) {
		b.add(request("tcp", source, "203.0.113.9:443", host), origin, at.Add(after))
	}
	add(0, "10.0.0.1:1000", "ads.example")
	add(time.Second, "10.0.0.1:1000", "ads.example")   // the same socket again
	add(2*time.Second, "10.0.0.1:1001", "ads.example") // another
	add(9*time.Second, "10.0.0.1:1001", "ads.example") // its port used again, later
	list := func() []status.Blocked { return b.list(time.Time{}, func(id string) string { return "name of " + id }) }
	got := list()
	id := got[0].ID
	if len(got) != 1 || got[0].Count != 3 || !got[0].First.Equal(at) || !got[0].Last.Equal(at.Add(9*time.Second)) || got[0].List != "name of ads" {
		t.Fatalf("blocked = %+v", got)
	}
	for i := range maxBlocked - 1 {
		add(10*time.Second, "10.0.0.1:1", "h"+strconv.Itoa(i))
	}
	add(11*time.Second, "10.0.0.1:2", "ads.example") // seen again: not the oldest any more
	add(12*time.Second, "10.0.0.1:3", "one more")
	got = list()
	if len(got) != maxBlocked || len(b.entries) != maxBlocked || got[0].Host != "one more" || got[1].Host != "ads.example" || got[1].ID != id || got[0].ID == id || got[len(got)-1].Host != "h1" {
		t.Errorf("%d entries (%d in the map), first %q, second %q, last %q", len(got), len(b.entries), got[0].Host, got[1].Host, got[len(got)-1].Host)
	}
}

type fixedRule struct {
	adapter.Rule
	match bool
}

func (r fixedRule) Match(*adapter.InboundContext) bool { return r.match }
func (fixedRule) Action() adapter.RuleAction           { return &R.RuleActionReject{} }

func BenchmarkBlocked(b *testing.B) {
	watched := func(match bool) adapter.Rule {
		rs := []adapter.Rule{fixedRule{match: match}}
		newBlocked().watch(rs, []config.RuleOrigin{{Kind: "list", List: "ads"}})
		return rs[0]
	}
	m := request("tcp", "10.0.0.1:1000", "203.0.113.9:443", "ads.example")
	run := func(name string, r adapter.Rule) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r.Match(m)
			}
		})
	}
	run("allowed/unwatched", fixedRule{})
	run("allowed/watched", watched(false))
	run("refused/unwatched", fixedRule{match: true})
	run("refused/again", watched(true))
	b.Run("refused/always-new", func(b *testing.B) { // the worst case: every request evicts another
		r, hosts := watched(true), make([]string, 4*maxBlocked)
		for i := range hosts {
			hosts[i] = "host" + strconv.Itoa(i) + ".example"
		}
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			m := *m
			m.Domain = hosts[i%len(hosts)]
			i++
			r.Match(&m)
		}
	})
	b.Run("refused/again-every-core", func(b *testing.B) {
		r := watched(true)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			m := *m
			for pb.Next() {
				r.Match(&m)
			}
		})
	})
}

func TestThreatsAreTheMarkedListsAndSettle(t *testing.T) {
	b, at := newBlocked(), time.Unix(1700000000, 0)
	add := func(after time.Duration, list, source, host string) {
		b.add(request("tcp", source, "203.0.113.9:443", host), config.RuleOrigin{Kind: "list", List: list}, at.Add(after))
	}
	threats := func() []status.Blocked { return b.threats([]string{"bad"}, func(id string) string { return id }) }
	if threats() != nil {
		t.Fatal("threats before any")
	}
	add(0, "bad", "10.0.0.1:1000", "one.example")
	add(time.Second, "ads", "10.0.0.1:1001", "ads.example")
	add(2*time.Second, "bad", "10.0.0.1:1002", "two.example")
	first := threats()
	if len(first) != 2 || first[0].Host != "one.example" || first[1].Host != "two.example" || first[0].List != "bad" {
		t.Fatalf("threats = %+v", first)
	}
	add(30*time.Second, "bad", "10.0.0.1:1003", "one.example")
	if got := threats(); !slices.Equal(got, first) {
		t.Errorf("a threat that goes on changed the status within the minute: %+v", got)
	}
	add(61*time.Second, "bad", "10.0.0.1:1004", "one.example")
	if got := threats(); got[0].Count != 3 || !got[0].Last.Equal(at.Add(61*time.Second)) || got[0].ID != first[0].ID {
		t.Errorf("after a minute: %+v", got[0])
	}
}
