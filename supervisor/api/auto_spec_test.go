package api

import (
	"encoding/json"
	"testing"
)

func autoTunnels() []TunnelSpec {
	p := func(id, name, proto string) TunnelSpec {
		return TunnelSpec{ID: id, Name: name, Protocol: proto, Options: json.RawMessage(`{"type":"vless"}`)}
	}
	return []TunnelSpec{p("t1", "A", "vless"), p("t2", "B", "vless"), p("t3", "C", "trojan"), {ID: "t4", Name: "Work", Protocol: ProtocolOpenVPN, Profile: "x"}}
}

func TestAutoSpecValidation(t *testing.T) {
	ok := AutoSpec{Strategy: AutoFastest, Members: []string{"t1", "t2", "t3"}}
	if err := (Snapshot{Tunnels: autoTunnels(), Auto: &ok}).Validate(); err != nil {
		t.Fatalf("a good spec: %v", err)
	}
	mod := func(f func(a *AutoSpec)) *AutoSpec {
		a := ok
		a.Members = append([]string(nil), ok.Members...)
		f(&a)
		return &a
	}
	for name, a := range map[string]*AutoSpec{
		"unknown strategy":    mod(func(a *AutoSpec) { a.Strategy = "random" }),
		"sticky ttl too long": mod(func(a *AutoSpec) { a.Strategy = AutoSticky; a.StickyTTLSec = 86401 }),
		"one member":          mod(func(a *AutoSpec) { a.Members = []string{"t1"} }),
		"unknown member":      mod(func(a *AutoSpec) { a.Members = []string{"t1", "t9"} }),
		"a session member":    mod(func(a *AutoSpec) { a.Members = []string{"t1", "t4"} }),
		"a repeated member":   mod(func(a *AutoSpec) { a.Members = []string{"t1", "t1"} }),
		"active too big":      mod(func(a *AutoSpec) { a.ActiveCount = MaxAutoActive + 1 }),
		"negative tolerance":  mod(func(a *AutoSpec) { a.ToleranceMS = -1 }),
		"percent over 100":    mod(func(a *AutoSpec) { a.TolerancePct = 101 }),
		"interval too short":  mod(func(a *AutoSpec) { a.IntervalSec = 5 }),
		"timeout too long":    mod(func(a *AutoSpec) { a.TimeoutSec = 31 }),
		"bad address":         mod(func(a *AutoSpec) { a.URL = "ftp://example.com" }),
	} {
		if err := (Snapshot{Tunnels: autoTunnels(), Auto: a}).Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := (Snapshot{Tunnels: autoTunnels(), Auto: &ok, Proxy: &ProxySpec{Port: 7890}}).Validate(); err == nil {
		t.Error("auto select with the local proxy was accepted")
	}
	if err := (Snapshot{Tunnels: autoTunnels(), Auto: &ok, KillSwitch: true, Proxy: &ProxySpec{Port: 7890, LAN: true, Tun: true}}).Validate(); err != nil {
		t.Errorf("auto select and the kill switch with the proxy beside the tun: %v", err)
	}
	if err := (Snapshot{Tunnels: autoTunnels(), Auto: mod(func(a *AutoSpec) { a.IntervalSec = 0; a.URL = "http://cp.cloudflare.com/generate_204" })}).Validate(); err != nil {
		t.Errorf("defaults and an http address: %v", err)
	}
}
