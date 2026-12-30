package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/openvpn"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/supervisor/api"
)

// routingState is what the last snapshot said that route_test needs: the servers' names, the selected one, the default
// route and the switches that change the route rules. Servers are known by name even when the VPN is off, so a test can
// say where traffic would go once connected.
type routingState struct {
	known    bool
	tunnels  []api.TunnelSpec    // IDs and names are used; options and profiles are not kept
	bypass   map[string][]string // an OpenVPN tunnel's bypass (config.Tunnel.Bypass), by ID: read from its profile here
	selected string
	final    api.FinalSpec
	quic     bool
	stun     bool
	dnsOwn   bool // refuse encrypted DNS (Snapshot.BlockDNSBypass)
	ipv6     bool
	ordered  bool
	proxy    bool       // a local proxy, not the tun
	dns      config.DNS // only what decides a route: FakeIP, Hosts and MDNS
}

func (a *Supervisor) rememberRouting(s api.Snapshot) {
	ts := make([]api.TunnelSpec, len(s.Tunnels))
	bypass := map[string][]string{}
	for i, t := range s.Tunnels {
		ts[i] = api.TunnelSpec{ID: t.ID, Name: t.Name}
		if t.Protocol == api.ProtocolOpenVPN {
			if p, err := checkProfile([]byte(t.Profile)); err == nil { // like connect: a profile the engine refuses carries no traffic
				bypass[t.ID] = openvpn.Bypass(p)
			}
		}
	}
	var dns config.DNS
	if d := s.DNS; d != nil {
		dns = config.DNS{FakeIP: d.FakeIP, Hosts: d.Hosts, MDNS: d.MDNS}
	}
	a.mu.Lock()
	a.routing = routingState{known: true, tunnels: ts, bypass: bypass, selected: s.Selected, final: s.Final, quic: s.BlockQUIC && s.ListsOn, stun: s.BlockSTUN, dnsOwn: s.BlockDNSBypass, ipv6: s.BlockIPv6,
		ordered: s.Ordered, proxy: s.Proxy != nil && !s.Proxy.Tun, dns: dns}
	a.mu.Unlock()
}

// placeholderOptions stand in for a server's real options: the rule walk never starts a tunnel, it only needs the names to
// exist, so no profile, key or password is read for it.
var placeholderOptions = json.RawMessage(`{"type":"trojan","server":"example.invalid","server_port":443,"password":"x"}`)

// RouteTest says where a connection to a name or address would go by the lists and routes the engine has now (or would
// have once connected: servers need not be connected).
func (a *Supervisor) RouteTest(query string) (api.RouteResult, error) {
	a.mu.Lock()
	rs := a.routing
	a.mu.Unlock()
	if !rs.known {
		return api.RouteResult{}, errors.New("Splitroute hasn't sent its settings to the service yet")
	}
	lists := a.host.listsCopy()
	byName := map[string]string{}
	var names = map[string]string{} // ID → name, to say a server by its name
	cfg := config.Config{WorkDir: a.host.workDir, BlockQUIC: rs.quic, BlockSTUN: rs.stun, BlockDNSBypass: rs.dnsOwn, BlockIPv6: rs.ipv6, Ordered: rs.ordered, DNS: rs.dns}
	if rs.proxy {
		cfg.Inbound = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080} // only the mode matters: nothing listens
	}
	for _, t := range rs.tunnels {
		byName[strings.ToLower(t.Name)] = t.ID
		names[t.ID] = t.Name
		cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: t.ID, Name: t.Name, Protocol: "trojan", Options: placeholderOptions, Bypass: rs.bypass[t.ID]})
	}
	if len(cfg.Tunnels) == 0 {
		cfg.Tunnels = []config.Tunnel{{ID: "none", Name: "none", Protocol: "trojan", Options: placeholderOptions}}
	}
	cfg.Default = rs.selected
	if _, ok := names[cfg.Default]; !ok {
		cfg.Default = cfg.Tunnels[0].ID
	}
	if a.host.pooled() {
		// Only whether there is a pool matters here (a pool turns the default tunnel's bypass off: Config.Mode), not who is in it.
		cfg.Pool = &config.Pool{Strategy: "round_robin", Members: []string{cfg.Default}}
	}
	cfg.Final = config.Final{Action: rs.final.Action}
	if rs.final.Action == rules.Tunnel && rs.final.Tunnel != "" {
		if id, ok := byName[strings.ToLower(rs.final.Tunnel)]; ok {
			cfg.Final.Tunnel = id
		} else {
			cfg.Final = config.Final{Action: rules.Block} // like the engine: a server that isn't there never hands its traffic on
		}
	}
	for _, l := range lists {
		cl := config.List{ID: l.ID, Name: l.Name, Action: l.Action, Binary: l.Binary, IPs: l.IPs, Match: l.Match}
		if l.Action == rules.Tunnel && l.Tunnel != "" {
			if id, ok := byName[strings.ToLower(l.Tunnel)]; ok {
				cl.Tunnel = id
			} else {
				cl.Action = rules.Block
			}
		}
		cfg.Lists = append(cfg.Lists, cl)
	}
	a.host.mu.Lock()
	eng, _ := a.host.eng.(interface {
		Lookup(context.Context, string) ([]netip.Addr, error)
	})
	a.host.mu.Unlock()
	var lookup core.LookupFunc
	if eng != nil {
		lookup = func(name string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			return eng.Lookup(ctx, name)
		}
	}
	res, err := core.RouteTest(cfg, query, lookup)
	if err != nil {
		return api.RouteResult{}, err
	}
	return api.RouteResult{Kind: res.Kind, List: res.List, Action: res.Action, Tunnel: names[res.Tunnel], Notes: res.Notes, Address: res.Address, Unresolved: res.Unresolved}, nil
}

// exitURLs are asked, in this order, for the address the internet sees. Fixed here: the socket never names one.
var exitURLs = []string{"https://api.country.is/", "https://ipwho.is/"}

// exitV4URL has only an A record, so the server reaches it over IPv4. It names no country, so the address is then
// looked up at the services above (their address is part of the path, and only after it parsed as IPv4).
const exitV4URL = "https://api4.ipify.org/?format=json"

const exitMaxBody = 16 << 10

// exitIPv4 asks for the IPv4 address the internet sees, then its country; a failed country lookup leaves it out.
func exitIPv4(eng Engine) (api.ExitIP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	body, err := eng.Fetch(ctx, exitV4URL, exitMaxBody)
	cancel()
	if err != nil {
		return api.ExitIP{}, err
	}
	out, err := parseExit(body)
	if err != nil {
		return api.ExitIP{}, err
	}
	if ip, err := netip.ParseAddr(out.IP); err != nil || !ip.Is4() {
		return api.ExitIP{}, errors.New("the answer isn't an IPv4 address")
	}
	for _, u := range exitURLs {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		body, err := eng.Fetch(ctx, u+out.IP, exitMaxBody)
		cancel()
		if err != nil {
			continue
		}
		if e, err := parseExit(body); err == nil && e.IP == out.IP && e.Country != "" {
			out.Country = e.Country
			break
		}
	}
	return out, nil
}

// exitInfoURL also names the network that owns an address (its path is the address).
const exitInfoURL = "https://ipwho.is/"

// withProvider names the network of the address when the service that answered didn't: one more, best-effort, request.
func withProvider(eng Engine, e api.ExitIP) api.ExitIP {
	if e.Provider != "" || e.IP == "" {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if body, err := eng.Fetch(ctx, exitInfoURL+e.IP, exitMaxBody); err == nil {
		if x, err := parseExit(body); err == nil && x.IP == e.IP {
			e.Provider = x.Provider
		}
	}
	return e
}

// ExitIP asks for the address the internet sees through the selected server, and its country; an answer is kept for the status.
func (a *Supervisor) ExitIP() (api.ExitIP, error) {
	tunnel := a.host.defaultTunnel()
	e, err := a.lookupExit()
	if err == nil {
		a.exit.note(tunnel, e)
	}
	return e, err
}

// lookupExit is the lookup itself, with the network's name added when it can be found.
func (a *Supervisor) lookupExit() (api.ExitIP, error) {
	e, err := a.lookupExitAddress()
	if err != nil {
		return e, err
	}
	a.host.mu.Lock()
	eng := a.host.eng
	a.host.mu.Unlock()
	if eng == nil {
		return e, nil
	}
	return withProvider(eng, e), nil
}

// lookupExitAddress asks for the address and the country.
func (a *Supervisor) lookupExitAddress() (api.ExitIP, error) {
	a.host.mu.Lock()
	eng := a.host.eng
	v4 := a.host.blockIPv6
	a.host.mu.Unlock()
	if eng == nil {
		return api.ExitIP{}, errors.New("The connection is off")
	}
	if v4 {
		// With Block IPv6 on, show an IPv4 address: the server may reach a dual-stack service over IPv6 and report that.
		if e, err := exitIPv4(eng); err == nil {
			return e, nil
		}
	}
	var last error
	for _, u := range exitURLs {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		body, err := eng.Fetch(ctx, u, exitMaxBody)
		cancel()
		if err != nil {
			last = err
			continue
		}
		if e, err := parseExit(body); err == nil {
			return e, nil
		} else {
			last = err
		}
	}
	return api.ExitIP{}, fmt.Errorf("couldn't look up the address: %w", last)
}

// asNumber is the first network number among vs: a number, or text that starts with "AS24940".
func asNumber(vs ...any) uint32 {
	for _, v := range vs {
		switch v := v.(type) {
		case float64:
			if v > 0 && v <= math.MaxUint32 {
				return uint32(v)
			}
		case string:
			word, _, _ := strings.Cut(v, " ")
			if d, ok := strings.CutPrefix(word, "AS"); ok {
				if n, err := strconv.ParseUint(d, 10, 32); err == nil {
					return uint32(n)
				}
			}
		}
	}
	return 0
}

// parseExit reads the answer of an address service: {"ip": …, "country": "FI"} or {"ip": …, "country_code": "FI", …}.
// Only an address and a two-letter code leave this function, whatever else the answer holds.
func parseExit(body []byte) (api.ExitIP, error) {
	var v struct {
		IP           string `json:"ip"`
		Country      string `json:"country"`
		CountryCode  string `json:"country_code"`
		Org          string `json:"org"`          // ipapi.co, ipinfo.io
		Organization string `json:"organization"` // api.ip.sb
		ISP          string `json:"isp"`
		ASN          any    `json:"asn"` // 24940 or "AS24940"
		Connection   struct {
			ASN uint32 `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"` // ipwho.is
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return api.ExitIP{}, errors.New("the answer isn't what was expected")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(v.IP))
	if err != nil {
		return api.ExitIP{}, errors.New("the answer has no address")
	}
	out := api.ExitIP{IP: ip.Unmap().String(), Provider: providerKey(strings.Join([]string{v.Org, v.Organization, v.ISP, v.Connection.Org, v.Connection.ISP}, " "))}
	if out.ASN = v.Connection.ASN; out.ASN == 0 {
		out.ASN = asNumber(v.ASN, v.Org) // ipinfo.io puts it before the name: "AS24940 Hetzner Online GmbH"
	}
	for _, c := range []string{v.CountryCode, v.Country} {
		if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
			out.Country = c
			break
		}
	}
	return out, nil
}
