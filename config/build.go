package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
)

// goos is the system the engine runs on (a variable so a test can build for another).
var goos = runtime.GOOS

// Routing, in order: sniff, DNS hijack (tun mode), private addresses direct,
// block lists, direct lists, tunnel lists, then the default tunnel. First match
// wins, so block beats direct beats tunnel. With Config.Ordered the lists apply in
// their own order and the private addresses get no rule of their own: a list
// routes them.
//
// A tunnel list whose tunnel isn't connected is not sent anywhere else: the
// tunnel's endpoint refuses the connection.
//
// Everything that names no tunnel (the final route, and lists with no tunnel of
// their own) goes to one selector, SelectorTag, whose members are all the tunnels.
// Which member it uses is chosen at run time (Engine.Select), not here: Build's
// output does not depend on Config.Default, so changing the default tunnel is a
// switch of the selector, never a restart.

func TunnelTag(id string) string { return "t-" + id }

// TunnelID is the tunnel a tag from TunnelTag names.
func TunnelID(tag string) string { return strings.TrimPrefix(tag, "t-") }

// PoolTag is the outbound that spreads connections over auto select's servers (see Config.Pool). It is in every build.
const PoolTag = "pool"

// PoolType is its sing-box type, registered by the engine.
const PoolType = "splitroute-pool"

// stlsTag is the ShadowTLS outbound a server goes through. A tunnel ID has no "/", so no other tag can be this one, and the host
// maps an error naming it back to the server (see the daemon's badTunnelRE).
func stlsTag(id string) string { return "stls/" + TunnelTag(id) }

// CachePath is sing-box's cache file, inside the work directory.
func CachePath(workDir string) string { return filepath.Join(workDir, "cache.db") }

// SelectorTag is the selector outbound that carries all traffic with no tunnel of its own.
const SelectorTag = "selected"

// TunAddress is the tun's address and TunDNSAddr the next one in its /30: the address the system's resolver is pointed at. It is
// not the tun's own, because a packet to a local address goes over loopback and never enters the tun. platform/killswitch/pf.go
// hardcodes the subnet (172.19.0.0/30).
const (
	TunAddress = "172.19.0.1/30"
	TunDNSAddr = "172.19.0.2"

	tunAddress6 = "fdfe:dcba:9876::1/126"
)

// bootstrapTag is the DNS server that finds proxy tunnels' servers by name: a chain (ChainDNSType) of BootstrapMembers.
const bootstrapTag = "dns-bootstrap"

// ChainDNSType is the sing-box type of a DNS server that asks its members in turn and takes the first usable answer, registered by
// the engine.
const ChainDNSType = "splitroute-chain"

// BootstrapMembers are the public resolvers proxy servers' names are asked of, direct, in this order (Hiddify's direct DNS group):
// plain UDP first, then TCP, then encrypted ones whose handshake is fragmented so a filter reading the server name misses it. A member
// that fails or gives a block-page answer hands over to the next.
var BootstrapMembers = []map[string]any{
	{"type": "udp", "server": "1.1.1.1"},
	{"type": "udp", "server": "8.8.8.8"},
	{"type": "tcp", "server": "1.1.1.1"},
	{"type": "https", "server": "1.1.1.1", "path": "/dns-query", "tls": map[string]any{"enabled": true, "server_name": "cloudflare-dns.com", "fragment": true}},
	{"type": "https", "server": "8.8.8.8", "path": "/dns-query", "tls": map[string]any{"enabled": true, "server_name": "dns.google", "fragment": true}},
	{"type": "tls", "server": "1.1.1.1", "tls": map[string]any{"enabled": true, "server_name": "cloudflare-dns.com", "fragment": true}},
}

// bootstrapServers are the bootstrap chain and its members, as DNS servers of the built config.
func bootstrapServers() []map[string]any {
	tags := make([]string, len(BootstrapMembers))
	out := make([]map[string]any, 0, len(BootstrapMembers)+1)
	for i, m := range BootstrapMembers {
		tags[i] = fmt.Sprintf("%s-%d", bootstrapTag, i+1)
		s := maps.Clone(m)
		s["tag"] = tags[i]
		out = append(out, s)
	}
	return append(out, map[string]any{"type": ChainDNSType, "tag": bootstrapTag, "servers": tags})
}

// fakeTag is the FakeIP DNS server (tun mode).
const fakeTag = "dns-fake"

// dnsSelectorTag is the DNS server that resolves through the selector.
const dnsSelectorTag = "dns-selected"

// DirectTag is the DNS server that resolves on the physical network (direct lists, and the final route when it is direct): a live
// resolver (LiveDNSType) of DNS.DirectList, with no tunnel behind it.
const DirectTag = "dns-direct"

// SystemDNSType is the sing-box type of the DNS server for config.ResolverSystem, registered by the engine.
const SystemDNSType = "splitroute-system"

// LiveDNSType is the DNS server type of the resolver the tunnels use; only the engine (package core) can build one.
const LiveDNSType = "splitroute-live"

// pushedTag is the DNS server that asks the resolvers an OpenVPN server pushed, through that tunnel. Which resolvers they are is
// known only once the session is up and can change during it; sing-box follows that by itself, so a change is never a restart.
func pushedTag(id string) string { return "dns-pushed-" + TunnelTag(id) }

// The modes: what the engine switches at run time instead of restarting. sing-box matches a rule's clash_mode against the one
// current mode, so the final route and the default tunnel's resolver are the same one value (Config.Mode).
//
// Every mode name has the same length (ModeName pads it). sing-box keeps the mode in a plain string that rule matching reads while
// SetMode writes it; a read torn between the old and the new string can then only be one of them, never bytes past the end.
var (
	ModeDirect  = ModeName("direct")  // the final route is direct (and names resolve on the physical network)
	ModeBlock   = ModeName("block")   // the final route is blocked
	ModeNeutral = ModeName("neutral") // the selector carries everything and the settings' resolver is asked; a rule names it so sing-box knows it
)

// modeWidth is longer than any mode: "f:" or "t:" and a tunnel ID (at most 32 bytes).
const modeWidth = 64

// ModeName pads a mode name to the one length every mode has.
func ModeName(s string) string {
	if len(s) >= modeWidth {
		return s
	}
	return s + strings.Repeat("~", modeWidth-len(s))
}

func finalMode(id string) string    { return ModeName("f:" + id) }
func selectedMode(id string) string { return ModeName("t:" + id) }

// bypassMode is selectedMode for a default tunnel with Bypass and no Pool: the same resolvers, and its bypass rule on.
func bypassMode(id string) string { return ModeName("b:" + id) }

// Mode is the run-time state of c that Build leaves out of the sing-box config, as a mode name: the final route, and, when the
// final route is the default tunnel and that tunnel has server DNS, which tunnel's resolvers to ask first, or when it alone carries
// the final route (no Pool) and has Bypass, that its bypass applies. Build emits a rule for
// every value this can return, so switching between them never needs a new config.
func (c Config) Mode() string {
	switch c.Final.Action {
	case rules.Direct:
		return ModeDirect
	case rules.Block:
		return ModeBlock
	}
	if c.Final.Tunnel != "" {
		return finalMode(c.Final.Tunnel)
	}
	if len(c.Tunnels) > 0 {
		id := c.DefaultID()
		for _, t := range c.Tunnels {
			if t.ID == id && len(t.Bypass) > 0 && c.Pool == nil {
				return bypassMode(id)
			}
			if t.ID == id && c.asksPushed(t) {
				return selectedMode(id)
			}
		}
	}
	return ModeNeutral
}

// DefaultID is the tunnel that carries traffic no list names: Config.Default, or the first tunnel.
func (c Config) DefaultID() string {
	if c.Default != "" {
		return c.Default
	}
	return c.Tunnels[0].ID
}

// UsesServerDNS reports whether t asks the DNS resolvers its OpenVPN server pushes (the default) and not the settings' resolver.
func (t Tunnel) UsesServerDNS() bool { return t.Protocol == "openvpn" && !t.NoServerDNS }

// asksPushed reports whether the final route through t asks the resolvers its server pushes: not with WARP after the servers, where the
// server must not see the names.
func (c Config) asksPushed(t Tunnel) bool {
	return t.UsesServerDNS() && (c.Warp == nil || !c.Warp.After)
}

// Build returns the sing-box config for c. It is pure and deterministic, and it
// does not depend on any list's entries (they live in rule-set files), so
// Reload can tell a change that needs a restart from one that doesn't by
// comparing two Build results.
func Build(c Config) ([]byte, error) {
	built, _, err := BuildRoutes(c)
	return built, err
}

// RuleOrigin says what a route rule of the built config stands for: Kind is "list" (List is its ID), "local" (the LAN kept direct),
// "bypass" (Tunnel.Bypass), "stun", "dns_bypass", "ipv6" or "quic" (what BlockSTUN, BlockDNSBypass, BlockIPv6 and BlockQUIC refuse), or
// "default" (the final route, and the engine's own rules).
type RuleOrigin struct{ Kind, List string }

// BuildRoutes is Build, and where each of its route rules comes from, by the rule's index.
func BuildRoutes(c Config) ([]byte, []RuleOrigin, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	dir := ruleset.Dir(c.WorkDir)

	// A tunnel with server DNS answers through its pushed resolvers while it has any, and through the settings' resolver (still
	// inside the tunnel) while it has none or they fail.
	serverDNS := map[string]bool{}
	for _, t := range c.Tunnels {
		serverDNS[t.ID] = t.UsesServerDNS()
	}

	var endpoints []map[string]any
	var endpointTags []string
	outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
	// The resolver the tunnels use (DNS.Remote and DNS.Type): one for the selector and one through each tunnel. It is a transport of
	// the engine's own ("splitroute-live") that holds the real one, so a change of address or protocol is a swap inside the running
	// engine and not part of this config.
	// The resolver's own name, when it is one, is looked up like a proxy server's: by the bootstrap resolver, outside every tunnel.
	remoteServer := func(tag, detour string) map[string]any {
		return map[string]any{"type": LiveDNSType, "tag": tag, "detour": detour, "resolver": bootstrapTag}
	}
	// What names no tunnel goes to the selector, or into WARP when that comes after the servers (and through the selector from there).
	main := SelectorTag
	plain := false // whether something goes through plainTag
	if c.Warp != nil {
		o, err := c.Warp.endpoint(c)
		if err != nil {
			return nil, nil, err
		}
		endpoints, endpointTags = append(endpoints, o), append(endpointTags, WarpTag)
		plain = o["detour"] == plainTag
		if c.Warp.After {
			main = WarpTag
		} else {
			outbounds = append(outbounds, map[string]any{"type": "selector", "tag": warpHopTag, "outbounds": []string{WarpTag}})
		}
	}
	dnsServers := []map[string]any{{"type": "local", "tag": "local"}, remoteServer(dnsSelectorTag, main),
		{"type": LiveDNSType, "tag": DirectTag, "direct": true, "resolver": bootstrapTag}}
	// The servers' own names are looked up here: direct (not through a tunnel, which isn't up yet), public resolvers in turn.
	dnsServers = append(dnsServers, bootstrapServers()...)
	members := make([]string, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		p := protocols[t.Protocol]
		o, err := t.options(p)
		if err != nil {
			return nil, nil, fmt.Errorf("tunnel %q: %w", t.ID, err)
		}
		// options() has validated the engine-owned "shadowtls" object; it is not a sing-box key, so it leaves the options here and
		// becomes an outbound of its own that this server goes through.
		stls, _ := checkShadowTLS(t.Protocol, o)
		delete(o, "shadowtls")
		applyFingerprint(t.Protocol, o, c.TLSFingerprint)
		applyFragment(t.Protocol, o, c.TLSFragment, c.TLSRecordFragment)
		o["tag"] = TunnelTag(t.ID)
		resolver := "local" // the server's own name must not need a tunnel
		// An endpoint (OpenVPN, WireGuard) keeps the system resolver, except on Android: there it has no resolv.conf to read, and the
		// engine's "local" resolver falls back to [::1]:53 and never finds the server.
		// Beside another engine's tun the system's resolver may answer through that one, with a fake address too.
		if !p.endpoint || goos == "android" || c.Inbound.Mode == "none" {
			resolver = bootstrapTag
		}
		// The detour is the engine's: Via was checked (CheckChains) and detour in options is refused at any depth. A server with a
		// detour leaves its own name to the hop (sing-box resolves it locally only when a domain_resolver is set).
		hop := ""
		if t.Via != "" {
			hop = TunnelTag(t.Via)
		}
		beforeWarp := t.Via == "" && c.Warp != nil && !c.Warp.After // the first hop of a chain goes through WARP
		if stls != nil {
			// sing-box reads the key without regard to case, so the server's address is read the same way here.
			server, _ := getFold(o, "server")
			port, _ := getFold(o, "server_port")
			front := map[string]any{"type": "shadowtls", "tag": stlsTag(t.ID), "server": server, "server_port": port, "version": stls.Version,
				"tls": map[string]any{"enabled": true, "server_name": stls.ServerName}}
			if stls.Password != "" {
				front["password"] = stls.Password
			}
			if hop != "" {
				front["detour"] = hop
			} else {
				front["domain_resolver"] = resolver
				if beforeWarp {
					front["detour"] = warpHopTag
				}
			}
			outbounds = append(outbounds, front)
			hop = stlsTag(t.ID)
		}
		if hop != "" {
			o["detour"] = hop
		} else {
			// With WARP before it the server's name is still looked up outside, like WARP's own address: WARP would ask the tunnels.
			o["domain_resolver"] = resolver
			if beforeWarp {
				o["detour"] = warpHopTag
			} else if t.Protocol == "masque" {
				splitMASQUE(c, o)
				plain = plain || o["detour"] == plainTag
			}
		}
		engineOptions(t, o, resolver)
		if p.endpoint {
			o["system"] = false // only the engine's tun creates a device
			endpoints = append(endpoints, o)
			endpointTags = append(endpointTags, TunnelTag(t.ID))
		} else {
			outbounds = append(outbounds, o)
		}
		members = append(members, TunnelTag(t.ID))
		dnsServers = append(dnsServers, remoteServer("dns-"+TunnelTag(t.ID), TunnelTag(t.ID)))
		if serverDNS[t.ID] {
			dnsServers = append(dnsServers, map[string]any{"type": "openvpn", "tag": pushedTag(t.ID), "endpoint": TunnelTag(t.ID),
				"accept_default_resolvers": true, "accept_search_domain": true})
		}
	}
	// interrupt_exist_connections: after a switch, connections that were open
	// through the old tunnel are closed, so nothing keeps using it.
	// The pool has every tunnel as a candidate, whatever the settings: whether it carries traffic is the selector's choice, made while
	// the engine runs (Config.Pool), so Build's output never depends on it.
	if plain {
		outbounds = append(outbounds, map[string]any{"type": PlainType, "tag": plainTag})
	}
	outbounds = append(outbounds, map[string]any{"type": PoolType, "tag": PoolTag, "outbounds": members})
	outbounds = append(outbounds, map[string]any{"type": "selector", "tag": SelectorTag, "outbounds": append(slices.Clone(members), PoolTag), "interrupt_exist_connections": true})

	tun := c.Inbound.Mode == "" || c.Inbound.Mode == "tun"
	proxy := c.Inbound.Port != 0 // the proxy listens, in the tun's place or beside it
	var routeRules []map[string]any
	if proxy {
		if r := c.DNS.resolveLocalNames(); r != nil {
			routeRules = append(routeRules, r) // first: the rules after it see the address
		}
		routeRules = append(routeRules, sharedProxyRules(c.Inbound)...)
	}
	if len(endpointTags) > 0 {
		// A VPN's other side can open connections to this device's address in it, which sing-box takes to the loopback, and to anything
		// this device reaches: nothing may come in through a tunnel.
		routeRules = append(routeRules, map[string]any{"inbound": endpointTags, "action": "reject"})
	}
	routeRules = append(routeRules, map[string]any{"action": "sniff"})
	if c.BlockSTUN { // right after the sniff that names the protocol, before any list can send a STUN probe anywhere
		routeRules = append(routeRules, map[string]any{"protocol": "stun", "action": "reject"})
	}
	dnsBypass := [2]int{} // the first of BlockDNSBypass's rules, and the one after the last
	if tun {
		routeRules = append(routeRules,
			map[string]any{"protocol": "dns", "action": "hijack-dns"})
		switch {
		case !c.Ordered:
			// Strict routing sends the LAN into the tunnel too; keep it local.
			routeRules = append(routeRules, map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"})
		case c.BlockIPv6:
			// The lists route the LAN, but IPv6 is refused below: the local network's own IPv6 stays local, the one place it can go.
			routeRules = append(routeRules, map[string]any{"ip_is_private": true, "ip_version": 6, "action": "route", "outbound": "direct"})
		}
		if c.BlockIPv6 { // after the LAN rule: the local network's own IPv6 stays local
			routeRules = append(routeRules, map[string]any{"ip_version": 6, "action": "reject"})
		}
		if c.BlockDNSBypass { // before the lists: one that sends a resolver direct must not open the way around
			dnsBypass[0] = len(routeRules)
			routeRules = append(routeRules, dnsBypassRules()...)
			dnsBypass[1] = len(routeRules)
		}
	}
	ruleSets, dnsRules := []map[string]any{}, []map[string]any{}
	if tun && c.BlockIPv6 {
		// What applications ask (through the hijack): no IPv6 address for any name. A lookup the engine makes for a
		// server's name names its resolver and skips these rules, so servers on IPv6-only networks are still found.
		dnsRules = append(dnsRules, map[string]any{"query_type": []string{"AAAA"}, "action": "predefined", "rcode": "NOERROR"})
	}
	if tun && c.BlockDNSBypass {
		dnsRules = append(dnsRules, noBrowserDNS())
	}
	localServers, localRules := c.DNS.localNames()
	dnsServers, dnsRules = append(dnsServers, localServers...), append(dnsRules, localRules...)
	// Apple devices ask over and over which services are announced for their own networks' addresses. No DNS server knows, and through a
	// tunnel the question told the server about the local network and often waited until it timed out: answered here.
	dnsRules = append(dnsRules, map[string]any{"domain_regex": []string{`^(b|db|r|dr|lb)\._dns-sd\._udp\..+\.(in-addr|ip6)\.arpa$`}, "action": "predefined", "rcode": "NXDOMAIN"})
	with := func(cond, extra map[string]any) map[string]any {
		r := map[string]any{}
		if cond["type"] == "logical" || cond["invert"] == true {
			// What extra matches by goes beside such a condition, not into it.
			match, action := map[string]any{}, map[string]any{}
			for k, v := range extra {
				if k == "query_type" || k == "match_response" || k == "response_rcode" {
					match[k] = v
				} else {
					action[k] = v
				}
			}
			if len(match) > 0 {
				cond = map[string]any{"type": "logical", "mode": "and", "rules": []map[string]any{cond, match}}
			}
			extra = action
		}
		for k, v := range cond {
			r[k] = v
		}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	// FakeIP (tun mode, when asked for): a name that resolves through a tunnel is answered at once with a fake address, for A and AAAA only (the
	// transport refuses other types, which fall through to the real resolver). The engine's own lookups skip this server, so they
	// reach the rules after it: an OpenVPN endpoint dialing a name uses the pushed resolvers or the tunnel's, never a fake address.
	fake := tun && c.DNS.FakeIP
	if fake {
		rng := c.DNS.FakeIPRange
		if rng == "" {
			rng = DefaultFakeIPRange
		}
		dnsServers = append(dnsServers, map[string]any{"type": "fakeip", "tag": fakeTag, "inet4_range": rng})
	}
	fakeFirst := func(cond map[string]any) {
		if fake {
			dnsRules = append(dnsRules, with(cond, map[string]any{"query_type": []string{"A", "AAAA"}, "action": "route", "server": fakeTag}))
		}
	}
	// pushedFirst asks tunnel id's pushed resolvers for the queries cond matches and answers with the result when it is NOERROR;
	// any other answer, or none, leaves the query to the rules after it.
	evals := 0
	pushedFirst := func(cond map[string]any, id string) {
		evals++
		tag := fmt.Sprintf("%s-%d", pushedTag(id), evals) // sing-box wants every evaluate tag unique
		dnsRules = append(dnsRules,
			with(cond, map[string]any{"action": "evaluate", "server": pushedTag(id), "tag": tag}),
			with(cond, map[string]any{"match_response": tag, "response_rcode": "NOERROR", "action": "respond"}))
	}
	// viaTunnel sends the queries cond matches to tunnel id's resolver: its pushed one first when it has server DNS, else, and for
	// any other answer or none, the settings' resolver through the same tunnel.
	viaTunnel := func(cond map[string]any, id string) {
		fakeFirst(cond)
		if serverDNS[id] {
			pushedFirst(cond, id)
		}
		dnsRules = append(dnsRules, with(cond, map[string]any{"action": "route", "server": "dns-" + TunnelTag(id)}))
	}
	declare := func(tag, path string) string {
		format := "source"
		if strings.HasSuffix(path, ".srs") {
			format = "binary"
		}
		ruleSets = append(ruleSets, map[string]any{"type": "local", "tag": tag, "format": format, "path": path})
		return tag
	}
	if c.UsesNetworkType() && !NativeNetworkType() {
		for _, k := range NetworkTypes {
			declare(NetworkSet(k), ruleset.Path(dir, NetworkSet(k)))
		}
	}
	// Unordered, the lists go by action, block beating direct beating tunnel; ordered, in one pass in their own order.
	tiers := []rules.Action{rules.Block, rules.Direct, rules.Tunnel}
	if c.Ordered {
		tiers = []rules.Action{""}
	}
	var byAddress []map[string]any // the route rules of the lists that hold addresses, in the order they apply
	var byAddressIDs []string      // the list of each
	listOf := map[int]string{}     // a route rule's index → its list's ID
	for _, tier := range tiers {
		for _, l := range c.Lists {
			if tier != "" && l.Action != tier {
				continue
			}
			// A list is a rule-set file and/or route-level conditions (RouteMatch). Only a list with a file declares a rule-set and
			// has a names-only twin for the DNS rules.
			hasSet := l.Match == nil || l.Match.HasSet
			var tag string
			if hasSet {
				mainPath := ruleset.Path(dir, l.ID)
				if l.Binary {
					mainPath = ruleset.BinaryPath(dir, l.ID)
				}
				tag = declare(l.ID, mainPath)
			}
			add := func(extra map[string]any) {
				r := matchRule(l.Match, tag)
				for k, v := range extra {
					r[k] = v
				}
				listOf[len(routeRules)] = l.ID
				routeRules = append(routeRules, r)
				if l.IPs {
					byAddress, byAddressIDs = append(byAddress, r), append(byAddressIDs, l.ID)
				}
			}
			dnsCond := func() map[string]any {
				twin := ""
				if hasSet {
					twin = l.ID + "-dns"
				}
				cond := dnsMatch(l.Match, twin)
				if cond != nil && hasSet {
					declare(twin, ruleset.DNSPath(dir, l.ID))
				}
				return cond
			}
			switch l.Action {
			case rules.Block:
				add(map[string]any{"action": "reject"})
			case rules.Direct:
				add(map[string]any{"action": "route", "outbound": "direct"})
				// Names the user wants direct resolve on the physical network (right answers
				// for local services); everything else resolves through the tunnel.
				if cond := dnsCond(); cond != nil {
					dnsRules = append(dnsRules, with(cond, map[string]any{"action": "route", "server": DirectTag}))
				}
			case rules.Tunnel:
				target := main
				if l.Tunnel != "" {
					target = TunnelTag(l.Tunnel)
				}
				add(map[string]any{"action": "route", "outbound": target})
				if l.Tunnel != "" { // the selector's resolver is the final one anyway
					if cond := dnsCond(); cond != nil {
						viaTunnel(cond, l.Tunnel)
					}
				}
			}
		}
	}

	// A tunnel's bypass (Tunnel.Bypass) after every list, so a list still decides what it names: only what would take the final
	// route through that tunnel goes direct instead. Before the QUIC rule: going direct, QUIC is fine.
	for _, t := range c.Tunnels {
		if len(t.Bypass) == 0 {
			continue
		}
		for _, mode := range []string{finalMode(t.ID), bypassMode(t.ID)} {
			routeRules = append(routeRules, map[string]any{"clash_mode": mode, "ip_cidr": t.Bypass, "action": "route", "outbound": "direct"})
		}
	}

	// A connection that arrives by name (a proxy's, or a fake address turned back into its name) matches no address above. One that
	// no list matched is looked up, by the DNS rules like an application's own query, and the lists with addresses are checked again.
	// The outbound is then handed the addresses, and a name that can't be looked up fails, both as in a tun without FakeIP, where the
	// application looks the name up itself. IPv4 first: a server without IPv6 can't reach the other.
	if len(byAddress) > 0 && (proxy || fake) {
		routeRules = append(routeRules, map[string]any{"action": "resolve", "strategy": "prefer_ipv4"})
		for i, id := range byAddressIDs {
			listOf[len(routeRules)+i] = id
		}
		routeRules = append(routeRules, byAddress...)
	}

	// QUIC no list matched is refused, after every list: a flow whose name was read already matched a list above
	// (and QUIC to a listed server goes where its list says), so only the unreadable or unlisted is turned away.
	if c.BlockQUIC {
		routeRules = append(routeRules, map[string]any{"network": "udp", "port": 443, "action": "reject"})
	}

	// The final route (what no list matched) is not part of the config: it is a mode (Config.Mode) the engine switches at run time,
	// so changing it, like changing the default tunnel, restarts nothing. Until a mode is set the selector carries it.
	routeRules = append(routeRules,
		map[string]any{"clash_mode": ModeDirect, "action": "route", "outbound": "direct"},
		map[string]any{"clash_mode": ModeBlock, "action": "reject"},
		map[string]any{"clash_mode": ModeNeutral, "action": "route", "outbound": main})
	dnsRules = append(dnsRules, map[string]any{"clash_mode": ModeDirect, "action": "route", "server": DirectTag}) // it resolves on the physical network too
	for _, t := range c.Tunnels {
		routeRules = append(routeRules, map[string]any{"clash_mode": finalMode(t.ID), "action": "route", "outbound": TunnelTag(t.ID)})
		viaTunnel(map[string]any{"clash_mode": finalMode(t.ID)}, t.ID)
	}
	fakeFirst(map[string]any{"clash_mode": ModeNeutral})
	for _, t := range c.Tunnels { // the default tunnel is final: its pushed resolvers first, then the selector's
		modes := []string{}
		pushed := c.asksPushed(t)
		if pushed {
			modes = append(modes, selectedMode(t.ID))
		}
		if len(t.Bypass) > 0 {
			modes = append(modes, bypassMode(t.ID))
		}
		for _, m := range modes {
			fakeFirst(map[string]any{"clash_mode": m})
			if pushed {
				pushedFirst(map[string]any{"clash_mode": m}, t.ID)
			}
		}
	}

	level := c.Log.Level
	if level == "" {
		level = "info"
	}
	route := map[string]any{
		"default_domain_resolver": "local",
		// Live connections names the program of each connection. It is looked for as the connection opens: a program that sends one
		// packet has closed its socket a moment later, and then nothing says whose it was.
		"find_process": true,
		"rules":        routeRules,
		"rule_set":     ruleSets,
		"final":        main,
	}
	var inbounds []map[string]any
	if c.Inbound.Mode != "proxy" {
		// The engine's own sockets (to the tunnels' servers) must not enter its tun, or the one of the engine it runs beside.
		route["auto_detect_interface"] = true
	}
	if tun {
		addresses := []string{TunAddress}
		if c.BlockIPv6 {
			addresses = append(addresses, tunAddress6) // so the system sends IPv6 into the tun, to be refused
		}
		stack := c.Inbound.Stack
		if stack == "" {
			stack = "system"
		}
		inbound := map[string]any{"type": "tun", "tag": tunTag, "address": addresses, "auto_route": true, "strict_route": true, "stack": stack}
		if c.Inbound.MTU != 0 {
			inbound["mtu"] = c.Inbound.MTU
		}
		if goos == "android" && len(c.ExcludeApps) > 0 {
			inbound["exclude_package"] = c.ExcludeApps
		}
		if len(c.TunExclude) > 0 {
			inbound["route_exclude_address"] = c.TunExclude
		}
		c.UDPNAT.apply(inbound)
		inbounds = append(inbounds, inbound)
	}
	if proxy {
		listen := func(typ, tag string, port int) {
			inbound := map[string]any{"type": typ, "tag": tag, "listen": c.Inbound.Listen, "listen_port": port}
			if c.Inbound.User != "" {
				inbound["users"] = []map[string]any{{"username": c.Inbound.User, "password": c.Inbound.Pass}}
			}
			inbounds = append(inbounds, inbound)
		}
		listen("mixed", proxyTags[0], c.Inbound.Port)
		if c.Inbound.HTTPPort != 0 {
			listen("http", proxyTags[1], c.Inbound.HTTPPort)
		}
	}
	dns := map[string]any{"servers": dnsServers, "rules": dnsRules, "final": dnsSelectorTag}
	if c.DNS.NoCache {
		dns["disable_cache"] = true
	}
	if c.DNS.CacheSize != 0 {
		dns["cache_capacity"] = c.DNS.CacheSize
	}
	if c.DNS.Stale {
		dns["optimistic"] = true
	}
	cfg := map[string]any{
		"log": map[string]any{"level": level, "timestamp": true},
		// Servers' certificates are checked against Chrome's root list, not the system's: a stale or odd OS store (an old macOS) must not
		// fail a handshake a browser would accept.
		"certificate": map[string]any{"store": "chrome"},
		"dns":         dns,
		"inbounds":    inbounds,
		"outbounds":   outbounds,
		"route":       route,
		// sing-box turns a cache file on by itself when the host passes a log writer (the
		// engine does), and without a path it opens "cache.db" in the working directory:
		// "/" for a service under launchd, which is read-only. So the path is always ours.
		// It would also keep the selector's last choice; Engine.start removes the file first.
		// store_fakeip keeps the name behind each fake address across an engine restart (the route refuses a fake address it has no name for).
		"experimental": map[string]any{"cache_file": map[string]any{"enabled": true, "path": CachePath(c.WorkDir), "store_fakeip": fake}},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	origins := make([]RuleOrigin, len(routeRules))
	for i, r := range routeRules {
		switch id, ok := listOf[i]; {
		case ok:
			origins[i] = RuleOrigin{Kind: "list", List: id}
		case i >= dnsBypass[0] && i < dnsBypass[1]:
			origins[i].Kind = "dns_bypass"
		case r["ip_is_private"] != nil:
			origins[i].Kind = "local"
		case r["ip_cidr"] != nil:
			origins[i].Kind = "bypass"
		case r["action"] == "reject" && r["protocol"] == "stun":
			origins[i].Kind = "stun"
		case r["action"] == "reject" && r["ip_version"] == 6:
			origins[i].Kind = "ipv6"
		case r["action"] == "reject" && r["network"] == "udp":
			origins[i].Kind = "quic"
		default:
			origins[i].Kind = "default"
		}
	}
	built, err := json.Marshal(cfg)
	return built, origins, err
}

const tunTag = "tun-in"

// proxyTags are the proxy's inbounds: SOCKS and HTTP, and HTTP alone. The supervisor knows a proxy that can't listen by their common start.
var proxyTags = []string{"proxy-in", "proxy-in-http"}

// sharedProxyRules guard a proxy other devices can reach; none for one on the loopback. Another device never gets to this one's loopback,
// where services trust whoever connects (a name that resolves there is not caught: names are not looked up for this). Without a login only
// private addresses are served, so a machine with a public address is not an open proxy to the internet.
func sharedProxyRules(in Inbound) []map[string]any {
	if ip := net.ParseIP(in.Listen); ip == nil || ip.IsLoopback() {
		return nil
	}
	and := func(a, b map[string]any) map[string]any {
		return map[string]any{"type": "logical", "mode": "and", "rules": []map[string]any{a, b}, "action": "reject"}
	}
	out := []map[string]any{and(
		map[string]any{"inbound": proxyTags, "ip_cidr": []string{"127.0.0.0/8", "0.0.0.0/8", "::/127", "::ffff:127.0.0.0/104"}, "domain": []string{"localhost"}, "domain_suffix": []string{".localhost"}},
		map[string]any{"source_ip_cidr": []string{"127.0.0.0/8", "::1/128"}, "invert": true})}
	if in.User == "" {
		out = append(out, and(map[string]any{"inbound": proxyTags}, map[string]any{"source_ip_is_private": true, "invert": true}))
	}
	return out
}

// matchRule is the condition of a list's route rule: its rule-set, plus the route-level fields of m (nil: the rule-set alone).
// "and" is one rule whose fields must all match; "or" is a logical rule over one rule per field; Invert negates the whole.
func matchRule(m *RouteMatch, setTag string) map[string]any {
	if m == nil {
		return map[string]any{"rule_set": []string{setTag}}
	}
	var subs []map[string]any
	if setTag != "" {
		subs = append(subs, map[string]any{"rule_set": []string{setTag}})
	}
	if len(m.Protocol) > 0 {
		subs = append(subs, map[string]any{"protocol": m.Protocol})
	}
	if len(m.Client) > 0 {
		subs = append(subs, map[string]any{"client": m.Client})
	}
	if m.IPVersion != 0 {
		subs = append(subs, map[string]any{"ip_version": m.IPVersion})
	}
	return combine(append(subs, m.NetworkMatch.conditions()...), m.And, m.Invert)
}

// fingerprintProtocols are the protocols whose TLS runs over TCP, where uTLS applies (QUIC protocols can't use it).
var fingerprintProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true}

// applyFragment turns TLS fragmentation on for a tunnel that uses TLS over TCP and set neither key itself. sing-box's Reality client
// does not fragment, so on a Reality tunnel the keys do nothing. sing-box takes one method and refuses a config with both keys on, so
// where both are asked for (here, or by a saved server) the TCP one stays.
func applyFragment(protocol string, o map[string]any, fragment, record bool) {
	tls, ok := o["tls"].(map[string]any)
	if !ok || tls["enabled"] != true {
		return
	}
	if f := tls["fragment"]; f != nil && f != false && f != "" && tls["record_fragment"] == true {
		delete(tls, "record_fragment")
	}
	if (!fragment && !record) || !fingerprintProtocols[protocol] {
		return
	}
	if _, own := tls["fragment"]; own {
		return
	}
	if _, own := tls["record_fragment"]; own {
		return
	}
	if fragment {
		tls["fragment"] = true
	} else {
		tls["record_fragment"] = true
	}
}

// applyFingerprint turns uTLS on with fp for a tunnel that uses TLS and chose no fingerprint of its own.
func applyFingerprint(protocol string, o map[string]any, fp string) {
	if fp == "" || !fingerprintProtocols[protocol] {
		return
	}
	tls, ok := o["tls"].(map[string]any)
	if !ok || tls["enabled"] != true {
		return
	}
	if _, own := tls["utls"]; own {
		return
	}
	tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
}
