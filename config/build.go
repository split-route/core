package config

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
)

// Routing, in order: sniff, DNS hijack (tun mode), private addresses direct,
// block lists, direct lists, tunnel lists, then the default tunnel. First match
// wins, so block beats direct beats tunnel.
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

// stlsTag is the ShadowTLS outbound a server goes through. A tunnel ID has no "/", so no other tag can be this one, and the host
// maps an error naming it back to the server (see the daemon's badTunnelRE).
func stlsTag(id string) string { return "stls/" + TunnelTag(id) }

// CachePath is sing-box's cache file, inside the work directory.
func CachePath(workDir string) string { return filepath.Join(workDir, "cache.db") }

// SelectorTag is the selector outbound that carries all traffic with no tunnel of its own.
const SelectorTag = "selected"

// bootstrapTag is the DNS server that finds proxy tunnels' servers by name.
const bootstrapTag = "dns-bootstrap"

// dnsSelectorTag is the DNS server that resolves through the selector.
const dnsSelectorTag = "dns-selected"

// Build returns the sing-box config for c. It is pure and deterministic, and it
// does not depend on any list's entries (they live in rule-set files), so
// Reload can tell a change that needs a restart from one that doesn't by
// comparing two Build results.
func Build(c Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	remote := c.DNS.Remote
	if remote == "" {
		remote = "1.1.1.1"
	}
	bootstrap := c.DNS.Bootstrap
	if bootstrap == "" {
		bootstrap = "1.1.1.1"
	}
	dir := ruleset.Dir(c.WorkDir)

	// Tunnels that a list names get a resolver of their own; everything else
	// resolves through the selector.
	named := map[string]bool{}
	for _, l := range c.Lists {
		if l.Action == rules.Tunnel && l.Tunnel != "" {
			named[l.Tunnel] = true
		}
	}
	if c.Final.Action == rules.Tunnel && c.Final.Tunnel != "" {
		named[c.Final.Tunnel] = true
	}

	var endpoints []map[string]any
	outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
	// The resolver the tunnels use: the same address and transport through the selector and through each tunnel a list names.
	remoteServer := func(tag, detour string) map[string]any {
		typ := c.DNS.Type
		if typ == "" {
			typ = "udp"
		}
		srv := map[string]any{"type": typ, "tag": tag, "server": remote, "detour": detour}
		if typ == "https" {
			srv["path"] = "/dns-query"
		}
		return srv
	}
	dnsServers := []map[string]any{{"type": "local", "tag": "local"}, remoteServer(dnsSelectorTag, SelectorTag)}
	if bootstrap != BootstrapSystem {
		// The server's own name is looked up here: over HTTPS to a public address, direct
		// (not through a tunnel, which isn't up yet), so a filtered name isn't poisoned.
		dnsServers = append(dnsServers, map[string]any{"type": "https", "tag": bootstrapTag, "server": bootstrap, "path": "/dns-query"})
	}
	members := make([]string, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		p := protocols[t.Protocol]
		o, err := t.options(p)
		if err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", t.ID, err)
		}
		// options() has validated the engine-owned "shadowtls" object; it is not a sing-box key, so it leaves the options here and
		// becomes an outbound of its own that this server goes through.
		stls, _ := checkShadowTLS(t.Protocol, o)
		delete(o, "shadowtls")
		applyFingerprint(t.Protocol, o, c.TLSFingerprint)
		o["tag"] = TunnelTag(t.ID)
		resolver := "local" // the server's own name must not need a tunnel
		if !p.endpoint && bootstrap != BootstrapSystem {
			resolver = bootstrapTag
		}
		// The detour is the engine's: Via was checked (CheckChains) and detour in options is refused at any depth. A server with a
		// detour leaves its own name to the hop (sing-box resolves it locally only when a domain_resolver is set).
		hop := ""
		if t.Via != "" {
			hop = TunnelTag(t.Via)
		}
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
			}
			outbounds = append(outbounds, front)
			hop = stlsTag(t.ID)
		}
		if hop != "" {
			o["detour"] = hop
		} else {
			o["domain_resolver"] = resolver
		}
		if p.endpoint {
			o["system"] = false // only the engine's tun creates a device
			endpoints = append(endpoints, o)
		} else {
			outbounds = append(outbounds, o)
		}
		members = append(members, TunnelTag(t.ID))
		if named[t.ID] {
			dnsServers = append(dnsServers, remoteServer("dns-"+TunnelTag(t.ID), TunnelTag(t.ID)))
		}
	}
	// interrupt_exist_connections: after a switch, connections that were open
	// through the old tunnel are closed, so nothing keeps using it.
	outbounds = append(outbounds, map[string]any{"type": "selector", "tag": SelectorTag, "outbounds": members, "interrupt_exist_connections": true})

	tun := c.Inbound.Mode != "proxy"
	routeRules := []map[string]any{{"action": "sniff"}}
	if c.BlockSTUN { // right after the sniff that names the protocol, before any list can send a STUN probe anywhere
		routeRules = append(routeRules, map[string]any{"protocol": "stun", "action": "reject"})
	}
	if tun {
		routeRules = append(routeRules,
			map[string]any{"protocol": "dns", "action": "hijack-dns"},
			// Strict routing sends the LAN into the tunnel too; keep it local.
			map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"})
		if c.BlockIPv6 { // after the LAN rule: the local network's own IPv6 stays local
			routeRules = append(routeRules, map[string]any{"ip_version": 6, "action": "reject"})
		}
	}
	programs := false
	for _, l := range c.Lists {
		programs = programs || l.Programs
	}
	ruleSets, dnsRules := []map[string]any{}, []map[string]any{}
	if tun && c.BlockIPv6 {
		// What applications ask (through the hijack): no IPv6 address for any name. A lookup the engine makes for a
		// server's name names its resolver and skips these rules, so servers on IPv6-only networks are still found.
		dnsRules = append(dnsRules, map[string]any{"query_type": []string{"AAAA"}, "action": "predefined", "rcode": "NOERROR"})
	}
	declare := func(tag, path string) string {
		format := "source"
		if strings.HasSuffix(path, ".srs") {
			format = "binary"
		}
		ruleSets = append(ruleSets, map[string]any{"type": "local", "tag": tag, "format": format, "path": path})
		return tag
	}
	for _, tier := range []rules.Action{rules.Block, rules.Direct, rules.Tunnel} {
		for _, l := range c.Lists {
			if l.Action != tier {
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
				routeRules = append(routeRules, r)
			}
			dnsTwin := func(server string) {
				if hasSet {
					dnsRules = append(dnsRules, map[string]any{"rule_set": []string{declare(l.ID+"-dns", ruleset.DNSPath(dir, l.ID))}, "action": "route", "server": server})
				}
			}
			switch tier {
			case rules.Block:
				add(map[string]any{"action": "reject"})
			case rules.Direct:
				add(map[string]any{"action": "route", "outbound": "direct"})
				// Names the user wants direct resolve on the physical network (right answers
				// for local services); everything else resolves through the tunnel.
				dnsTwin("local")
			case rules.Tunnel:
				target := SelectorTag
				if l.Tunnel != "" {
					target = TunnelTag(l.Tunnel)
				}
				add(map[string]any{"action": "route", "outbound": target})
				if l.Tunnel != "" { // the selector's resolver is the final one anyway
					dnsTwin("dns-" + TunnelTag(l.Tunnel))
				}
			}
		}
	}

	// QUIC no list matched is refused, after every list: a flow whose name was read already matched a list above
	// (and QUIC to a listed server goes where its list says), so only the unreadable or unlisted is turned away.
	if c.BlockQUIC {
		routeRules = append(routeRules, map[string]any{"network": "udp", "port": 443, "action": "reject"})
	}

	// The final route: what no list matched. Unlike the default tunnel, a change here changes the config,
	// so the engine restarts.
	final, dnsFinal := SelectorTag, dnsSelectorTag
	switch c.Final.Action {
	case rules.Direct:
		final, dnsFinal = "direct", "local" // everything else is direct, so it resolves on the physical network too
	case rules.Block:
		routeRules = append(routeRules, map[string]any{"action": "reject"}) // matches whatever the rules above did not
	case rules.Tunnel:
		if c.Final.Tunnel != "" {
			final, dnsFinal = TunnelTag(c.Final.Tunnel), "dns-"+TunnelTag(c.Final.Tunnel)
		}
	}

	level := c.Log.Level
	if level == "" {
		level = "info"
	}
	route := map[string]any{
		"default_domain_resolver": "local",
		"find_process":            programs,
		"rules":                   routeRules,
		"rule_set":                ruleSets,
		"final":                   final,
	}
	var inbound map[string]any
	if tun {
		// The engine's own sockets (to the tunnels' servers) must not enter its tun.
		route["auto_detect_interface"] = true
		addresses := []string{"172.19.0.1/30"}
		if c.BlockIPv6 {
			addresses = append(addresses, "fdfe:dcba:9876::1/126") // so the system sends IPv6 into the tun, to be refused
		}
		stack := c.Inbound.Stack
		if stack == "" {
			stack = "system"
		}
		inbound = map[string]any{"type": "tun", "tag": "tun-in", "address": addresses, "auto_route": true, "strict_route": true, "stack": stack}
		if c.Inbound.MTU != 0 {
			inbound["mtu"] = c.Inbound.MTU
		}
	} else {
		inbound = map[string]any{"type": "mixed", "tag": "proxy-in", "listen": c.Inbound.Listen, "listen_port": c.Inbound.Port}
		if c.Inbound.User != "" {
			inbound["users"] = []map[string]any{{"username": c.Inbound.User, "password": c.Inbound.Pass}}
		}
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": level, "timestamp": true},
		"dns":       map[string]any{"servers": dnsServers, "rules": dnsRules, "final": dnsFinal},
		"inbounds":  []map[string]any{inbound},
		"outbounds": outbounds,
		"route":     route,
		// sing-box turns a cache file on by itself when the host passes a log writer (the
		// engine does), and without a path it opens "cache.db" in the working directory:
		// "/" for a service under launchd, which is read-only. So the path is always ours.
		// It would also keep the selector's last choice; Engine.start removes the file first.
		"experimental": map[string]any{"cache_file": map[string]any{"enabled": true, "path": CachePath(c.WorkDir)}},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	return json.Marshal(cfg)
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
	switch {
	case len(subs) == 1 || m.And:
		r := map[string]any{}
		for _, sub := range subs {
			for k, v := range sub {
				r[k] = v
			}
		}
		if m.Invert {
			r["invert"] = true
		}
		return r
	}
	r := map[string]any{"type": "logical", "mode": "or", "rules": subs}
	if m.Invert {
		r["invert"] = true
	}
	return r
}

// fingerprintProtocols are the protocols whose TLS runs over TCP, where uTLS applies (QUIC protocols can't use it).
var fingerprintProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true}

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
