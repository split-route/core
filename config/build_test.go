package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/split-route/core/importers/openvpn"
	"github.com/split-route/core/rules"
)

const profile = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nremote-cert-tls server\n" +
	"<ca>\n-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n</ca>\n" +
	"<cert>\n-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n</cert>\n" +
	"<key>\n-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n</key>\n"

func ovpnTunnel(t *testing.T, id, name string) Tunnel {
	t.Helper()
	p, err := openvpn.Parse([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := openvpn.Endpoint(p, "x", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ep)
	return Tunnel{ID: id, Name: name, Protocol: "openvpn", Options: b}
}

func baseConfig(t *testing.T) Config {
	return Config{
		Tunnels: []Tunnel{ovpnTunnel(t, "office", "Office"), ovpnTunnel(t, "home", "Home")},
		WorkDir: "/data/split-route",
		Inbound: Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 18080},
	}
}

func parse(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func ruleOrder(cfg map[string]any) []string {
	var order []string
	for _, r := range cfg["route"].(map[string]any)["rules"].([]any) {
		m := r.(map[string]any)
		switch {
		case m["clash_mode"] != nil:
			order = append(order, "mode:"+strings.TrimRight(m["clash_mode"].(string), "~"))
		case m["action"] == "sniff", m["action"] == "hijack-dns":
			order = append(order, m["action"].(string))
		case m["ip_is_private"] == true:
			order = append(order, "private")
		default:
			s := m["action"].(string)
			if o, ok := m["outbound"]; ok {
				s += ">" + o.(string)
			}
			if rs, ok := m["rule_set"].([]any); ok {
				s += ":" + rs[0].(string)
			}
			order = append(order, s)
		}
	}
	return order
}

// dnsRuleOrder describes each DNS rule as "list:action>server" ("*" for a rule with no list).
func dnsRuleOrder(dns map[string]any) []string {
	var out []string
	for _, r := range dns["rules"].([]any) {
		m := r.(map[string]any)
		list := "*"
		if rs, ok := m["rule_set"].([]any); ok {
			list = rs[0].(string)
		}
		if mode, ok := m["clash_mode"].(string); ok {
			list = "mode:" + strings.TrimRight(mode, "~")
		}
		s := list + ":" + m["action"].(string)
		if srv, ok := m["server"].(string); ok {
			s += ">" + srv
		}
		out = append(out, s)
	}
	return out
}

// An OpenVPN tunnel that ignores its server's DNS gets only the settings' resolver, through the tunnel.
func TestBuildNoServerDNS(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "social", Name: "Social", Action: rules.Tunnel, Tunnel: "home"}}
	c.Tunnels[0].NoServerDNS, c.Tunnels[1].NoServerDNS = true, true
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	dns := parse(t, b)["dns"].(map[string]any)
	if got, want := dnsRuleOrder(dns), []string{"*:predefined", "social-dns:route>dns-t-home", "mode:direct:route>dns-direct", "mode:f:office:route>dns-t-office", "mode:f:home:route>dns-t-home"}; !reflect.DeepEqual(got, want) {
		t.Errorf("dns rules = %v, want %v", got, want)
	}
	for _, d := range dns["servers"].([]any) {
		if d.(map[string]any)["type"] == "openvpn" {
			t.Errorf("a pushed DNS server is declared: %v", d)
		}
	}
}

func TestBuildRouting(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{} // tun
	c.Lists = []List{
		{ID: "social", Name: "Social", Action: rules.Tunnel, Tunnel: "home"},
		{ID: "ir-cidr", Name: "Iran", Action: rules.Direct},
		{ID: "work", Name: "Work", Action: rules.Tunnel}, // the default tunnel
		{ID: "ads", Name: "Ads", Action: rules.Block},
	}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	want := []string{"reject", "sniff", "hijack-dns", "private", "reject:ads", "route>direct:ir-cidr", "route>t-home:social", "route>selected:work",
		"mode:direct", "mode:block", "mode:neutral", "mode:f:office", "mode:f:home"}
	if got := ruleOrder(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("rule order:\n got %v\nwant %v", got, want)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "selected" || route["auto_detect_interface"] != true {
		t.Errorf("route = %v: unmatched traffic goes to the selector, and the tun needs the default interface", route)
	}
	// Both tunnels are endpoints of the one instance, each with its own DNS server through it.
	var tags []string
	for _, e := range cfg["endpoints"].([]any) {
		m := e.(map[string]any)
		tags = append(tags, m["tag"].(string))
		if m["system"] != false || m["domain_resolver"] != "local" {
			t.Errorf("endpoint %v: system/domain_resolver = %v/%v", m["tag"], m["system"], m["domain_resolver"])
		}
	}
	if !reflect.DeepEqual(tags, []string{"t-office", "t-home"}) {
		t.Errorf("endpoints = %v", tags)
	}
	dns := cfg["dns"].(map[string]any)
	if dns["final"] != "dns-selected" {
		t.Errorf("dns final = %v", dns["final"])
	}
	// Direct names resolve on the physical network (dns-direct). A list with its own OpenVPN tunnel asks that tunnel's pushed resolvers, and the settings' resolver
	// through the same tunnel when they have no answer. The final route (the default tunnel, office) does the same, last.
	want = []string{"*:predefined", // Apple's service discovery
		"ir-cidr-dns:route>dns-direct",
		"social-dns:evaluate>dns-pushed-t-home", "social-dns:respond", "social-dns:route>dns-t-home",
		"mode:direct:route>dns-direct",
		"mode:f:office:evaluate>dns-pushed-t-office", "mode:f:office:respond", "mode:f:office:route>dns-t-office",
		"mode:f:home:evaluate>dns-pushed-t-home", "mode:f:home:respond", "mode:f:home:route>dns-t-home",
		"mode:t:office:evaluate>dns-pushed-t-office", "mode:t:office:respond",
		"mode:t:home:evaluate>dns-pushed-t-home", "mode:t:home:respond"}
	if got := dnsRuleOrder(dns); !reflect.DeepEqual(got, want) {
		t.Errorf("dns rules:\n got %v\nwant %v", got, want)
	}
	// One resolver through the selector, and one for each tunnel (a list or the final route can name any of them, live).
	servers := map[string]string{}
	pushed := map[string]string{}
	for _, d := range dns["servers"].([]any) {
		m := d.(map[string]any)
		switch m["type"] {
		case LiveDNSType:
			if m["direct"] == true { // the physical network's resolver has no tunnel
				continue
			}
			servers[m["tag"].(string)] = m["detour"].(string)
		case "openvpn":
			pushed[m["tag"].(string)] = m["endpoint"].(string)
		}
	}
	if !reflect.DeepEqual(servers, map[string]string{"dns-selected": "selected", "dns-t-home": "t-home", "dns-t-office": "t-office"}) {
		t.Errorf("DNS servers (tag > detour) = %v", servers)
	}
	if !reflect.DeepEqual(pushed, map[string]string{"dns-pushed-t-home": "t-home", "dns-pushed-t-office": "t-office"}) {
		t.Errorf("pushed DNS servers (tag > endpoint) = %v", pushed)
	}
	// The selector holds every tunnel, and drops connections of the tunnel it leaves.
	var sel map[string]any
	for _, o := range cfg["outbounds"].([]any) {
		if m := o.(map[string]any); m["tag"] == "selected" {
			sel = m
		}
	}
	if sel == nil || sel["type"] != "selector" || sel["interrupt_exist_connections"] != true ||
		!reflect.DeepEqual(sel["outbounds"], []any{"t-office", "t-home", PoolTag}) {
		t.Errorf("selector = %v", sel)
	}
	// The pool is always built, with every tunnel as a candidate, so turning auto select's pool on never restarts the engine.
	var pl map[string]any
	for _, o := range cfg["outbounds"].([]any) {
		if m := o.(map[string]any); m["tag"] == PoolTag {
			pl = m
		}
	}
	if pl == nil || pl["type"] != PoolType || !reflect.DeepEqual(pl["outbounds"], []any{"t-office", "t-home"}) {
		t.Errorf("pool = %v", pl)
	}
	if _, ok := sel["default"]; ok {
		t.Error("the selector has a default: the choice must not be part of the built config")
	}
	// sing-box makes a cache file whether we ask or not (the engine passes a log writer);
	// its path must be in the work directory, never the relative default "cache.db",
	// which is "/" under launchd and read-only.
	cache := cfg["experimental"].(map[string]any)["cache_file"].(map[string]any)
	if cache["enabled"] != true || cache["path"] != "/data/split-route/cache.db" {
		t.Errorf("cache_file = %v", cache)
	}
	// Every rule-set points into the work dir's rulesets directory.
	for _, r := range route["rule_set"].([]any) {
		if p := r.(map[string]any)["path"].(string); !strings.HasPrefix(p, "/data/split-route/rulesets/") {
			t.Errorf("rule-set path %q", p)
		}
	}
}

func TestBuildProxyMode(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 18080, User: "u", Pass: "p"}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	if in["type"] != "mixed" || in["listen"] != "127.0.0.1" || in["listen_port"] != 18080.0 || in["users"] == nil {
		t.Errorf("inbound = %v", in)
	}
	if got := ruleOrder(cfg); !reflect.DeepEqual(got, []string{"reject", "sniff", "mode:direct", "mode:block", "mode:neutral", "mode:f:office", "mode:f:home"}) {
		t.Errorf("rules in proxy mode = %v (no DNS hijack or private-address rule without a tun)", got)
	}
	if _, ok := cfg["route"].(map[string]any)["auto_detect_interface"]; ok {
		t.Error("auto_detect_interface in proxy mode")
	}
}

// The proxy beside the tun changes nothing of the tun, and other devices are kept to what they may reach.
func TestBuildProxyBesideTheTun(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	alone, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Inbound = Inbound{Mode: "tun", Listen: "0.0.0.0", Port: 7890}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Inbound.HTTPPort = 7891
	both, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if in := parse(t, both)["inbounds"].([]any); len(in) != 3 || in[2].(map[string]any)["type"] != "http" || in[2].(map[string]any)["listen"] != "0.0.0.0" || in[2].(map[string]any)["listen_port"] != 7891.0 {
		t.Errorf("inbounds = %v: want HTTP on its own port too", in)
	}
	if n := strings.Count(string(both), `"proxy-in-http"`); n != 3 { // the inbound, and both guards
		t.Errorf("the HTTP port is in %d places", n)
	}
	c.Inbound.HTTPPort = c.Inbound.Port
	if _, err := Build(c); err == nil {
		t.Error("one port for both")
	}
	c.Inbound.HTTPPort = 0
	was, cfg := parse(t, alone), parse(t, b)
	in := cfg["inbounds"].([]any)
	if len(in) != 2 || !reflect.DeepEqual(in[0], was["inbounds"].([]any)[0]) {
		t.Fatalf("inbounds = %v: want the same tun and a proxy", in)
	}
	if p := in[1].(map[string]any); p["type"] != "mixed" || p["listen"] != "0.0.0.0" || p["users"] != nil {
		t.Errorf("proxy = %v", p)
	}
	guards := func(b map[string]any) []any {
		all := b["route"].(map[string]any)["rules"].([]any)
		n := len(all) - len(was["route"].(map[string]any)["rules"].([]any))
		if !reflect.DeepEqual(all[n:], was["route"].(map[string]any)["rules"].([]any)) {
			t.Error("the tun's own rules changed")
		}
		return all[:n]
	}
	if g := guards(cfg); len(g) != 2 {
		t.Errorf("with no login: %d guards, want the loopback's and the private networks'", len(g))
	}
	c.Inbound.User, c.Inbound.Pass = "u", "p"
	b, err = Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if g := guards(parse(t, b)); len(g) != 1 {
		t.Errorf("with a login: %d guards, want the loopback's alone", len(g))
	}
}

// The config changes when something the engine must restart for changes, and
// only then: lists' entries are not in it at all.
func TestBuildConfigDependsOnStructureOnly(t *testing.T) {
	build := func(c Config) string {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	a := baseConfig(t)
	a.Lists = []List{{ID: "a", Name: "A", Action: rules.Direct}, {ID: "b", Name: "B", Action: rules.Block}}
	same := a
	same.Lists = append([]List(nil), a.Lists...)
	same.Lists[0].Name = "Renamed" // a display name
	if build(a) != build(same) {
		t.Error("a display name changed the config")
	}
	if dns := a; true {
		dns.DNS.Remote = "9.9.9.9"
		if build(a) != build(dns) {
			t.Error("the resolver's address changed the config: it would restart the engine (it is swapped live)")
		}
	}
	for name, mut := range map[string]func(*Config){
		"action":      func(c *Config) { c.Lists[0].Action = rules.Block },
		"a new list":  func(c *Config) { c.Lists = append(c.Lists, List{ID: "c", Name: "C", Action: rules.Block}) },
		"list target": func(c *Config) { c.Lists[1] = List{ID: "b", Name: "B", Action: rules.Tunnel, Tunnel: "home"} },
		"a tunnel":    func(c *Config) { c.Tunnels = c.Tunnels[:1] },
	} {
		c := a
		c.Lists = append([]List(nil), a.Lists...)
		mut(&c)
		if build(a) == build(c) {
			t.Errorf("%s did not change the config", name)
		}
	}
}

// The default tunnel is chosen at run time, so it must not be in the built
// config: changing it is a switch of the selector, never a restart. The one exception is the final route's pushed DNS
// (TestBuildDefaultDecidesFinalDNS), so this holds for tunnels that ignore their server's DNS.
func TestBuildDoesNotDependOnTheDefaultTunnel(t *testing.T) {
	a := baseConfig(t)
	a.Tunnels[0].NoServerDNS, a.Tunnels[1].NoServerDNS = true, true
	b := a
	b.Default = "home"
	x, err := Build(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := Build(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(x) != string(y) {
		t.Error("the default tunnel changed the built config")
	}
}

func TestBuildOverridesWhatTheEngineOwns(t *testing.T) {
	c := baseConfig(t)
	var o map[string]any
	_ = json.Unmarshal(c.Tunnels[0].Options, &o)
	o["system"], o["tag"] = true, "evil"
	c.Tunnels[0].Options, _ = json.Marshal(o)
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	ep := parse(t, b)["endpoints"].([]any)[0].(map[string]any)
	if ep["system"] != false || ep["tag"] != "t-office" {
		t.Errorf("endpoint = system %v tag %v: an app's options must not make a second tun or rename the tunnel", ep["system"], ep["tag"])
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]func(*Config){
		"no tunnels":       func(c *Config) { c.Tunnels = nil },
		"relative workdir": func(c *Config) { c.WorkDir = "data" },
		"tunnel id":        func(c *Config) { c.Tunnels[0].ID = "Office!" },
		"tunnel twice":     func(c *Config) { c.Tunnels[1].ID = "office" },
		"tunnel name":      func(c *Config) { c.Tunnels[0].Name = "" },
		"protocol":         func(c *Config) { c.Tunnels[0].Protocol = "carrier-pigeon" },
		"unknown default":  func(c *Config) { c.Default = "lab" },
		"list id":          func(c *Config) { c.Lists = []List{{ID: "../x", Action: rules.Block}} },
		"list twice":       func(c *Config) { c.Lists = []List{{ID: "a", Action: rules.Block}, {ID: "a", Action: rules.Block}} },
		"action":           func(c *Config) { c.Lists = []List{{ID: "a", Action: "vpn"}} },
		"tunnel on block":  func(c *Config) { c.Lists = []List{{ID: "a", Action: rules.Block, Tunnel: "home"}} },
		"unknown tunnel":   func(c *Config) { c.Lists = []List{{ID: "a", Action: rules.Tunnel, Tunnel: "lab"}} },
		"dns":              func(c *Config) { c.DNS.Remote = "dns.example:853" },
		"log level":        func(c *Config) { c.Log.Level = "loud" },
		"mode":             func(c *Config) { c.Inbound.Mode = "vpn" },
		"proxy address":    func(c *Config) { c.Inbound.Listen = "example.com" },
		"proxy port":       func(c *Config) { c.Inbound.Port = 0 },
		"proxy user only":  func(c *Config) { c.Inbound.User = "u" },
	}
	for name, mut := range bad {
		c := baseConfig(t)
		mut(&c)
		if _, err := Build(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := baseConfig(t).Validate(); err != nil {
		t.Errorf("a good config: %v", err)
	}
}

// Options come from links and files and run privileged: nothing that reads a
// file or steers the engine's own traffic gets in, at any depth.
func TestTunnelOptionsAreChecked(t *testing.T) {
	opts := func(extra string) json.RawMessage {
		return json.RawMessage(`{"type":"openvpn-client","servers":[{"server":"vpn.example.net","server_port":1194,"network":"udp"}],"tls":{"certificate":["x"]` + extra + `}}`)
	}
	for name, extra := range map[string]string{
		"file":        `,"certificate_path":"/etc/ssl/key.pem"`,
		"client key":  `,"client_key_path":"/etc/passwd"`,
		"nested":      `,"control_wrap":{"type":"tls_auth","key_path":"/x"}`,
		"in an array": `,"extra":[{"detour":"direct"}]`,
	} {
		c := baseConfig(t)
		c.Tunnels[0].Options = opts(extra)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, raw := range map[string]string{
		"detour":     `{"type":"openvpn-client","detour":"direct"}`,
		"interface":  `{"type":"openvpn-client","bind_interface":"en0"}`,
		"mark":       `{"type":"openvpn-client","routing_mark":1}`,
		"wrong type": `{"type":"wireguard"}`,
		"not object": `[1]`,
		"null":       `null`,
	} {
		c := baseConfig(t)
		c.Tunnels[0].Options = json.RawMessage(raw)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := baseConfig(t)
	c.Tunnels[0].Options = opts("")
	if err := c.Validate(); err != nil {
		t.Errorf("ordinary options refused: %v", err)
	}
}

// A proxy tunnel's server is found by name through DNS over HTTPS to a public
// address, not the system resolver: a network that answers for a filtered name with a
// private block-page address (10.10.34.34) makes every dial time out. OpenVPN keeps
// the system resolver.
func TestBuildResolvesProxyServersOverDoH(t *testing.T) {
	c := baseConfig(t)
	c.Tunnels = append(c.Tunnels, Tunnel{ID: "node", Name: "Node", Protocol: "vless",
		Options: json.RawMessage(`{"type":"vless","server":"node.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`)})
	resolvers := func(c Config) (map[string]any, map[string]any) {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		cfg := parse(t, b)
		got := map[string]any{}
		for _, o := range cfg["outbounds"].([]any) {
			if m := o.(map[string]any); m["tag"] == "t-node" {
				got["t-node"] = m["domain_resolver"]
			}
		}
		for _, e := range cfg["endpoints"].([]any) {
			if m := e.(map[string]any); m["tag"] == "t-office" {
				got["t-office"] = m["domain_resolver"]
			}
		}
		servers := map[string]any{}
		for _, s := range cfg["dns"].(map[string]any)["servers"].([]any) {
			m := s.(map[string]any)
			servers[m["tag"].(string)] = m
		}
		return got, servers
	}

	got, servers := resolvers(c)
	if got["t-node"] != "dns-bootstrap" || got["t-office"] != "local" {
		t.Errorf("domain_resolver: proxy %v, openvpn %v", got["t-node"], got["t-office"])
	}
	boot, _ := servers["dns-bootstrap"].(map[string]any)
	members, _ := boot["servers"].([]any)
	if boot["type"] != ChainDNSType || len(members) != len(BootstrapMembers) || boot["detour"] != nil {
		t.Fatalf("bootstrap server = %v: a chain of every member, direct", boot)
	}
	// Plain UDP to a public address first, as Hiddify asks; every member direct; the encrypted ones fragment their handshake.
	for i, tag := range members {
		m, _ := servers[tag.(string)].(map[string]any)
		if m == nil || m["detour"] != nil || m["type"] != BootstrapMembers[i]["type"] {
			t.Errorf("member %d = %v", i, m)
			continue
		}
		if tls, _ := m["tls"].(map[string]any); m["type"] == "https" || m["type"] == "tls" {
			if tls["fragment"] != true || tls["server_name"] == nil {
				t.Errorf("member %d: encrypted without a fragmented, named handshake: %v", i, m)
			}
		}
	}
	if first := servers[members[0].(string)].(map[string]any); first["type"] != "udp" || first["server"] != "1.1.1.1" {
		t.Errorf("first member = %v, want udp 1.1.1.1", first)
	}
}

// The final route is what no list matched: direct, blocked, a named tunnel, or the selector. It is a run-time mode, so it is not in the
// built config: every final builds the same sing-box config, and Mode says which of its rules is in force.
func TestBuildFinalRoute(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "ads", Name: "Ads", Action: rules.Block}}
	base, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, base)
	if got := cfg["route"].(map[string]any)["final"]; got != "selected" {
		t.Errorf("route.final = %v: unmatched traffic goes to the selector until a mode says otherwise", got)
	}
	if got := cfg["dns"].(map[string]any)["final"]; got != "dns-selected" {
		t.Errorf("dns.final = %v", got)
	}
	for _, tc := range []struct {
		name  string
		final Final
		def   string
		want  string
	}{
		{"default", Final{}, "", ModeName("t:office")},
		{"default, another", Final{}, "home", ModeName("t:home")},
		{"tunnel", Final{Action: rules.Tunnel}, "", ModeName("t:office")},
		{"named tunnel", Final{Action: rules.Tunnel, Tunnel: "home"}, "", ModeName("f:home")},
		{"direct", Final{Action: rules.Direct}, "", ModeDirect},
		{"block", Final{Action: rules.Block}, "", ModeBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := c
			c.Final, c.Default = tc.final, tc.def
			if got := c.Mode(); got != tc.want {
				t.Errorf("Mode = %q, want %q", got, tc.want)
			}
			b, err := Build(c)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != string(base) {
				t.Error("the final route or the default tunnel changed the built config: it would restart the engine")
			}
		})
	}
	// A default tunnel with no server DNS has nothing to switch: the neutral mode.
	c.Tunnels[0].NoServerDNS = true
	if got := c.Mode(); got != ModeNeutral {
		t.Errorf("default tunnel without server DNS: Mode = %q, want %q", got, ModeNeutral)
	}
}

func TestValidateFinalRoute(t *testing.T) {
	for name, f := range map[string]Final{
		"unknown action":          {Action: "maybe"},
		"a tunnel on direct":      {Action: rules.Direct, Tunnel: "home"},
		"a tunnel with no action": {Tunnel: "home"},
		"a missing tunnel":        {Action: rules.Tunnel, Tunnel: "nope"},
	} {
		c := baseConfig(t)
		c.Final = f
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BlockQUIC refuses UDP port 443 after the lists and before the final route, and only when asked for.
func TestBuildBlockQUIC(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "ads", Name: "Ads", Action: rules.Block}, {ID: "work", Name: "Work", Action: rules.Direct}}
	quic := func(cfg map[string]any) int {
		for i, r := range cfg["route"].(map[string]any)["rules"].([]any) {
			if m := r.(map[string]any); m["network"] == "udp" && m["port"] == float64(443) && m["action"] == "reject" {
				return i
			}
		}
		return -1
	}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if quic(parse(t, b)) != -1 {
		t.Error("a QUIC rule without BlockQUIC")
	}
	c.BlockQUIC = true
	b, err = Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	order := ruleOrder(cfg)
	i := quic(cfg)
	if i < 2 || i != len(order)-1-5 { // the five mode rules (direct, block, one per tunnel, neutral) close the list
		t.Errorf("the QUIC rule is at %d in %v: it must come after every list and before the final route's rules", i, order)
	}
}

// BlockSTUN adds a reject rule for STUN right after the sniff, only when asked for.
func TestBuildBlockSTUN(t *testing.T) {
	c := baseConfig(t)
	c.Lists = []List{{ID: "ads", Name: "Ads", Action: rules.Block}}
	stun := func(cfg map[string]any) int {
		for i, r := range cfg["route"].(map[string]any)["rules"].([]any) {
			if m := r.(map[string]any); m["protocol"] == "stun" && m["action"] == "reject" {
				return i
			}
		}
		return -1
	}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if stun(parse(t, b)) != -1 {
		t.Error("a STUN rule without BlockSTUN")
	}
	c.BlockSTUN = true
	b, err = Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if i := stun(parse(t, b)); i != 2 {
		t.Errorf("the STUN rule is at %d: it must follow the sniff rule directly", i)
	}
}

// BlockDNSBypass refuses encrypted DNS from the tun only, after the engine takes plain DNS and before any list, and only when asked for.
func TestBuildBlockDNSBypass(t *testing.T) {
	bypass := func(c Config) (rules []int, canary bool) {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		cfg := parse(t, b)
		for i, r := range cfg["route"].(map[string]any)["rules"].([]any) {
			m := r.(map[string]any)
			if in, ok := m["inbound"].([]any); ok && len(in) == 1 && in[0] == "tun-in" && m["action"] == "reject" {
				rules = append(rules, i)
			}
			if m["rule_set"] != nil && len(rules) == 0 && c.BlockDNSBypass && c.Inbound.Mode != "proxy" {
				t.Errorf("rule %d is a list's, before the encrypted DNS is refused", i)
			}
		}
		for _, r := range cfg["dns"].(map[string]any)["rules"].([]any) {
			if d, ok := r.(map[string]any)["domain"].([]any); ok && d[0] == "use-application-dns.net" {
				canary = true
			}
		}
		return rules, canary
	}
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "near", Name: "Near", Action: rules.Direct}}
	for _, ordered := range []bool{false, true} {
		c.Ordered, c.BlockDNSBypass = ordered, false
		if rs, canary := bypass(c); len(rs) != 0 || canary {
			t.Errorf("not asked for: rules %v, canary %v", rs, canary)
		}
		c.BlockDNSBypass = true
		if rs, canary := bypass(c); len(rs) != 3 || !canary {
			t.Errorf("rules %v, canary %v", rs, canary)
		}
	}
	c.Inbound = Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}
	if rs, canary := bypass(c); len(rs) != 0 || canary {
		t.Errorf("proxy mode: rules %v, canary %v", rs, canary)
	}
}

func TestBypassesDNS(t *testing.T) {
	for _, tc := range []struct {
		host, addr string
		port       uint16
		want       bool
	}{
		{"dns.google", "", 443, true},
		{"DNS.Google.", "", 443, true},
		{"abc123.dns.nextdns.io", "", 443, true},
		{"cloudflare-dns.com", "", 443, true},
		{"notcloudflare-dns.com", "", 443, false},
		{"www.google.com", "142.250.1.1", 443, false},
		{"resolver.example", "", 853, true},
		{"", "1.1.1.1", 443, true},
		{"", "::ffff:8.8.8.8", 443, true},
		{"", "2606:4700:4700::1111", 443, true},
		{"", "1.1.1.1", 80, false},
		{"", "1.1.1.9", 443, false},
	} {
		var addrs []netip.Addr
		if tc.addr != "" {
			addrs = []netip.Addr{netip.MustParseAddr(tc.addr)}
		}
		if got := BypassesDNS(tc.host, addrs, tc.port); got != tc.want {
			t.Errorf("%s %s :%d = %v", tc.host, tc.addr, tc.port, got)
		}
	}
}

// The fingerprint goes onto TLS tunnels of the TCP protocols that chose none, and nowhere else.
func TestBuildTLSFingerprint(t *testing.T) {
	tun := func(id, protocol, opts string) Tunnel {
		return Tunnel{ID: id, Name: id, Protocol: protocol, Options: []byte(opts)}
	}
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Tunnels = []Tunnel{
		tun("plain", "vless", `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`),
		tun("tls", "trojan", `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true}}`),
		tun("own", "vmess", `{"type":"vmess","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"firefox"}}}`),
		tun("tlsoff", "vless", `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":false}}`),
		tun("quic", "hysteria2", `{"type":"hysteria2","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true}}`),
	}
	c.Default = "tls"
	utls := func(fp string) map[string]any {
		c.TLSFingerprint = fp
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		for _, o := range parse(t, b)["outbounds"].([]any) {
			m := o.(map[string]any)
			if tls, ok := m["tls"].(map[string]any); ok {
				out[m["tag"].(string)] = tls["utls"]
			}
		}
		return out
	}
	if got := utls(""); got[TunnelTag("tls")] != nil || got[TunnelTag("own")] == nil {
		t.Errorf("with no fingerprint nothing is added and a tunnel's own stays: %v", got)
	}
	got := utls("safari")
	want := map[string]any{"enabled": true, "fingerprint": "safari"}
	if fmt.Sprint(got[TunnelTag("tls")]) != fmt.Sprint(want) {
		t.Errorf("a TLS tunnel without one gets it: %v", got[TunnelTag("tls")])
	}
	if own := got[TunnelTag("own")].(map[string]any); own["fingerprint"] != "firefox" {
		t.Errorf("a tunnel's own fingerprint wins: %v", own)
	}
	for _, id := range []string{"tlsoff", "quic"} {
		if got[TunnelTag(id)] != nil {
			t.Errorf("%s must not get one: %v", id, got[TunnelTag(id)])
		}
	}
	c.TLSFingerprint = "netscape"
	if _, err := Build(c); err == nil {
		t.Error("an unknown fingerprint was accepted")
	}
}

// BlockIPv6 (tun mode): an IPv6 address on the tun, the reject rule right after the LAN rule, and an empty answer for
// AAAA questions from applications; nothing of it without the setting or in proxy mode.
func TestBuildBlockIPv6(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{} // tun
	has := func(cfg map[string]any) (addr bool, ruleAt int, dns bool) {
		ruleAt = -1
		for i, r := range cfg["route"].(map[string]any)["rules"].([]any) {
			if m := r.(map[string]any); m["ip_version"] == float64(6) && m["action"] == "reject" {
				ruleAt = i
			}
		}
		addrs, _ := cfg["inbounds"].([]any)[0].(map[string]any)["address"].([]any) // a proxy inbound has none
		for _, a := range addrs {
			addr = addr || strings.Contains(a.(string), ":")
		}
		for _, r := range cfg["dns"].(map[string]any)["rules"].([]any) {
			if m := r.(map[string]any); m["action"] == "predefined" && m["rcode"] == "NOERROR" {
				dns = true
			}
		}
		return
	}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if a, r, d := has(parse(t, b)); a || r != -1 || d {
		t.Errorf("IPv6 handling without the setting: %v %v %v", a, r, d)
	}
	c.BlockIPv6 = true
	b, err = Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	a, r, d := has(cfg)
	if !a || !d {
		t.Errorf("tun address %v, dns rule %v", a, d)
	}
	// route rules: nothing in through a tunnel, sniff, dns hijack, LAN, then the IPv6 rule.
	order := ruleOrder(cfg)
	if r != 4 {
		t.Errorf("the IPv6 rule is at %d in %v: it must follow the LAN rule", r, order)
	}
	if strings.Contains(string(b), `"strategy":"ipv4_only"`) {
		t.Error("a global IPv4-only strategy would reach the engine's own lookups of servers' names")
	}
	c.Inbound = Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 18080}
	b, err = Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if a, r, d := has(parse(t, b)); r != -1 || d {
		t.Errorf("proxy mode must have no IPv6 rules: %v %v %v", a, r, d)
	}
}

// Fragmentation goes onto TLS tunnels of the TCP protocols that set neither key, and nowhere else.
func TestBuildTLSFragment(t *testing.T) {
	tun := func(id, protocol, opts string) Tunnel {
		return Tunnel{ID: id, Name: id, Protocol: protocol, Options: []byte(opts)}
	}
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Tunnels = []Tunnel{
		tun("plain", "vless", `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`),
		tun("tls", "trojan", `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true}}`),
		tun("own", "vmess", `{"type":"vmess","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true,"fragment":false}}`),
		tun("ownrec", "vless", `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true,"record_fragment":true}}`),
		tun("ownboth", "trojan", `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true,"fragment":true,"record_fragment":true}}`),
		tun("tlsoff", "vless", `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":false}}`),
		tun("quic", "hysteria2", `{"type":"hysteria2","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true}}`),
	}
	c.Default = "tls"
	tlsOf := func(fragment, record bool) map[string]map[string]any {
		c.TLSFragment, c.TLSRecordFragment = fragment, record
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]any{}
		for _, o := range parse(t, b)["outbounds"].([]any) {
			m := o.(map[string]any)
			if tls, ok := m["tls"].(map[string]any); ok {
				out[m["tag"].(string)] = tls
			}
		}
		return out
	}
	if got := tlsOf(false, false); got[TunnelTag("tls")]["fragment"] != nil || got[TunnelTag("tls")]["record_fragment"] != nil {
		t.Errorf("with both off nothing is added: %v", got[TunnelTag("tls")])
	}
	got := tlsOf(true, false)
	if got[TunnelTag("tls")]["fragment"] != true || got[TunnelTag("tls")]["record_fragment"] != nil {
		t.Errorf("fragment only: %v", got[TunnelTag("tls")])
	}
	got = tlsOf(true, true)
	if got[TunnelTag("tls")]["fragment"] != true || got[TunnelTag("tls")]["record_fragment"] != nil {
		t.Errorf("both: sing-box refuses the two together, so the TCP one is used: %v", got[TunnelTag("tls")])
	}
	if got[TunnelTag("own")]["fragment"] != false || got[TunnelTag("own")]["record_fragment"] != nil {
		t.Errorf("a tunnel's own choice, even off, stays as it is: %v", got[TunnelTag("own")])
	}
	if got[TunnelTag("ownrec")]["record_fragment"] != true || got[TunnelTag("ownrec")]["fragment"] != nil {
		t.Errorf("a tunnel that set one key keeps both as they are: %v", got[TunnelTag("ownrec")])
	}
	if own := tlsOf(false, false)[TunnelTag("ownboth")]; own["fragment"] != true || own["record_fragment"] != nil {
		t.Errorf("a saved server with both keys must still load: %v", own)
	}
	for _, id := range []string{"tlsoff", "quic"} {
		if got[TunnelTag(id)]["fragment"] != nil && got[TunnelTag(id)]["fragment"] != false {
			t.Errorf("%s must not get it: %v", id, got[TunnelTag(id)])
		}
		if tl := got[TunnelTag(id)]; tl != nil && (tl["fragment"] == true || tl["record_fragment"] == true) {
			t.Errorf("%s must not get it: %v", id, tl)
		}
	}
}

func TestPoolDoesNotChangeTheBuild(t *testing.T) {
	c := baseConfig(t)
	ids := []string{"office", "home"}
	plain, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Pool = &Pool{Strategy: "sticky", Members: ids}
	pooled, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != string(pooled) {
		t.Error("the pool changed the built config: turning it on would restart the engine")
	}
	for _, bad := range []*Pool{{Strategy: "x", Members: ids}, {Strategy: "sticky"}, {Strategy: "sticky", Members: []string{"zz"}}, {Strategy: "sticky", Members: []string{"home", "home"}}} {
		c.Pool = bad
		if err := c.Validate(); err == nil {
			t.Errorf("pool %+v was accepted", bad)
		}
	}
}

// Auto select moves a pooled anchor for speed too: the config must not change with the default tunnel, or every move would restart
// the engine and cut every connection.
func TestMovingThePooledDefaultDoesNotChangeTheBuild(t *testing.T) {
	c := baseConfig(t)
	c.Pool = &Pool{Strategy: "sticky", Members: []string{"office", "home"}}
	c.Default = "office"
	a, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Default = "home"
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Error("the default tunnel changed the built config: an anchor move would restart the engine")
	}
}
