package links

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/split-route/core/config"
)

// maxClash is the largest Clash configuration read: a real one of 2000 servers is well under it.
const maxClash = 8 << 20

// clashWork is how many settings and list items one configuration may take to read. An alias costs a few bytes to write and can stand for
// a large part of the file, again and again.
const clashWork = 2_000_000

// clashRe finds a Clash (mihomo) configuration by the sections that can hold servers.
var clashRe = regexp.MustCompile(`(?m)^["']?(proxies|proxy-providers)["']?\s*:`)

// parseClash reads the servers of a Clash configuration (its `proxies`). Groups, rules, DNS and the rest are the app's own business and
// are not looked at. A setting this file doesn't know makes its server skipped by name: it may be one the connection depends on.
func parseClash(s string) (Result, error) {
	if len(s) > maxClash {
		return Result{}, errors.New("this Clash configuration is too large")
	}
	var c struct {
		Proxies   yaml.Node `yaml:"proxies"`
		Providers yaml.Node `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal([]byte(s), &c); err != nil {
		return Result{}, errors.New("this Clash configuration isn't valid YAML") // the parser's own words may repeat a password
	}
	list := resolve(&c.Proxies)
	if list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
		if len(resolve(&c.Providers).Content) > 0 {
			return Result{}, errors.New("this Clash configuration has no servers of its own, only addresses of other lists (proxy-providers): add those as subscriptions")
		}
		return Result{}, errors.New("this Clash configuration has no servers")
	}
	if len(list.Content) > MaxNodes {
		return Result{}, fmt.Errorf("more than %d servers; import fewer at a time", MaxNodes)
	}
	var res Result
	left := clashWork
	for _, item := range list.Content {
		m, err := newClashMap(item, &left)
		if left < 0 {
			return Result{}, errors.New("this Clash configuration is too complex")
		}
		if err != nil {
			res.Skipped = append(res.Skipped, Skip{Label: "(unnamed)", Reason: "it isn't a list of settings"})
			continue
		}
		typ := strings.ToLower(m.str("type"))
		switch typ {
		case "direct", "dns", "reject", "reject-drop", "pass", "compatible", "relay":
			continue // not a server; not worth a skip line
		}
		label := truncate(nonEmpty(m.str("name"), nonEmpty(typ, "(unnamed)")), 48)
		n, err := m.node(typ)
		if left < 0 {
			return Result{}, errors.New("this Clash configuration is too complex")
		}
		if err != nil {
			res.Skipped = append(res.Skipped, Skip{Label: label, Reason: err.Error()})
			continue
		}
		res.Nodes = append(res.Nodes, n)
	}
	return res, nil
}

// resolve follows an alias to what it stands for.
func resolve(n *yaml.Node) *yaml.Node {
	for i := 0; n.Kind == yaml.AliasNode && n.Alias != nil && i < 8; i++ {
		n = n.Alias
	}
	return n
}

// clashMap is one mapping of the configuration. Scalars are read as they are written, not as YAML types them: a password of 0123 or 1e5
// is those characters. It remembers what was read, so that [clashMap.rest] can name what was not. The first bad value is kept in bad.
type clashMap struct {
	at   string
	v    map[string]*yaml.Node
	read map[string]bool
	bad  *error
	left *int // of clashWork, for the whole configuration
}

func newClashMap(n *yaml.Node, left *int) (clashMap, error) {
	m := clashMap{v: map[string]*yaml.Node{}, read: map[string]bool{}, bad: new(error), left: left}
	return m, m.fill(resolve(n), 0)
}

// fill takes the mapping's keys; one merged in (<<) gives way to the mapping's own.
func (m clashMap) fill(n *yaml.Node, depth int) error {
	*m.left -= len(n.Content) + 1
	if n.Kind != yaml.MappingNode || depth > 4 || *m.left < 0 {
		return errors.New("not a mapping")
	}
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], resolve(n.Content[i+1])
		if k.Tag == "!!merge" {
			if v.Kind == yaml.SequenceNode {
				merged = append(merged, v.Content...)
			} else {
				merged = append(merged, v)
			}
			continue
		}
		if m.v[k.Value] == nil {
			m.v[k.Value] = v
		}
	}
	for _, x := range merged {
		if err := m.fill(resolve(x), depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (m clashMap) fail(format string, a ...any) {
	if *m.bad == nil {
		*m.bad = fmt.Errorf(format, a...)
	}
}

// get is the value of k, or nil when it is missing or empty.
func (m clashMap) get(k string) *yaml.Node {
	m.read[k] = true
	n := m.v[k]
	if n == nil || n.Tag == "!!null" {
		return nil
	}
	return n
}

func (m clashMap) str(k string) string {
	n := m.get(k)
	if n == nil {
		return ""
	}
	if n.Kind != yaml.ScalarNode {
		m.fail("%q isn't a single value", m.at+k)
		return ""
	}
	return n.Value
}

func (m clashMap) bool(k string) bool {
	switch s := m.str(k); strings.ToLower(s) {
	case "", "false", "no", "off", "0":
		return false
	case "true", "yes", "on", "1":
		return true
	}
	m.fail("%q isn't true or false", m.at+k)
	return false
}

func (m clashMap) int(k string) int {
	s := m.str(k)
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		m.fail("%q isn't a number", m.at+k)
		return 0
	}
	return n
}

// list is a sequence, or one value.
func (m clashMap) list(k string) []string {
	n := m.get(k)
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return splitList(n.Value)
	}
	if *m.left -= len(n.Content); *m.left < 0 {
		return nil
	}
	var out []string
	for _, x := range n.Content {
		if x = resolve(x); n.Kind != yaml.SequenceNode || x.Kind != yaml.ScalarNode {
			m.fail("%q isn't a list", m.at+k)
			return nil
		}
		out = append(out, strings.TrimSpace(x.Value))
	}
	return out
}

// sub is the mapping at k, empty when it is missing. It shares bad.
func (m clashMap) sub(k string) clashMap {
	s := clashMap{at: m.at + k + ".", v: map[string]*yaml.Node{}, read: map[string]bool{}, bad: m.bad, left: m.left}
	if n := m.get(k); n != nil && s.fill(n, 0) != nil {
		m.fail("%q isn't a group of settings", m.at+k)
	}
	return s
}

// skip marks settings that change nothing about how the server is reached: how this device uses it, or how fast.
func (m clashMap) skip(keys ...string) {
	for _, k := range keys {
		m.read[k] = true
	}
}

// refuse fails when one of keys is set to something (not false): each is a setting the engine can't honor.
func (m clashMap) refuse(why string, keys ...string) {
	for _, k := range keys {
		if n := m.get(k); n != nil && (n.Kind != yaml.ScalarNode || n.Value != "" && !strings.EqualFold(n.Value, "false")) {
			m.fail("%q isn't supported%s", m.at+k, why)
		}
	}
}

// rest fails when a setting was not looked at.
func (m clashMap) rest() {
	var left []string
	for k, n := range m.v {
		if !m.read[k] && n.Tag != "!!null" {
			left = append(left, m.at+k)
		}
	}
	if len(left) > 0 {
		sort.Strings(left)
		m.fail("the setting %q isn't supported", truncate(left[0], 40))
	}
}

func (m clashMap) node(typ string) (Node, error) {
	name := nonEmpty(m.str("name"), m.str("server"))
	m.skip("udp", "tfo", "mptcp", "ip-version", "interface-name", "routing-mark")
	m.refuse(" (servers are chained in the app)", "dialer-proxy")

	host, port := m.str("server"), m.str("port")
	hop := ""
	if typ == "hysteria" || typ == "hysteria2" {
		if hop = strings.ReplaceAll(m.str("ports"), "/", ","); port == "" && hop != "" { // only a range: its first port stands for it
			port = hop[:len(hop)-len(strings.TrimLeft(hop, "0123456789"))]
		}
	}
	ep, err := hostPort(strings.Trim(host, "[]"), port)
	if err != nil {
		return Node{}, err
	}

	o := map[string]any{}
	set := func(k string, v any) {
		switch x := v.(type) {
		case string:
			if x == "" {
				return
			}
		case int:
			if x == 0 {
				return
			}
		case bool:
			if !x {
				return
			}
		case []string:
			if len(x) == 0 {
				return
			}
		}
		o[k] = v
	}
	need := func(k, what string) string {
		v := m.str(k)
		if v == "" {
			m.fail("the %s is missing", what)
		}
		return v
	}
	proto, tlsMode := typ, ""
	switch typ {
	case "ss":
		proto = "shadowsocks"
		set("method", strings.ToLower(need("cipher", "cipher")))
		set("password", m.str("password"))
		if v := m.int("udp-over-tcp-version"); m.bool("udp-over-tcp") {
			u := map[string]any{"enabled": true, "version": 1} // Clash's own default is the first version
			if v != 0 {
				u["version"] = v
			}
			o["udp_over_tcp"] = u
		}
		m.shadowsocksPlugin(o)
		m.skip("client-fingerprint") // of the plugin's TLS
	case "vmess":
		set("uuid", need("uuid", "user id"))
		set("security", nonEmpty(m.str("cipher"), "auto"))
		o["alter_id"] = m.int("alterId")
		set("global_padding", m.bool("global-padding"))
		set("authenticated_length", m.bool("authenticated-length"))
		set("packet_encoding", m.packetEncoding())
		tlsMode = "servername"
	case "vless":
		set("uuid", need("uuid", "user id"))
		if e := m.str("encryption"); e != "" && e != "none" {
			m.fail("VLESS encryption isn't supported")
		}
		flow := m.str("flow")
		if flow != "" && flow != "xtls-rprx-vision" {
			m.fail("flow %q isn't supported (only xtls-rprx-vision)", truncate(flow, 40))
		}
		set("flow", flow)
		set("packet_encoding", m.packetEncoding())
		tlsMode = "servername"
	case "trojan":
		set("password", need("password", "password"))
		if ss := m.sub("ss-opts"); ss.bool("enabled") {
			m.fail("%q isn't supported", "ss-opts")
		}
		tlsMode = "always"
	case "anytls":
		set("password", need("password", "password"))
		m.skip("idle-session-check-interval", "idle-session-timeout", "min-idle-session")
		tlsMode = "always"
	case "hysteria2":
		set("password", nonEmpty(m.str("password"), m.str("auth")))
		if obfs, pw := m.str("obfs"), m.str("obfs-password"); obfs == "salamander" {
			o["obfs"] = map[string]any{"type": obfs, "password": pw}
		} else if obfs != "" {
			m.fail("obfuscation %q isn't supported", truncate(obfs, 40))
		}
		tlsMode = "always"
	case "hysteria":
		if p := m.str("protocol"); p != "" && p != "udp" {
			m.fail("hysteria over %q isn't supported", truncate(p, 40))
		}
		set("auth_str", nonEmpty(m.str("auth-str"), m.str("auth_str")))
		set("obfs", m.str("obfs"))
		m.refuse("", "auth")
		if m.str("up") == "" || m.str("down") == "" {
			m.fail("the up and down speeds are missing")
		}
		m.skip("recv-window-conn", "recv-window", "recv_window_conn", "recv_window", "disable-mtu-discovery", "disable_mtu_discovery", "fast-open")
		tlsMode = "always"
	case "tuic":
		m.refuse(" (TUIC v4)", "token")
		set("uuid", need("uuid", "user id"))
		set("password", m.str("password"))
		set("congestion_control", strings.ReplaceAll(m.str("congestion-controller"), "-", "_"))
		set("udp_relay_mode", m.str("udp-relay-mode"))
		set("zero_rtt_handshake", m.bool("reduce-rtt"))
		if ms := m.int("heartbeat-interval"); ms > 0 {
			o["heartbeat"] = strconv.Itoa(ms) + "ms"
		}
		m.refuse("", "udp-over-stream", "ip")
		m.skip("request-timeout", "max-udp-relay-packet-size", "fast-open", "max-open-streams", "cwnd", "recv-window-conn", "recv-window", "disable-mtu-discovery", "udp-over-stream-version")
		tlsMode = "always"
	case "socks5", "http":
		if typ == "socks5" {
			proto = "socks"
			m.refuse(" for SOCKS", "tls")
			m.skip("skip-cert-verify", "fingerprint", "sni")
		} else {
			tlsMode = "sni"
			if h := m.sub("headers"); len(h.v) > 0 {
				o["headers"] = h.strings()
			}
		}
		set("username", m.str("username"))
		set("password", m.str("password"))
	case "ssh":
		set("user", m.str("username"))
		set("password", m.str("password"))
		if k := m.str("private-key"); strings.Contains(k, "PRIVATE KEY") {
			o["private_key"] = splitKeyLines(k)
		} else if k != "" {
			m.fail("the private key is a file on another device")
		}
		set("private_key_passphrase", m.str("private-key-passphrase"))
		set("host_key", m.list("host-key"))
		set("host_key_algorithms", m.list("host-key-algorithms"))
	case "wireguard":
		return m.wireGuard(name, ep)
	default:
		return Node{}, fmt.Errorf("server type %q isn't supported", truncate(typ, 40))
	}

	if typ == "hysteria" || typ == "hysteria2" {
		if hop != "" {
			o["server_ports"] = clashPorts(hop)
		}
		if s := m.int("hop-interval"); s > 0 {
			o["hop_interval"] = strconv.Itoa(s) + "s"
		}
		set("up_mbps", m.mbps("up"))
		set("down_mbps", m.mbps("down"))
	}

	var tr map[string]any
	network := ""
	if typ == "vmess" || typ == "vless" || typ == "trojan" {
		network = strings.ToLower(m.str("network"))
		tr = m.transport(network)
	}
	var tls map[string]any
	insecure := false
	if tlsMode != "" {
		tls, insecure = m.tls(tlsMode, network, tr)
	}
	if typ == "ss" || typ == "vmess" || typ == "vless" || typ == "trojan" {
		if x := m.smux(); x != nil {
			o["multiplex"] = x
		}
	} else if x := m.sub("smux"); x.bool("enabled") {
		m.fail("%q isn't supported for %s", "smux", typ)
	}
	m.rest()
	if *m.bad != nil {
		return Node{}, *m.bad
	}
	return clashNode(name, proto, ep, outbound(proto, ep, o, tls, tr), insecure)
}

// clashNode is a server whose options the engine takes: what CheckTunnel refuses is a skip here, not a failure when it connects.
func clashNode(name, proto string, ep endpoint, o map[string]any, insecure bool) (Node, error) {
	b, err := json.Marshal(o)
	if err != nil {
		return Node{}, errors.New("the options aren't valid")
	}
	if err := config.CheckTunnel(proto, b); err != nil {
		return Node{}, err
	}
	return node(name, proto, ep, o, insecure), nil
}

func (m clashMap) strings() map[string]any {
	out := map[string]any{}
	for k := range m.v {
		out[k] = m.str(k)
	}
	return out
}

func (m clashMap) packetEncoding() string {
	e := m.str("packet-encoding")
	switch {
	case m.bool("xudp") && e == "":
		e = "xudp"
	case m.bool("packet-addr") && e == "":
		e = "packetaddr"
	}
	switch e {
	case "", "none":
		return ""
	case "packet", "packetaddr":
		return "packetaddr"
	case "xudp":
		return "xudp"
	}
	m.fail("packet encoding %q isn't supported", truncate(e, 40))
	return ""
}

// tls reads the TLS settings by way of a link's ([tlsOptions]), so that both refuse the same things. mode is "always" for what is TLS by
// itself, else the name of the server name's key, and `tls` says whether it is on.
func (m clashMap) tls(mode, network string, tr map[string]any) (map[string]any, bool) {
	on, name := true, m.str("sni")
	if mode != "always" {
		on = m.bool("tls")
	}
	if mode == "servername" {
		name = nonEmpty(m.str("servername"), name)
	}
	m.refuse(": refusing to connect without it", "fingerprint", "certificate", "private-key")
	m.refuse("", "ca", "ca-str", "ca_str")
	q := url.Values{"security": {"none"}}
	if on {
		q.Set("security", "tls")
	}
	if h, _ := tr["headers"].(map[string]any); name == "" && network == "ws" { // Clash asks for the name the WebSocket's Host says
		for k, v := range h {
			if s, ok := v.(string); ok && strings.EqualFold(k, "host") {
				name = s
			}
		}
	}
	q.Set("sni", name)
	q.Set("alpn", strings.Join(m.list("alpn"), ","))
	if m.bool("skip-cert-verify") {
		q.Set("insecure", "1")
	}
	if fp := strings.ToLower(m.str("client-fingerprint")); fp != "none" {
		q.Set("fp", fp)
	}
	if r := m.sub("reality-opts"); len(r.v) > 0 {
		q.Set("security", "reality")
		q.Set("pbk", r.str("public-key"))
		q.Set("sid", r.str("short-id"))
		r.skip("support-x25519mlkem768")
		r.rest()
	}
	if e := m.sub("ech-opts"); e.bool("enable") {
		if v := e.str("config"); v != "" {
			q.Set("ech", v)
		} else {
			q.Set("ech", e.str("query-server-name")+"+dns://") // the engine looks the keys up
		}
		e.rest()
	}
	t, insecure, err := tlsOptions(q, "none")
	if err != nil {
		m.fail("%s", err)
	}
	if t != nil && m.bool("disable-sni") {
		t["disable_sni"] = true
	}
	return t, insecure
}

func (m clashMap) transport(network string) map[string]any {
	ws, grpc, h2 := m.sub("ws-opts"), m.sub("grpc-opts"), m.sub("h2-opts")
	m.skip("http-opts")
	t := transport{net: network}
	switch network {
	case "ws":
		t.path = ws.str("path")
		if ws.bool("v2ray-http-upgrade") {
			t.net = "httpupgrade"
		}
	case "grpc":
		t.service = grpc.str("grpc-service-name")
		grpc.skip("grpc-user-agent", "ping-interval", "max-connections", "min-streams", "max-streams")
		grpc.rest()
	case "h2":
		t.path, t.host = h2.str("path"), strings.Join(h2.list("host"), ",")
		h2.rest()
	case "http":
		t.net, t.header = "tcp", "http" // HTTP/1.1 dressing over TCP, not the engine's HTTP transport
	}
	o, err := t.options()
	if err != nil {
		m.fail("%s", err)
		return nil
	}
	if network != "ws" || o == nil {
		return o
	}
	headers := ws.sub("headers").strings()
	if t.net == "httpupgrade" {
		for k, v := range headers {
			if strings.EqualFold(k, "host") {
				o["host"] = v
				delete(headers, k)
			}
		}
	}
	if len(headers) > 0 {
		o["headers"] = headers
	}
	if ed := ws.int("max-early-data"); ed > 0 {
		o["max_early_data"] = ed
	}
	if h := ws.str("early-data-header-name"); h != "" {
		o["early_data_header_name"] = h
	}
	ws.skip("v2ray-http-upgrade-fast-open")
	ws.rest()
	return o
}

func (m clashMap) smux() map[string]any {
	x := m.sub("smux")
	if !x.bool("enabled") {
		return nil
	}
	o := map[string]any{"enabled": true, "protocol": nonEmpty(x.str("protocol"), "h2mux")}
	for k, name := range map[string]string{"max-connections": "max_connections", "min-streams": "min_streams", "max-streams": "max_streams"} {
		if n := x.int(k); n > 0 {
			o[name] = n
		}
	}
	if x.bool("padding") {
		o["padding"] = true
	}
	if b := x.sub("brutal-opts"); b.bool("enabled") {
		o["brutal"] = map[string]any{"enabled": true, "up_mbps": b.mbps("up"), "down_mbps": b.mbps("down")}
	}
	x.skip("statistic", "only-tcp")
	x.rest()
	return o
}

var clashSpeed = regexp.MustCompile(`(?i)^(\d+)\s*(mbps|)$`)

// mbps is a speed of `30`, or `30 Mbps`.
func (m clashMap) mbps(k string) int {
	s := m.str(k)
	if s == "" {
		return 0
	}
	x := clashSpeed.FindStringSubmatch(s)
	if x == nil {
		m.fail("%q isn't a speed in Mbps", m.at+k)
		return 0
	}
	n, err := strconv.Atoi(x[1])
	if err != nil {
		m.fail("%q isn't a speed in Mbps", m.at+k)
	}
	return n
}

// clashPorts maps "20000-30000,40000" to the engine's ranges; one port is a range of itself.
func clashPorts(s string) []string {
	out := splitPorts(s)
	for i, p := range out {
		if !strings.Contains(p, ":") {
			out[i] = p + ":" + p
		}
	}
	return out
}

func splitKeyLines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
}

// sip003 writes a plugin's options the way its command line takes them.
func sip003(kv ...string) string {
	esc := strings.NewReplacer(`\`, `\\`, `;`, `\;`, `=`, `\=`)
	var out []string
	for i := 0; i+1 < len(kv); i += 2 {
		switch kv[i+1] {
		case "":
		case "\x00": // a flag
			out = append(out, kv[i])
		default:
			out = append(out, kv[i]+"="+esc.Replace(kv[i+1]))
		}
	}
	return strings.Join(out, ";")
}

func (m clashMap) shadowsocksPlugin(o map[string]any) {
	p, x := m.str("plugin"), m.sub("plugin-opts")
	switch p {
	case "":
		return
	case "obfs":
		mode := x.str("mode")
		if mode != "http" && mode != "tls" {
			m.fail("obfs mode %q isn't supported", truncate(mode, 40))
		}
		o["plugin"], o["plugin_opts"] = "obfs-local", sip003("obfs", mode, "obfs-host", x.str("host"))
	case "v2ray-plugin":
		if mode := x.str("mode"); mode != "websocket" {
			m.fail("v2ray-plugin mode %q isn't supported", truncate(mode, 40))
		}
		tls, mux := "", "0"
		if x.bool("tls") {
			tls = "\x00"
		}
		if n := x.get("mux"); n == nil || x.bool("mux") { // on unless it is turned off
			mux = ""
		}
		x.refuse("", "skip-cert-verify", "fingerprint", "certificate", "private-key", "headers", "v2ray-http-upgrade", "ech-opts")
		o["plugin"], o["plugin_opts"] = "v2ray-plugin", sip003("mode", "websocket", "tls", tls, "host", x.str("host"), "path", x.str("path"), "mux", mux)
	case "shadow-tls":
		st := map[string]any{"version": 2, "server_name": x.str("host")}
		if v := x.int("version"); v != 0 {
			st["version"] = v
		}
		if pw := x.str("password"); pw != "" {
			st["password"] = pw
		}
		x.refuse("", "skip-cert-verify", "fingerprint", "certificate", "private-key")
		x.skip("alpn")
		o["shadowtls"] = st
	default:
		m.fail("shadowsocks plugin %q isn't supported", truncate(p, 40))
	}
	x.rest()
}

func (m clashMap) wireGuard(name string, ep endpoint) (Node, error) {
	if m.v["amnezia-wg-option"] != nil {
		return Node{}, errors.New("AmneziaWG isn't supported")
	}
	if n := m.get("peers"); n != nil {
		return Node{}, errors.New("a WireGuard server with a list of peers isn't supported")
	}
	var addr []string
	for k, bits := range map[string]string{"ip": "/32", "ipv6": "/128"} {
		if a := m.str(k); a != "" {
			if !strings.Contains(a, "/") {
				a += bits
			}
			addr = append(addr, a)
		}
	}
	sort.Strings(addr)
	peer := map[string]any{"address": ep.host, "port": ep.port, "public_key": m.str("public-key"), "allowed_ips": m.list("allowed-ips")}
	if peer["allowed_ips"].([]string) == nil {
		peer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
	}
	if k := nonEmpty(m.str("pre-shared-key"), m.str("preshared-key")); k != "" {
		peer["pre_shared_key"] = k
	}
	if n := m.int("persistent-keepalive"); n > 0 {
		peer["persistent_keepalive_interval"] = n
	}
	if m.get("reserved") != nil {
		r, err := wgReserved(m.list("reserved"))
		if err != nil {
			m.fail("%s", err)
		}
		peer["reserved"] = r
	}
	o := map[string]any{"type": "wireguard", "private_key": m.str("private-key"), "address": addr, "peers": []any{peer}}
	if n := m.int("mtu"); n > 0 {
		o["mtu"] = n
	}
	m.skip("remote-dns-resolve", "dns", "workers", "refresh-server-ip-interval")
	m.rest()
	if *m.bad != nil {
		return Node{}, *m.bad
	}
	if o["private_key"] == "" || peer["public_key"] == "" || len(addr) == 0 {
		return Node{}, errors.New("a WireGuard server needs a private key, a public key and an address")
	}
	return clashNode(name, "wireguard", ep, o, false)
}

// wgReserved reads the three reserved bytes, as numbers or in base64. They are numbers in the options: Go writes []byte as text.
func wgReserved(v []string) ([]int, error) {
	bad := errors.New("the reserved bytes aren't three numbers")
	if len(v) == 1 {
		raw, ok := decodeBase64(v[0])
		if !ok || len(raw) != 3 {
			return nil, bad
		}
		return []int{int(raw[0]), int(raw[1]), int(raw[2])}, nil
	}
	if len(v) != 3 {
		return nil, bad
	}
	out := make([]int, 3)
	for i, s := range v {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 255 {
			return nil, bad
		}
		out[i] = n
	}
	return out, nil
}
