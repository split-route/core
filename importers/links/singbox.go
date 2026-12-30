package links

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/split-route/core/config"
)

// leafTypes are the sing-box outbound types that are one server. Groups
// (selector, urltest), direct, block and dns are not tunnels.
var leafTypes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria2": true, "tuic": true, "anytls": true,
	"hysteria": true, "socks": true, "http": true, "ssh": true, "snell": true, "naive": true,
}

// parseSingBox reads the outbounds of a sing-box configuration. The options are
// the user's own, so they pass the same checks as any tunnel's (core.CheckTunnel
// refuses file paths and keys that steer the engine's traffic); only the keys
// the engine owns are removed here: a current sing-box export sets
// domain_resolver on every outbound.
func parseSingBox(s string) (Result, error) {
	var c struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return Result{}, errors.New("the JSON is malformed")
	}
	if len(c.Outbounds)+len(c.Endpoints) == 0 {
		return Result{}, errors.New("this JSON has no outbounds to import")
	}
	if len(c.Outbounds)+len(c.Endpoints) > MaxNodes {
		return Result{}, fmt.Errorf("more than %d outbounds; import fewer at a time", MaxNodes)
	}
	var res Result
	// A ShadowTLS outbound is not a server: it is the transport another outbound goes through (its `detour`). It becomes the
	// "shadowtls" object of that server, which takes the ShadowTLS outbound's address as its own.
	stls := map[string]map[string]any{}
	for _, o := range c.Outbounds {
		if typ, _ := o["type"].(string); typ == "shadowtls" {
			if tag, _ := o["tag"].(string); tag != "" {
				stls[tag] = o
			}
		}
	}
	consumed := map[string]bool{}
	for _, o := range c.Outbounds {
		typ, _ := o["type"].(string)
		tag, _ := o["tag"].(string)
		if _, realm := o["realm"]; typ == "hysteria2" && realm {
			res.add(realmNode(o, tag))
			continue
		}
		switch {
		case leafTypes[typ]:
		case typ == "shadowtls":
			continue // reported below when nothing goes through it
		case typ == "selector" || typ == "urltest" || typ == "direct" || typ == "block" || typ == "dns":
			continue // not a server; not worth a skip line
		default:
			res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: fmt.Sprintf("outbound type %q isn't supported", typ)})
			continue
		}
		if d, has := o["detour"]; has {
			name, _ := d.(string)
			front, ok := stls[name]
			if !ok || name == "" {
				res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: fmt.Sprintf("it goes through %q, which isn't a ShadowTLS outbound (servers are chained in the app)", name)})
				continue
			}
			if reason := mergeShadowTLS(o, front); reason != "" {
				res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: reason})
				continue
			}
			consumed[name] = true
		}
		delete(o, "tag")
		delete(o, "domain_resolver")
		host, _ := o["server"].(string)
		port := portOf(o["server_port"])
		if host == "" || port == 0 {
			res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: "the server or port is missing"})
			continue
		}
		ep := endpoint{host: host, port: port}
		n := Node{Name: nonEmpty(tag, host), Protocol: typ, Options: o, Server: ep.display()}
		if tls, ok := o["tls"].(map[string]any); ok && tls["insecure"] == true {
			n.Warning = "Certificate checks are off for this server."
		}
		res.Nodes = append(res.Nodes, n)
	}
	for tag := range stls {
		if !consumed[tag] {
			res.Skipped = append(res.Skipped, Skip{Label: tag, Reason: "a ShadowTLS outbound is only supported in front of a server (shadowsocks, vmess, trojan or vless) that goes through it"})
		}
	}
	for _, e := range c.Endpoints {
		typ, _ := e["type"].(string)
		tag, _ := e["tag"].(string)
		if typ == "openconnect" {
			if n, skip := openConnectNode(e, tag); skip != nil {
				res.Skipped = append(res.Skipped, *skip)
			} else {
				res.Nodes = append(res.Nodes, n)
			}
			continue
		}
		if proto := map[string]string{"sstp-client": "sstp", "ikev2-client": "ikev2", config.IKEv1Type: "ikev1"}[typ]; proto != "" {
			if n, skip := signInNode(e, tag, proto); skip != nil {
				res.Skipped = append(res.Skipped, *skip)
			} else {
				res.Nodes = append(res.Nodes, n)
			}
			continue
		}
		if typ == "masque-client" {
			res.add(masqueNode(e, tag))
			continue
		}
		if typ != "wireguard" {
			res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: fmt.Sprintf("%s endpoints aren't supported yet", typ)})
			continue
		}
		delete(e, "tag")
		delete(e, "domain_resolver")
		peers, _ := e["peers"].([]any)
		var host string
		var port int
		if len(peers) > 0 {
			p, _ := peers[0].(map[string]any)
			host, _ = p["address"].(string)
			port = portOf(p["port"])
		}
		if host == "" || port == 0 {
			res.Skipped = append(res.Skipped, Skip{Label: nonEmpty(tag, typ), Reason: "the peer's address or port is missing"})
			continue
		}
		res.Nodes = append(res.Nodes, Node{Name: nonEmpty(tag, host), Protocol: typ, Options: e, Server: endpoint{host: host, port: port}.display()})
	}
	return res, nil
}

// mergeShadowTLS turns "o goes through the ShadowTLS outbound front" into o's own engine-owned "shadowtls" object, with the
// front's address as o's server (ShadowTLS dials its own server and ignores where o says it wants to go). It returns why it can't:
// whatever the object can't hold is refused by name, never dropped.
func mergeShadowTLS(o, front map[string]any) string {
	switch o["type"] {
	case "shadowsocks", "vmess", "trojan", "vless":
	default:
		return fmt.Sprintf("a %v server can't be behind ShadowTLS (only shadowsocks, vmess, trojan and vless can)", o["type"])
	}
	for k := range front {
		switch k {
		case "type", "tag", "server", "server_port", "version", "password", "tls", "domain_resolver":
		default:
			return fmt.Sprintf("the ShadowTLS outbound has %q, which isn't supported", k)
		}
	}
	tls, _ := front["tls"].(map[string]any)
	for k := range tls {
		if k != "enabled" && k != "server_name" {
			return fmt.Sprintf("the ShadowTLS outbound's tls has %q, which isn't supported (only server_name)", k)
		}
	}
	host, _ := front["server"].(string)
	port := portOf(front["server_port"])
	sni, _ := tls["server_name"].(string)
	if host == "" || port == 0 || tls["enabled"] != true || sni == "" {
		return "the ShadowTLS outbound needs a server, a port and tls with a server_name"
	}
	version := 1.0
	if v, set := front["version"]; set {
		f, ok := v.(float64)
		if !ok {
			return "the ShadowTLS version isn't a number"
		}
		version = f
	}
	st := map[string]any{"version": version, "server_name": sni}
	if pw, _ := front["password"].(string); pw != "" {
		st["password"] = pw
	}
	delete(o, "detour")
	o["shadowtls"] = st
	o["server"], o["server_port"] = host, float64(port)
	return ""
}

// openConnectNode reads an OpenConnect endpoint. The server is an https address (no port field: the port is part of it); a
// stored user name or password is refused rather than dropped, because the person would believe it was saved: the sign-in
// is asked for when the tunnel starts.
func openConnectNode(e map[string]any, tag string) (Node, *Skip) {
	label := nonEmpty(tag, "openconnect")
	if skip := storedSignIn(e, label, "username", "password", "cookie", "form_entries"); skip != nil {
		return Node{}, skip
	}
	server, _ := e["server"].(string)
	raw := server
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if server == "" || err != nil || u.Hostname() == "" {
		return Node{}, &Skip{Label: label, Reason: "the server's address is missing or isn't valid"}
	}
	delete(e, "tag")
	delete(e, "domain_resolver")
	display := u.Hostname()
	if p := u.Port(); p != "" {
		display += ":" + p
	}
	return Node{Name: nonEmpty(tag, u.Hostname()), Protocol: "openconnect", Options: e, Server: display}, nil
}

// storedSignIn refuses an endpoint that holds one of keys.
func storedSignIn(e map[string]any, label string, keys ...string) *Skip {
	for key := range e { // sing-box reads a key without regard to case, so this does too
		for _, k := range keys {
			if strings.EqualFold(key, k) {
				return &Skip{Label: label, Reason: fmt.Sprintf("%q can't be saved with the server: the sign-in is asked for when it connects", key)}
			}
		}
	}
	return nil
}

// signInNode reads an SSTP, IKEv1 or IKEv2 client endpoint. Like OpenConnect's, its user name and password are never saved with it.
func signInNode(e map[string]any, tag, protocol string) (Node, *Skip) {
	label := nonEmpty(tag, protocol)
	if skip := storedSignIn(e, label, "username", "password"); skip != nil {
		return Node{}, skip
	}
	delete(e, "tag")
	delete(e, "domain_resolver")
	delete(e, "system") // the engine's own
	b, err := json.Marshal(e)
	if err != nil {
		return Node{}, &Skip{Label: label, Reason: "the options aren't valid"}
	}
	ep, err := config.TunnelEndpoint(protocol, b)
	if err != nil {
		return Node{}, &Skip{Label: label, Reason: err.Error()}
	}
	n := Node{Name: nonEmpty(tag, ep.Host), Protocol: protocol, Options: e, Server: endpoint{host: ep.Host, port: ep.Port}.display()}
	if tls, ok := e["tls"].(map[string]any); ok && tls["insecure"] == true {
		n.Warning = "Certificate checks are off for this server."
	}
	return n, nil
}

func (r *Result) add(n Node, skip *Skip) {
	if skip != nil {
		r.Skipped = append(r.Skipped, *skip)
	} else {
		r.Nodes = append(r.Nodes, n)
	}
}

// realmNode reads a Hysteria2 server found through a realm: it has no address of its own.
func realmNode(o map[string]any, tag string) (Node, *Skip) {
	server := ""
	if realm, ok := o["realm"].(map[string]any); ok {
		if u, err := url.Parse(fmt.Sprint(realm["server_url"])); err == nil {
			server = u.Hostname()
		}
	}
	return checkedNode(o, tag, "hysteria2", server)
}

// masqueNode reads a MASQUE client endpoint. Its user name and password are the proxy's, like an HTTP proxy's, and stay with it.
func masqueNode(e map[string]any, tag string) (Node, *Skip) {
	b, err := json.Marshal(e)
	if err != nil {
		return Node{}, &Skip{Label: nonEmpty(tag, "masque"), Reason: "the options aren't valid"}
	}
	ep, err := config.TunnelEndpoint("masque", b)
	if err != nil {
		return Node{}, &Skip{Label: nonEmpty(tag, "masque"), Reason: err.Error()}
	}
	return checkedNode(e, tag, "masque", endpoint{host: ep.Host, port: ep.Port}.display())
}

// checkedNode is a server the engine has checked, without the keys that are the engine's own.
func checkedNode(o map[string]any, tag, protocol, server string) (Node, *Skip) {
	label := nonEmpty(tag, protocol)
	for _, k := range config.EngineKeys {
		delete(o, k)
	}
	b, err := json.Marshal(o)
	if err != nil {
		return Node{}, &Skip{Label: label, Reason: "the options aren't valid"}
	}
	if err := config.CheckTunnel(protocol, b); err != nil {
		return Node{}, &Skip{Label: label, Reason: err.Error()}
	}
	n := Node{Name: nonEmpty(tag, server), Protocol: protocol, Options: o, Server: server}
	if tls, ok := o["tls"].(map[string]any); ok && tls["insecure"] == true {
		n.Warning = "Certificate checks are off for this server."
	}
	return n, nil
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func portOf(v any) int {
	switch x := v.(type) {
	case float64:
		if x >= 1 && x <= 65535 {
			return int(x)
		}
	case string:
		if p, err := strconv.Atoi(x); err == nil && p >= 1 && p <= 65535 {
			return p
		}
	}
	return 0
}
