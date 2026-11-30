package config

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// A server can reach its own server through another server (Tunnel.Via) and a few protocols can sit behind ShadowTLS (the
// engine-owned "shadowtls" object in their options). Both are sing-box's `detour`, which tunnel options may never set: the
// engine writes it itself, from IDs checked here.

// MaxChainHops is how many servers a chain may pass through before its own: A through B through C through D is three.
const MaxChainHops = 3

// chainProtocols are the protocols a chain may be made of, as the server that goes through another and as the one it goes
// through. First version, on purpose: all four carry their own UDP (DNS, QUIC) inside the connection the hop gives them, which
// a TCP-only hop (http, ssh, ShadowTLS) or a QUIC protocol can't do, and none is a login session or an endpoint.
var chainProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true, "shadowsocks": true}

// ChainProtocols lists them, for apps that offer the choice.
func ChainProtocols() []string { return []string{"shadowsocks", "trojan", "vless", "vmess"} }

// ChainNode is what the chain rules need to know about a server.
type ChainNode struct {
	ID, Protocol, Via string
}

// CheckChains refuses a chain that can't run: a server that can't go through another, a hop that doesn't exist, isn't allowed,
// or is the server itself, a loop of any length, and more than MaxChainHops hops. The app, the service and the core all call it.
func CheckChains(nodes []ChainNode) error {
	byID := make(map[string]ChainNode, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	for _, n := range nodes {
		if n.Via == "" {
			continue
		}
		if !chainProtocols[n.Protocol] {
			return fmt.Errorf("tunnel %q: a %s server can't go through another server (only vless, vmess, trojan and shadowsocks can)", n.ID, n.Protocol)
		}
		seen := map[string]bool{n.ID: true}
		cur, hops := n, 0
		for cur.Via != "" {
			next, ok := byID[cur.Via]
			switch {
			case !ok:
				return fmt.Errorf("tunnel %q goes through %q, which doesn't exist", cur.ID, cur.Via)
			case seen[next.ID]:
				return fmt.Errorf("tunnel %q goes through itself (a loop through %q)", n.ID, next.ID)
			case !chainProtocols[next.Protocol]:
				return fmt.Errorf("tunnel %q goes through a %s server, which can't carry another server (only vless, vmess, trojan and shadowsocks can)", cur.ID, next.Protocol)
			}
			seen[next.ID] = true
			cur, hops = next, hops+1
			if hops > MaxChainHops {
				return fmt.Errorf("tunnel %q goes through more than %d servers", n.ID, MaxChainHops)
			}
		}
	}
	return nil
}

// stlsProtocols are the protocols that can sit behind ShadowTLS: it is a TCP transport, so all four carry their UDP inside it
// (shadowsocks only with udp_over_tcp, which checkShadowTLS requires).
var stlsProtocols = map[string]bool{"shadowsocks": true, "vmess": true, "trojan": true, "vless": true}

// shadowTLS is the engine-owned "shadowtls" object of a server's options: the three typed fields and nothing else.
type shadowTLS struct {
	Version    int
	Password   string
	ServerName string
}

var sniRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// parseShadowTLS reads the object and refuses anything it does not know: the outbound is built from these fields, never copied.
func parseShadowTLS(v any) (shadowTLS, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return shadowTLS{}, errors.New("shadowtls must be an object")
	}
	for k := range o {
		if k != "version" && k != "password" && k != "server_name" {
			return shadowTLS{}, fmt.Errorf("shadowtls option %q is not allowed (version, password and server_name only)", k)
		}
	}
	var s shadowTLS
	ver, ok := o["version"].(float64)
	if !ok || ver != math.Trunc(ver) || ver < 1 || ver > 3 {
		return s, errors.New("shadowtls version must be 1, 2 or 3")
	}
	s.Version = int(ver)
	s.Password, _ = o["password"].(string)
	if _, set := o["password"]; set && o["password"] != nil {
		if _, isString := o["password"].(string); !isString {
			return s, errors.New("shadowtls password must be text")
		}
	}
	if s.Version >= 2 && s.Password == "" {
		return s, errors.New("shadowtls version 2 and 3 need a password")
	}
	if len(s.Password) > 256 || strings.ContainsAny(s.Password, "\x00\r\n") {
		return s, errors.New("shadowtls password is not valid")
	}
	s.ServerName, _ = o["server_name"].(string)
	if !sniRE.MatchString(s.ServerName) {
		return s, errors.New("shadowtls server_name must be a host name")
	}
	return s, nil
}

// checkShadowTLS validates the "shadowtls" key of a server's options for its protocol, or returns nil when there is none.
func checkShadowTLS(protocol string, o map[string]any) (*shadowTLS, error) {
	var raw any
	found := false
	for k, v := range o {
		if canonicalKey(k) != canonicalKey("shadowtls") {
			continue
		}
		if k != "shadowtls" { // like tag and system: any other spelling would be read by sing-box too
			return nil, fmt.Errorf("option %q is not allowed", k)
		}
		raw, found = v, true
	}
	if !found {
		return nil, nil
	}
	if !stlsProtocols[protocol] {
		return nil, fmt.Errorf("a %s server can't be behind ShadowTLS (only shadowsocks, vmess, trojan and vless can)", protocol)
	}
	s, err := parseShadowTLS(raw)
	if err != nil {
		return nil, err
	}
	if protocol == "shadowsocks" {
		// ShadowTLS carries TCP only: shadowsocks sends UDP (DNS) through the hop's packet connection unless it has UDP over TCP.
		u, _ := getFold(o, "udp_over_tcp")
		on := u == true
		if m, isMap := u.(map[string]any); isMap {
			e, _ := getFold(m, "enabled")
			on = e == true
		}
		if !on {
			return nil, errors.New("a shadowsocks server behind ShadowTLS needs UDP over TCP (udp_over_tcp), or its DNS and other UDP would not work")
		}
	}
	return &s, nil
}
