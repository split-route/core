package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// masqueDenied: Build sets on_demand for MASQUE, so that it connects only while something uses it. It reports no state to wait for.
var masqueDenied = map[string]bool{"on_demand": true}

// EngineKeys are the top-level keys an exported configuration may hold that Build sets itself; importers drop them.
var EngineKeys = []string{"tag", "domain_resolver", "system", "on_demand"}

func text(o map[string]any, key string) string {
	v, _ := getFold(o, key)
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// checkMASQUE refuses MASQUE options that can't run: it is an HTTP proxy that carries IP packets, always over TLS.
func checkMASQUE(o map[string]any) error {
	if err := checkServer(o); err != nil {
		return err
	}
	return needsTLS(o, "MASQUE")
}

func needsTLS(o map[string]any, name string) error {
	v, _ := getFold(o, "tls")
	tls, _ := v.(map[string]any)
	if on, _ := getFold(tls, "enabled"); on != true {
		return fmt.Errorf("%s runs inside TLS: tls must be enabled", name)
	}
	return nil
}

// naiveTLS are the TLS keys NaiveProxy has: the handshake is Chrome's own, so the rest can't be set, and sing-box refuses to start
// with them.
var naiveTLS = []string{"enabled", "server_name", "certificate", "ech"}

func checkNaive(o map[string]any) error {
	if err := checkServer(o); err != nil {
		return err
	}
	if err := needsTLS(o, "NaiveProxy"); err != nil {
		return err
	}
	v, _ := getFold(o, "tls")
	for k, x := range v.(map[string]any) {
		// A key that says "off" is no request for it.
		if x == false || x == "" || x == nil {
			continue
		}
		if !slices.ContainsFunc(naiveTLS, func(ok string) bool { return canonicalKey(ok) == canonicalKey(k) }) {
			return fmt.Errorf("NaiveProxy uses Chrome's own TLS: %q can't be set", k)
		}
	}
	return nil
}

// checkHTTPClient: a name would point at a client this configuration doesn't have, and the engine wouldn't start.
func checkHTTPClient(o map[string]any) error {
	if v, set := getFold(o, "http_client"); set {
		if _, ok := v.(map[string]any); !ok {
			return errors.New("http_client must be an object")
		}
	}
	return nil
}

// checkHysteria2 checks a Realm, which finds the server in place of an address.
func checkHysteria2(o map[string]any) error {
	v, set := getFold(o, "realm")
	if !set {
		return nil
	}
	r, ok := v.(map[string]any)
	if !ok {
		return errors.New("realm must be an object")
	}
	for _, k := range []string{"server", "server_port", "server_ports"} {
		if _, has := getFold(o, k); has {
			return fmt.Errorf("a realm finds the server itself: %s can't be set with it", k)
		}
	}
	if u, err := url.Parse(text(r, "server_url")); err != nil || u.Host == "" {
		return errors.New("the realm's server_url isn't valid")
	}
	if text(r, "realm_id") == "" {
		return errors.New("the realm's realm_id is missing")
	}
	if s, _ := getFold(r, "stun_servers"); s == nil || s == "" {
		return errors.New("the realm's stun_servers are missing")
	}
	return checkHTTPClient(r)
}

// engineOptions sets the options of a tunnel that are the engine's own beyond its tag and route: see EngineKeys. What a tunnel asks over
// HTTP on the side finds its names with resolver, like the tunnel itself (none of these protocols can go through another server).
func engineOptions(t Tunnel, o map[string]any, resolver string) {
	side := func(in map[string]any) {
		c, _ := getFold(in, "http_client")
		client, _ := c.(map[string]any)
		if client == nil {
			client = map[string]any{}
		}
		client["domain_resolver"] = resolver
		for k := range in {
			if canonicalKey(k) == canonicalKey("http_client") {
				delete(in, k)
			}
		}
		in["http_client"] = client
	}
	switch t.Protocol {
	case "masque":
		o["on_demand"] = true
	case "hysteria2":
		if v, _ := getFold(o, "realm"); v != nil {
			side(v.(map[string]any))
		}
	}
}
