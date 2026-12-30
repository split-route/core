package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Endpoint is where a tunnel's server is: what an app measures with a TCP connect or a ping, outside the tunnel.
type Endpoint struct {
	Host string // a name or an IP address
	Port int
	// UDP is set when the server speaks only UDP (WireGuard, Hysteria, TUIC, OpenVPN over UDP): a TCP connect to its port
	// means nothing.
	UDP bool
	// Front is the host the transport asks for (a WebSocket, HTTPUpgrade or HTTP `Host`), when it is a name other than Host: behind a CDN
	// it is the domain of the real server, while Host is a CDN address. Empty when there is none. Only a country lookup reads it.
	Front string
}

// ErrNoServerAddress is TunnelEndpoint's error for a tunnel that finds its server through others (a Hysteria2 realm): there is no address of its own to measure.
var ErrNoServerAddress = errors.New("the server has no address of its own")

// udpProtocols are the protocols that carry nothing over TCP.
var udpProtocols = map[string]bool{"wireguard": true, "hysteria": true, "hysteria2": true, "tuic": true, "ikev1": true}

// TunnelEndpoint reads the server of a tunnel from its protocol and options (the ones an importer returned). An OpenVPN
// tunnel with several remotes gives the first; it is UDP only when no remote uses TCP.
func TunnelEndpoint(protocol string, options json.RawMessage) (Endpoint, error) {
	var o struct {
		Server     string `json:"server"`
		ServerPort any    `json:"server_port"`
		// A WireGuard tunnel has peers in place of one server.
		Peers []struct {
			Address string `json:"address"`
			Port    any    `json:"port"`
		} `json:"peers"`
		Realm     any             `json:"realm"`
		QUIC      bool            `json:"quic"`
		Version   any             `json:"version"`
		Transport json.RawMessage `json:"transport"` // an object, or IKEv2's plain name
		Servers   []struct {
			Server     string `json:"server"`
			ServerPort any    `json:"server_port"`
			Network    string `json:"network"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return Endpoint{}, fmt.Errorf("the options aren't valid: %w", err)
	}
	if o.Realm != nil {
		return Endpoint{}, ErrNoServerAddress
	}
	if protocol == "openconnect" { // `server` is an https address with an optional port and path
		u, err := openConnectServer(o.Server)
		if err != nil {
			return Endpoint{}, err
		}
		port := 443
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return Endpoint{}, errors.New("the server's port isn't valid")
			}
			port = n
		}
		return Endpoint{Host: u.Hostname(), Port: port}, nil
	}
	var transport struct {
		Type    string         `json:"type"`
		Host    any            `json:"host"` // httpupgrade: a name; http: names
		Headers map[string]any `json:"headers"`
	}
	ikeTransport := "udp"
	if protocol == "ikev2" {
		if len(o.Transport) > 0 {
			if err := json.Unmarshal(o.Transport, &ikeTransport); err != nil {
				return Endpoint{}, fmt.Errorf("the options aren't valid: %w", err)
			}
		}
	} else if len(o.Transport) > 0 {
		if err := json.Unmarshal(o.Transport, &transport); err != nil {
			return Endpoint{}, fmt.Errorf("the options aren't valid: %w", err)
		}
	}
	if o.ServerPort == nil { // the ports these two have when none is given
		switch {
		case protocol == "sstp" || protocol == "masque" || protocol == "naive":
			o.ServerPort = 443.0
		case protocol == "ikev1", protocol == "ikev2" && (ikeTransport == "udp" || ikeTransport == ""):
			o.ServerPort = 500.0
		case protocol == "ikev2":
			o.ServerPort = 4500.0
		}
	}
	if len(o.Servers) > 0 {
		s := o.Servers[0]
		port, ok := portNumber(s.ServerPort)
		if s.Server == "" || !ok {
			return Endpoint{}, errors.New("the server's address is missing")
		}
		udp := true
		for _, r := range o.Servers {
			if !strings.HasPrefix(strings.ToLower(r.Network), "udp") {
				udp = false
			}
		}
		return Endpoint{Host: s.Server, Port: port, UDP: udp}, nil
	}
	if len(o.Peers) > 0 {
		p := o.Peers[0]
		port, ok := portNumber(p.Port)
		if p.Address == "" || !ok {
			return Endpoint{}, errors.New("the peer's address is missing")
		}
		return Endpoint{Host: p.Address, Port: port, UDP: true}, nil
	}
	port, ok := portNumber(o.ServerPort)
	if o.Server == "" || !ok {
		return Endpoint{}, errors.New("the server's address is missing")
	}
	return Endpoint{Host: o.Server, Port: port, UDP: udpProtocols[protocol] || protocol == "ikev2" && ikeTransport != "tcp" || protocol == "naive" && o.QUIC || protocol == "masque" && (o.Version == nil || o.Version == 0.0 || o.Version == 3.0), Front: transportHost(o.Server, transport.Type, transport.Host, transport.Headers)}, nil
}

// transportHost is the host a WebSocket, HTTPUpgrade or HTTP transport asks for, or "" when there is none or it is the server's own.
// A TLS server name is not read: it is often a decoy (a popular site's name), and so is no sign of where the server is.
func transportHost(server, typ string, host any, headers map[string]any) string {
	var v any
	switch typ {
	case "ws":
		for k, h := range headers {
			if strings.EqualFold(k, "host") {
				v = h
			}
		}
	case "httpupgrade", "http":
		v = host
	}
	if l, ok := v.([]any); ok && len(l) > 0 {
		v = l[0]
	}
	s, _ := v.(string)
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, server) {
		return ""
	}
	return s
}

// portNumber reads a JSON port (a number or a numeric string) in 1-65535.
func portNumber(v any) (int, bool) {
	var n int
	switch x := v.(type) {
	case float64:
		n = int(x)
		if float64(n) != x {
			return 0, false
		}
	case string:
		var err error
		if n, err = strconv.Atoi(x); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return n, n >= 1 && n <= 65535
}
