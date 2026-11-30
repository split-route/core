package links

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// wgConfRe finds a wg-quick configuration: it has an [Interface] section on a line of its own.
var wgConfRe = regexp.MustCompile(`(?mi)^\s*\[Interface\]\s*$`)

// amneziaKeys are AmneziaWG's obfuscation settings. The engine's WireGuard doesn't speak them, and a tunnel that dropped
// them would not connect without saying why, so a configuration that has one is refused by name.
var amneziaKeys = map[string]bool{"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "i1": true, "i2": true, "i3": true, "i4": true, "i5": true}

// ignoredWGKeys are wg-quick settings about the machine around the tunnel, not the tunnel: the engine routes by lists and
// resolves names itself, and runs no commands.
var ignoredWGKeys = map[string]bool{"dns": true, "table": true, "saveconfig": true, "fwmark": true,
	"preup": true, "postup": true, "predown": true, "postdown": true}

// parseWireGuardConf reads a wg-quick configuration (what `wg-quick up` takes, and what WireGuard apps export) as one
// WireGuard tunnel with every peer in it. Names, the private key and the addresses are required; an unknown key is
// refused by name, like every importer here.
func parseWireGuardConf(s string) (Result, error) {
	type section struct {
		name string
		kv   [][2]string
	}
	var sections []section
	for _, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sections = append(sections, section{name: strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))})
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || len(sections) == 0 {
			return Result{}, fmt.Errorf("line %q isn't a setting of a WireGuard configuration", truncate(line, 30))
		}
		sections[len(sections)-1].kv = append(sections[len(sections)-1].kv, [2]string{strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)})
	}

	o := map[string]any{"type": "wireguard"}
	var peers []any
	ignored := map[string]bool{}
	haveInterface := false
	for _, sec := range sections {
		switch sec.name {
		case "interface":
			if haveInterface {
				return Result{}, errors.New("more than one [Interface] section")
			}
			haveInterface = true
			for _, kv := range sec.kv {
				k, v := kv[0], kv[1]
				switch {
				case k == "privatekey":
					o["private_key"] = v
				case k == "address":
					o["address"] = splitList(v)
				case k == "listenport":
					n, err := strconv.Atoi(v)
					if err != nil || n < 1 || n > 65535 {
						return Result{}, fmt.Errorf("ListenPort %q isn't a port", v)
					}
					o["listen_port"] = n
				case k == "mtu":
					n, err := strconv.Atoi(v)
					if err != nil || n < 576 || n > 65535 {
						return Result{}, fmt.Errorf("MTU %q isn't between 576 and 65535", v)
					}
					o["mtu"] = n
				case amneziaKeys[k]:
					return Result{}, errors.New("this is an AmneziaWG configuration (it has obfuscation settings), which the engine can't run")
				case ignoredWGKeys[k]:
					ignored[k] = true
				default:
					return Result{}, fmt.Errorf("the [Interface] setting %q isn't supported", k)
				}
			}
		case "peer":
			p := map[string]any{}
			for _, kv := range sec.kv {
				k, v := kv[0], kv[1]
				switch k {
				case "publickey":
					p["public_key"] = v
				case "presharedkey":
					p["pre_shared_key"] = v
				case "allowedips":
					p["allowed_ips"] = splitList(v)
				case "endpoint":
					host, port, err := net.SplitHostPort(v)
					n, perr := strconv.Atoi(port)
					if err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
						return Result{}, fmt.Errorf("Endpoint %q isn't host:port", v)
					}
					p["address"], p["port"] = host, n
				case "persistentkeepalive":
					n, err := strconv.Atoi(v)
					if err != nil || n < 0 || n > 65535 {
						return Result{}, fmt.Errorf("PersistentKeepalive %q isn't a number of seconds", v)
					}
					if n > 0 {
						p["persistent_keepalive_interval"] = n
					}
				default:
					if amneziaKeys[k] {
						return Result{}, errors.New("this is an AmneziaWG configuration (it has obfuscation settings), which the engine can't run")
					}
					return Result{}, fmt.Errorf("the [Peer] setting %q isn't supported", k)
				}
			}
			if p["public_key"] == nil || p["address"] == nil {
				return Result{}, errors.New("a [Peer] needs a PublicKey and an Endpoint (this tunnel dials the server)")
			}
			peers = append(peers, p)
		default:
			return Result{}, fmt.Errorf("the section [%s] isn't part of a WireGuard configuration", sec.name)
		}
	}
	if !haveInterface || o["private_key"] == nil {
		return Result{}, errors.New("a WireGuard configuration needs an [Interface] with a PrivateKey")
	}
	if a, _ := o["address"].([]string); len(a) == 0 {
		return Result{}, errors.New("a WireGuard configuration needs an Address in its [Interface]")
	}
	if len(peers) == 0 {
		return Result{}, errors.New("a WireGuard configuration needs a [Peer]")
	}
	o["peers"] = peers
	first := peers[0].(map[string]any)
	host, port := first["address"].(string), first["port"].(int)
	n := Node{Name: host, Protocol: "wireguard", Options: o, Server: endpoint{host: host, port: port}.display()}
	if len(ignored) > 0 {
		n.Warning = "Its DNS, routing-table and script lines are ignored: the app routes by its own rules."
	}
	return Result{Nodes: []Node{n}}, nil
}
