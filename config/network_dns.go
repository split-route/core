package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// NetworkMatch is the part of a rule about the network this device is on now, not about the connection: its kind, its Wi-Fi name or
// access point, or its router. sing-box has these for route and DNS rules only, not in a rule-set, so they belong to RouteMatch.
type NetworkMatch struct {
	NetworkType []string `json:"network_type,omitempty"` // NetworkTypes
	// WiFiSSID and WiFiBSSID need a system that tells the engine the Wi-Fi's name (Android, with the location permission; Linux). macOS
	// tells it to no background service, so there they never match and GatewayMAC is what names a network.
	WiFiSSID  []string `json:"wifi_ssid,omitempty"`
	WiFiBSSID []string `json:"wifi_bssid,omitempty"`
	// GatewayMAC is the hardware address of the network's router (macOS and Linux; Android tells it to no application).
	GatewayMAC []string `json:"gateway_mac_address,omitempty"`
}

// NetworkTypes are the kinds of network a rule can name.
var NetworkTypes = []string{"wifi", "cellular", "ethernet"}

func (n NetworkMatch) count() int {
	return len(n.NetworkType) + len(n.WiFiSSID) + len(n.WiFiBSSID) + len(n.GatewayMAC)
}

func (n NetworkMatch) validate() error {
	for _, v := range n.NetworkType {
		if !slices.Contains(NetworkTypes, v) {
			return fmt.Errorf("network_type: %q is not one of %s", v, strings.Join(NetworkTypes, ", "))
		}
	}
	for _, v := range n.WiFiSSID {
		if v == "" || len(v) > 32 {
			return fmt.Errorf("wifi_ssid: %q must be 1 to 32 bytes", v)
		}
	}
	for _, f := range []struct {
		name   string
		values []string
	}{{"wifi_bssid", n.WiFiBSSID}, {"gateway_mac_address", n.GatewayMAC}} {
		for _, v := range f.values {
			if m, err := net.ParseMAC(strings.TrimSpace(v)); err != nil || len(m) != 6 {
				return fmt.Errorf("%s: %q is not a hardware address like 1c:3b:f3:00:11:22", f.name, v)
			}
		}
	}
	return nil
}

func (n NetworkMatch) normalized() NetworkMatch {
	macs := func(in []string) []string {
		var out []string
		for _, v := range in {
			if m, err := net.ParseMAC(strings.TrimSpace(v)); err == nil {
				out = append(out, m.String())
			}
		}
		return out
	}
	n.WiFiBSSID, n.GatewayMAC = macs(n.WiFiBSSID), macs(n.GatewayMAC)
	return n
}

// networkSetPrefix starts the tags of the rule-sets that say which kind of network this is. No list's ID has a dot.
const networkSetPrefix = "net."

// NetworkSet is the tag, and the rule-set file's ID, for one of NetworkTypes. sing-box knows the kind only where the platform tells it
// (Android); elsewhere it takes every network for Wi-Fi. There the engine keeps one rule-set per kind, which matches everything while
// the device is on such a network and nothing otherwise, and rewrites it when the network changes: no restart.
func NetworkSet(kind string) string { return networkSetPrefix + kind }

// IsNetworkSet reports whether tag is a NetworkSet.
func IsNetworkSet(tag string) bool { return strings.HasPrefix(tag, networkSetPrefix) }

// NativeNetworkType is whether sing-box itself knows the kind of network here.
func NativeNetworkType() bool { return goos == "android" }

// UsesNetworkType is whether a list depends on the kind of network.
func (c Config) UsesNetworkType() bool {
	return slices.ContainsFunc(c.Lists, func(l List) bool { return l.Match != nil && len(l.Match.NetworkType) > 0 })
}

// conditions are n's fields as sing-box conditions, one each.
func (n NetworkMatch) conditions() []map[string]any {
	var out []map[string]any
	if len(n.NetworkType) > 0 {
		if NativeNetworkType() {
			out = append(out, map[string]any{"network_type": n.NetworkType})
		} else {
			tags := make([]string, len(n.NetworkType))
			for i, k := range n.NetworkType {
				tags[i] = NetworkSet(k)
			}
			out = append(out, map[string]any{"rule_set": tags})
		}
	}
	for _, f := range []struct {
		key    string
		values []string
	}{{"wifi_ssid", n.WiFiSSID}, {"wifi_bssid", n.WiFiBSSID}, {"gateway_mac_address", n.GatewayMAC}} {
		if len(f.values) > 0 {
			out = append(out, map[string]any{f.key: f.values})
		}
	}
	return out
}

// dnsMatch is the condition of a list's DNS rule, which picks the resolver for the names the list sends somewhere, or nil when there is
// nothing a DNS question can be matched by. dnsTag is the names-only twin of the list's rule-set ("": it has none). What only a
// connection has (protocol, client, IP version) is left out.
func dnsMatch(m *RouteMatch, dnsTag string) map[string]any {
	if m == nil {
		return map[string]any{"rule_set": []string{dnsTag}}
	}
	traffic := len(m.Protocol)+len(m.Client) > 0 || m.IPVersion != 0
	network := m.NetworkMatch.conditions()
	if (m.Invert || m.And) && dnsTag == "" && traffic || m.Invert && dnsTag != "" {
		return nil // the part a question has no answer for decides
	}
	var subs []map[string]any
	if dnsTag != "" {
		subs = append(subs, map[string]any{"rule_set": []string{dnsTag}})
	}
	return combine(append(subs, network...), m.And, m.Invert)
}

// combine joins conditions into one: all of them (and) or any (or), negated by invert. Nil for none.
func combine(subs []map[string]any, and, invert bool) map[string]any {
	if len(subs) == 0 {
		return nil
	}
	r := map[string]any{}
	clash := false // two conditions on the same field (rule-sets) can't share a rule: it would match either
	for _, sub := range subs {
		for k, v := range sub {
			_, had := r[k]
			clash = clash || had
			r[k] = v
		}
	}
	if len(subs) > 1 && (!and || clash) {
		mode := "or"
		if and {
			mode = "and"
		}
		r = map[string]any{"type": "logical", "mode": mode, "rules": subs}
	}
	if invert {
		r["invert"] = true
	}
	return r
}

// Host is a name the engine answers itself (DNS.Hosts).
type Host struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// MaxHosts is the most names in DNS.Hosts.
const MaxHosts = 1000

// ValidateHosts checks DNS.Hosts: lower-case names, each once, with addresses in their canonical form.
func ValidateHosts(hosts []Host) error {
	if len(hosts) > MaxHosts {
		return fmt.Errorf("dns hosts: at most %d names", MaxHosts)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if !validHostName(h.Name) {
			return fmt.Errorf("dns hosts: %q is not a lower-case host name", h.Name)
		}
		if seen[h.Name] {
			return fmt.Errorf("dns hosts: %q twice", h.Name)
		}
		seen[h.Name] = true
		if len(h.Addresses) == 0 || len(h.Addresses) > 16 {
			return fmt.Errorf("dns hosts: %q needs 1 to 16 addresses", h.Name)
		}
		for _, a := range h.Addresses {
			if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" || ip.String() != a || ip.Is4In6() {
				return fmt.Errorf("dns hosts: %q is not an IP address in its canonical form", a)
			}
		}
	}
	return nil
}

// validHostName: like a hosts file, one label ("nas") is a name too.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.ContainsFunc(label, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') }) {
			return false
		}
	}
	return true
}

// MinDNSCache and MaxDNSCache bound DNS.CacheSize (sing-box keeps at least the smaller one, and uses it by default).
const (
	MinDNSCache = 1024
	MaxDNSCache = 65536
)

// ValidateDNSCache checks the cache settings of DNS.
func ValidateDNSCache(off, stale bool, size int) error {
	if size != 0 && (size < MinDNSCache || size > MaxDNSCache) {
		return fmt.Errorf("dns cache size %d must be 0 (the default) or from %d to %d", size, MinDNSCache, MaxDNSCache)
	}
	if off && (stale || size != 0) {
		return errors.New("dns: the cache is off, so it has no size and no expired answers")
	}
	return nil
}

const (
	hostsTag = "dns-hosts"
	mdnsTag  = "dns-mdns"
)

// mdnsZones are the names multicast DNS answers: .local and the link-local addresses' reverse names.
var mdnsZones = []string{"local", "254.169.in-addr.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"}

// localNames are the DNS servers and rules for the names the engine answers itself or asks the local network for.
func (d DNS) localNames() (servers, dnsRules []map[string]any) {
	if len(d.Hosts) > 0 {
		names, addrs := make([]string, len(d.Hosts)), map[string]any{}
		for i, h := range d.Hosts {
			names[i], addrs[h.Name] = h.Name, h.Addresses
		}
		servers = append(servers, map[string]any{"type": "hosts", "tag": hostsTag, "predefined": addrs})
		// Any other question about such a name gets an empty answer: asked elsewhere, an HTTPS record could name another address.
		dnsRules = append(dnsRules,
			map[string]any{"domain": names, "query_type": []string{"A", "AAAA"}, "action": "route", "server": hostsTag},
			map[string]any{"domain": names, "action": "predefined", "rcode": "NOERROR"})
	}
	if d.MDNS {
		servers = append(servers, map[string]any{"type": "mdns", "tag": mdnsTag})
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": mdnsZones, "action": "route", "server": mdnsTag})
	}
	return servers, dnsRules
}

// resolveLocalNames is the route rule that looks up, here, the names localNames answers: a connection a proxy takes by name would
// otherwise hand the name to the server, which doesn't know it. Nil when there is none.
func (d DNS) resolveLocalNames() map[string]any {
	r := map[string]any{"action": "resolve", "strategy": "prefer_ipv4"}
	if len(d.Hosts) > 0 {
		names := make([]string, len(d.Hosts))
		for i, h := range d.Hosts {
			names[i] = h.Name
		}
		r["domain"] = names
	}
	if d.MDNS {
		r["domain_suffix"] = []string{"local"}
	}
	if len(r) == 2 {
		return nil
	}
	return r
}

// UDPNAT is how the tun keeps the UDP flows of applications.
type UDPNAT struct {
	Timeout int `json:"udp_timeout,omitempty"` // seconds a quiet flow is kept; 0 is the engine's default, 300
	// Mapping and Filtering are "" (endpoint independent), address_dependent or address_and_port_dependent: when an application's
	// socket gets a new flow, and whose packets are let in to it (RFC 4787).
	Mapping   string `json:"udp_mapping,omitempty"`
	Filtering string `json:"udp_filtering,omitempty"`
	Max       int    `json:"udp_nat_max,omitempty"` // flows kept at once; 0 is the engine's default, 16384
}

// Validate checks the values.
func (u UDPNAT) Validate() error {
	if u.Timeout != 0 && (u.Timeout < 10 || u.Timeout > 3600) {
		return fmt.Errorf("udp timeout %d must be 0 (the default) or from 10 to 3600 seconds", u.Timeout)
	}
	if u.Max != 0 && (u.Max < 1024 || u.Max > 65536) {
		return fmt.Errorf("udp nat max %d must be 0 (the default) or from 1024 to 65536", u.Max)
	}
	for _, v := range []string{u.Mapping, u.Filtering} {
		if !slices.Contains([]string{"", "address_dependent", "address_and_port_dependent"}, v) {
			return fmt.Errorf("udp nat behavior %q is not address_dependent or address_and_port_dependent (endpoint independent is the empty one)", v)
		}
	}
	return nil
}

func (u UDPNAT) apply(tun map[string]any) {
	if u.Timeout != 0 {
		tun["udp_timeout"] = fmt.Sprintf("%ds", u.Timeout)
	}
	if u.Mapping != "" {
		tun["udp_mapping"] = u.Mapping
	}
	if u.Filtering != "" {
		tun["udp_filtering"] = u.Filtering
	}
	if u.Max != 0 {
		tun["udp_nat_max"] = u.Max
	}
}
