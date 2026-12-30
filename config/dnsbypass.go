package config

import (
	"net/netip"
	"slices"
	"strings"
)

// Resolvers that answer over HTTPS, which looks like any other site's traffic: only their names and addresses tell it apart. The list is
// of the well-known ones, so a resolver that is not on it is not refused.
var (
	dohNames = []string{
		"dns.google", "dns.google.com", "dns64.dns.google", "one.one.one.one",
		"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
		"dns.adguard.com", "dns-family.adguard.com", "dns-unfiltered.adguard.com",
		"dns.adguard-dns.com", "family.adguard-dns.com", "unfiltered.adguard-dns.com",
		"doh.opendns.com", "doh.familyshield.opendns.com", "doh.sandbox.opendns.com", "doh.umbrella.com", "dns.umbrella.com",
		"doh.cleanbrowsing.org", "doh.dns.sb", "doh.sb", "dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn",
		"doh.libredns.gr", "ordns.he.net", "wikimedia-dns.org", "doh.applied-privacy.net", "doh.xfinity.com",
	}
	// dohSuffixes are resolvers whose clients each get a name of their own under them.
	dohSuffixes = []string{
		"cloudflare-dns.com", "cloudflare-gateway.com", "dns.nextdns.io", "d.adguard-dns.com", "dns.controld.com",
		"freedns.controld.com", "dns.mullvad.net", "joindns4.eu",
	}
	dohAddresses = []string{
		"1.1.1.0/30", "1.0.0.0/30", "2606:4700:4700::/64", // Cloudflare
		"8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::/64", // Google
		"9.9.9.9/32", "9.9.9.10/32", "9.9.9.11/32", "149.112.112.0/24", "2620:fe::/64", // Quad9
		"208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32", "2620:119:35::/64", "2620:119:53::/64", // OpenDNS
		"94.140.14.0/24", "94.140.15.0/24", // AdGuard
		"45.90.28.0/24", "45.90.30.0/24", // NextDNS
		"76.76.2.0/24", "76.76.10.0/24", // Control D
		"185.228.168.0/24", "185.228.169.0/24", // CleanBrowsing
		"194.242.2.0/24",               // Mullvad
		"223.5.5.5/32", "223.6.6.6/32", // AliDNS
		"1.12.12.12/32", "120.53.53.53/32", // DNSPod
	}
)

// dnsBypassRules refuse encrypted DNS that an application or the system asks by itself: over TLS and QUIC by their port, over HTTPS by who
// is asked. Only what came through the tun is refused. A browser refused by a proxy would ask the system's resolver, outside the proxy.
func dnsBypassRules() []map[string]any {
	tun := []string{tunTag}
	return []map[string]any{
		{"inbound": tun, "port": 853, "action": "reject"},
		{"inbound": tun, "domain": dohNames, "domain_suffix": dohSuffixes, "action": "reject"},
		{"inbound": tun, "ip_cidr": dohAddresses, "port": 443, "action": "reject"},
	}
}

// noBrowserDNS answers the name Firefox asks before it turns DNS over HTTPS on by itself: no such name means it must not.
func noBrowserDNS() map[string]any {
	return map[string]any{"domain": []string{"use-application-dns.net"}, "action": "predefined", "rcode": "NXDOMAIN"}
}

// BypassesDNS is whether BlockDNSBypass refuses a connection to host (empty: not known) or addrs, at port.
func BypassesDNS(host string, addrs []netip.Addr, port uint16) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if port == 853 || slices.Contains(dohNames, host) ||
		slices.ContainsFunc(dohSuffixes, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) }) {
		return true
	}
	return port == 443 && slices.ContainsFunc(dohAddresses, func(cidr string) bool {
		p := netip.MustParsePrefix(cidr)
		return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return p.Contains(a.Unmap()) })
	})
}
