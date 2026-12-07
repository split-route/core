package supervisor

import (
	"net"
	"slices"
	"strings"
)

// networkSignature is a short text that changes when the machine's network does: the IPv4 addresses of its interfaces that are up and that
// are not loopback or a tunnel (the tunnels' own address stays the same while they are up, and our own is not a change of network).
// "" when the interfaces cannot be read (Android hides them from an app), which is never a change.
func networkSignature() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || isTunnelName(i.Name) {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		parts = append(parts, i.Name)
		for _, a := range addrs {
			// IPv4 only: the temporary IPv6 addresses of a phone or a Mac rotate by themselves, which is no change of network.
			if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil && !ip.IsLinkLocalUnicast() {
				parts = append(parts, i.Name+"="+a.String())
			}
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func isTunnelName(name string) bool {
	for _, p := range []string{"utun", "tun", "tap", "wg", "ppp", "ipsec", "vpn", "wintun"} {
		if strings.HasPrefix(strings.ToLower(name), p) {
			return true
		}
	}
	return false
}
