//go:build !windows

package mobile

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// The kill switch of an Android phone. Android lets one VPN hold the network, and a VpnService may replace its own tunnel with
// another atomically, so the guard is a second tunnel (a "hole") that takes every packet and reads none of them. Kotlin puts the
// hole up when the switch is armed with no real tunnel up, and the real tunnel replaces it in one step when it opens. A real tunnel
// that is up is left alone. The engine's own sockets are protected (Platform.Protect), so they bypass the hole and the engine can
// come back up while it holds.
//
// What it cannot do: the hole is owned by this process. If Android kills the process, the hole goes with it. Only the system's
// own "Always-on VPN" with "Block connections without VPN" covers that, and no app can switch it on.

// lanV4 is what a hole leaves reachable when the local network is allowed.
var lanV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// lanV6 is the same for IPv6: unique-local, link-local and multicast.
var lanV6 = []netip.Prefix{
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// holeRoutes are the routes of the hole: all of IPv4 and IPv6 or, with lan, everything but the local networks, as the fewest prefixes
// that cover the rest. exclude (the networks the tun leaves out) stay reachable too. IPv6 is not cut to the global unicast range: an IPv6-only mobile network reaches IPv4 hosts through NAT64
// (64:ff9b::/96), which lies outside 2000::/3 and would leak.
func holeRoutes(lan bool, exclude []netip.Prefix) (v4, v6 []netip.Prefix) {
	var out4, out6 []netip.Prefix
	if lan {
		out4, out6 = slices.Clone(lanV4), slices.Clone(lanV6)
	}
	for _, p := range exclude {
		if p.Addr().Is4() {
			out4 = append(out4, p)
		} else {
			out6 = append(out6, p)
		}
	}
	return complement(netip.MustParsePrefix("0.0.0.0/0"), out4), complement(netip.MustParsePrefix("::/0"), out6)
}

// complement returns the fewest prefixes that cover whole except the excluded ones.
func complement(whole netip.Prefix, excluded []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	var walk func(p netip.Prefix)
	walk = func(p netip.Prefix) {
		overlap := false
		for _, e := range excluded {
			if e.Bits() <= p.Bits() && e.Contains(p.Addr()) {
				return // p is inside an excluded range
			}
			if p.Contains(e.Addr()) {
				overlap = true
			}
		}
		if !overlap {
			out = append(out, p)
			return
		}
		lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
		hi := netip.PrefixFrom(flipBit(p.Addr(), p.Bits()), p.Bits()+1)
		walk(lo)
		walk(hi)
	}
	walk(whole)
	return out
}

// flipBit sets bit n (from the left) of a, which a prefix of n bits has clear.
func flipBit(a netip.Addr, n int) netip.Addr {
	b := a.AsSlice()
	b[n/8] |= 0x80 >> (n % 8)
	r, _ := netip.AddrFromSlice(b)
	return r
}

func joinRoutes(p []netip.Prefix) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = x.String()
	}
	return strings.Join(s, ",")
}

// killSwitch is the supervisor's KillSwitch over the phone's [Platform].
type killSwitch struct {
	p Platform

	mu    sync.Mutex
	armed bool
	err   string
}

func newKillSwitch(p Platform) *killSwitch { return &killSwitch{p: p} }

// Set arms the hole (the phone's VpnService holds it from now on) or releases it. An error stops the apply, so the VPN never comes
// up believing it is protected. Other VPNs' addresses mean nothing here: a phone runs one VPN at a time. Turning it off always succeeds as far as the supervisor is concerned.
func (k *killSwitch) Set(on, lan bool, exclude []netip.Prefix, _ []netip.Addr) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	v4, v6 := holeRoutes(lan, exclude)
	if !on {
		v4, v6 = nil, nil
	}
	if err := k.p.SetKillSwitch(on, joinRoutes(v4), joinRoutes(v6)); err != nil {
		// Whatever the phone still holds, it is not what was asked for: never report armed after a failure.
		k.err, k.armed = err.Error(), false
		if !on {
			return nil
		}
		return err
	}
	k.armed, k.err = on, ""
	return nil
}

// Restore does nothing: a hole does not outlive its process, so there is nothing recorded to bring back.
func (k *killSwitch) Restore() bool { return false }

func (k *killSwitch) Status() (bool, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed, k.err
}
