//go:build !windows

package mobile

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
)

// TunConfig is the VPN the engine wants, in what Kotlin's VpnService.Builder takes. Lists are comma-separated strings (gomobile
// carries no slices): addresses and routes are "address/prefix", packages are application ids.
type TunConfig struct {
	MTU int32
	// Inet4Address and Inet6Address are the tunnel's own addresses.
	Inet4Address, Inet6Address string
	// DNS is the resolver the system is pointed at, usually the tunnel's own address.
	DNS string
	// Inet4Route and Inet6Route are what enters the tunnel; the exclude lists are carved out of them. Routes are empty when
	// AutoRoute is off.
	Inet4Route, Inet6Route               string
	Inet4RouteExclude, Inet6RouteExclude string
	AutoRoute, StrictRoute               bool
	// IncludePackage and ExcludePackage limit the VPN to, or keep it away from, those applications.
	IncludePackage, ExcludePackage string
}

func joinPrefixes(p []netip.Prefix) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = x.String()
	}
	return strings.Join(s, ",")
}

// newTunConfig reads what the engine asked for. The route ranges are what auto-route computes for the platform (the address
// ranges the tun must claim), which is what a VpnService needs: it has no routing table to edit.
func newTunConfig(o *tun.Options, ranges []netip.Prefix, _ option.TunPlatformOptions) (*TunConfig, error) {
	dns, err := o.DNSServerAddress()
	if err != nil {
		return nil, err
	}
	var r4, r6 []netip.Prefix
	for _, p := range ranges {
		if p.Addr().Is4() {
			r4 = append(r4, p)
		} else {
			r6 = append(r6, p)
		}
	}
	d := make([]string, len(dns))
	for i, a := range dns {
		d[i] = a.String()
	}
	return &TunConfig{
		MTU:               int32(o.MTU),
		Inet4Address:      joinPrefixes(o.Inet4Address),
		Inet6Address:      joinPrefixes(o.Inet6Address),
		DNS:               strings.Join(d, ","),
		Inet4Route:        joinPrefixes(r4),
		Inet6Route:        joinPrefixes(r6),
		Inet4RouteExclude: joinPrefixes(o.Inet4RouteExcludeAddress),
		Inet6RouteExclude: joinPrefixes(o.Inet6RouteExcludeAddress),
		AutoRoute:         o.AutoRoute,
		StrictRoute:       o.StrictRoute,
		IncludePackage:    strings.Join(o.IncludePackage, ","),
		ExcludePackage:    strings.Join(o.ExcludePackage, ","),
	}, nil
}
