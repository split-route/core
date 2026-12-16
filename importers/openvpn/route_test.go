package openvpn

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// route lines: net_gateway ones become the bypass, through-the-tunnel ones change nothing, and anything the engine would get wrong is
// refused by name.
func TestRouteDirectives(t *testing.T) {
	ok := []struct {
		lines string
		want  []string
	}{
		{"route 94.182.111.77 255.255.255.255 net_gateway\nroute 94.182.99.192 255.255.255.192 net_gateway\n", []string{"94.182.111.77/32", "94.182.99.192/26"}},
		{"route 10.1.2.3 255.255.0.0 net_gateway 5\n", []string{"10.1.0.0/16"}}, // masked; a metric is fine
		{"route 1.2.3.4\nroute 5.6.7.0 255.255.255.0\nroute 8.8.8.0 255.255.255.0 vpn_gateway\nroute-nopull\n", nil},
		{"route remote_host 255.255.255.255 net_gateway\n", nil},
		{"route 1.2.3.4 255.255.255.255 net_gateway\nroute 1.2.3.4 255.255.255.255 net_gateway\n", []string{"1.2.3.4/32"}},
	}
	for _, c := range ok {
		p, err := Parse([]byte(aliLike + c.lines))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Endpoint(p, "ovpn", "u", "p", ""); err != nil {
			t.Errorf("%q: %v", c.lines, err)
		}
		if got := Bypass(p); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: Bypass = %v, want %v", c.lines, got, c.want)
		}
	}
	bad := []struct{ line, want string }{
		{"route 0.0.0.0 0.0.0.0 net_gateway\n", "wider than a /8"},
		{"route 10.0.0.0 254.0.0.0 net_gateway\n", "wider than a /8"},
		{"route 10.0.0.0 255.0.255.0 net_gateway\n", "netmask"},
		{"route vpn.example.com 255.255.255.255 net_gateway\n", "IPv4 address"},
		{"route 10.0.0.0 255.0.0.0 192.168.1.1\n", "gateway 192.168.1.1"},
		{"route\n", "network"},
	}
	for _, c := range bad {
		p, err := Parse([]byte(aliLike + c.line + c.line))
		if err != nil {
			t.Fatal(err)
		}
		_, err = Endpoint(p, "ovpn", "u", "p", "")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want one naming %q", c.line, err, c.want)
		} else if strings.Count(err.Error(), c.want) != 1 {
			t.Errorf("%q: the same problem twice: %v", c.line, err)
		}
	}
}

// Whatever a route line says, Bypass gives only IPv4 networks of at most a /8, and only from a profile Endpoint took.
func FuzzRoute(f *testing.F) {
	for _, s := range []string{"94.182.99.192 255.255.255.192 net_gateway", "0.0.0.0 0.0.0.0 net_gateway", "remote_host 255.255.255.255 net_gateway", "1.2.3.4", "::1 ffff:: net_gateway"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, args string) {
		if strings.ContainsAny(args, "\n\r<") {
			return
		}
		p, err := Parse([]byte(aliLike + "route " + args + "\n"))
		if err != nil {
			return
		}
		if _, err := Endpoint(p, "ovpn", "u", "p", ""); err != nil {
			return
		}
		for _, b := range Bypass(p) {
			pr, err := netip.ParsePrefix(b)
			if err != nil || !pr.Addr().Is4() || pr.Bits() < MinBypassBits || pr != pr.Masked() {
				t.Fatalf("route %q: bypass %q", args, b)
			}
		}
	})
}
