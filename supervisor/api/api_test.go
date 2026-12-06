package api

import (
	"net/netip"
	"testing"
)

// The app stores a resolver address only in the text Go prints back (netip's String), and only for addresses the service accepts.
// These lists are the same as the app's ResolverAddressTests: if one side's idea of canonical or acceptable changes, both fail.
func TestResolverAddressVectors(t *testing.T) {
	for _, v := range [][2]string{
		{"1.1.1.1", "1.1.1.1"}, {"8.8.8.8", "8.8.8.8"}, {"10.0.0.53", "10.0.0.53"}, {"192.168.1.1", "192.168.1.1"},
		{"2606:4700:4700::1111", "2606:4700:4700::1111"},
		{"2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"},
		{"2606:4700:4700::ABCD", "2606:4700:4700::abcd"},
		{"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
		{"2001:0db8:0:1:0:0:0:1", "2001:db8:0:1::1"},
		{"1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"},
		{"fd00::53", "fd00::53"},
	} {
		a, err := netip.ParseAddr(v[0])
		if err != nil || a.String() != v[1] {
			t.Errorf("%s prints %q (%v), the app expects %q", v[0], a.String(), err, v[1])
		}
		// What the app stores (the canonical text) is accepted by the service's validator.
		if err := (Snapshot{DNS: &DNSSpec{Server: v[1]}}).Validate(); err != nil {
			t.Errorf("the service refuses %q, which the app stores: %v", v[1], err)
		}
	}
	// What the app refuses the service refuses too (it may be stricter, never the reverse).
	for _, bad := range []string{
		"", "dns.example.com:853", "DNS.example.com", "dns", "1.1.1.1:53", "[::1]:53", "01.1.1.1", "1.1.1", "256.1.1.1", "fe80::1%en0", "fe80::1", "::ffff:1.2.3.4",
		"1.2.3.4/32", "https://1.1.1.1", "0.0.0.0", "::", "::1", "127.0.0.1", "224.0.0.251", "255.255.255.255", "169.254.1.1", "ff02::1", " 1.1.1.1",
	} {
		if bad == "" {
			continue // the default
		}
		if err := (Snapshot{DNS: &DNSSpec{Server: bad}}).Validate(); err == nil {
			t.Errorf("the service accepted %q", bad)
		}
	}
	for _, mtu := range []int{0, 1280, 1500, 9000} {
		if err := (Snapshot{Tun: &TunSpec{MTU: mtu}}).Validate(); err != nil {
			t.Errorf("mtu %d: %v", mtu, err)
		}
	}
	for _, mtu := range []int{-1, 1279, 9001, 65535} {
		if err := (Snapshot{Tun: &TunSpec{MTU: mtu}}).Validate(); err == nil {
			t.Errorf("mtu %d was accepted", mtu)
		}
	}
}
