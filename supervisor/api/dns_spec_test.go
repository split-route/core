package api

import "testing"

func TestDNSSpecAcceptsANamePortAndPath(t *testing.T) {
	cases := []struct {
		name string
		d    DNSSpec
		ok   bool
	}{
		{"an address", DNSSpec{Type: "tls", Server: "1.1.1.1"}, true},
		{"a name", DNSSpec{Type: "tls", Server: "dns.example.com", Port: 8853}, true},
		{"https with a path", DNSSpec{Type: "https", Server: "dns.example.com", Path: "/query"}, true},
		{"an upper-case name", DNSSpec{Type: "tls", Server: "DNS.example.com"}, false},
		{"a name with a port in it", DNSSpec{Type: "tls", Server: "dns.example.com:853"}, false},
		{"a non-canonical address", DNSSpec{Server: "01.1.1.1"}, false},
		{"a path on tls", DNSSpec{Type: "tls", Server: "1.1.1.1", Path: "/q"}, false},
		{"a path with a query", DNSSpec{Type: "https", Server: "1.1.1.1", Path: "/q?x"}, false},
		{"a port too large", DNSSpec{Server: "1.1.1.1", Port: 70000}, false},
	}
	for _, c := range cases {
		d := c.d
		err := Snapshot{DNS: &d}.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

func TestDNSSpecResolverLists(t *testing.T) {
	sys := DNSResolver{Type: "system"}
	for _, tc := range []struct {
		name string
		d    DNSSpec
		ok   bool
	}{
		{"system among direct", DNSSpec{Direct: []DNSResolver{sys, {Server: "8.8.4.4"}}}, true},
		{"a fallback with a name, port and path", DNSSpec{Fallback: []DNSResolver{{Type: "https", Server: "dns.example.com", Port: 8443, Path: "/q"}}}, true},
		{"system as a fallback", DNSSpec{Fallback: []DNSResolver{sys}}, false},
		{"system with a port", DNSSpec{Direct: []DNSResolver{{Type: "system", Port: 53}}}, false},
		{"a non-canonical address", DNSSpec{Direct: []DNSResolver{{Server: "08.8.4.4"}}}, false},
		{"loopback", DNSSpec{Direct: []DNSResolver{{Server: "127.0.0.1"}}}, false},
		{"an upper-case name", DNSSpec{Direct: []DNSResolver{{Server: "DNS.example.com"}}}, false},
		{"a port out of range", DNSSpec{Direct: []DNSResolver{{Server: "8.8.4.4", Port: 70000}}}, false},
		{"twice", DNSSpec{Direct: []DNSResolver{{Server: "8.8.4.4"}, {Server: "8.8.4.4"}}}, false},
	} {
		if err := (Snapshot{DNS: &tc.d}).Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
