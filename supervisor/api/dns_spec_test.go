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
