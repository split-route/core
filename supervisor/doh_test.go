package supervisor

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDoHQueryAndAnswer(t *testing.T) {
	q, err := dohQuery("h9J8K7L6M5-N4b3V2c1x.BI0wbAn7abRE3NmAD.CoM")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(q)
	if err != nil {
		t.Fatalf("the query isn't base64url without padding: %v", err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil || len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeA || !m.Header.RecursionDesired {
		t.Fatalf("query = %+v, %v", m, err)
	}
	if got := m.Questions[0].Name.String(); got != "h9J8K7L6M5-N4b3V2c1x.BI0wbAn7abRE3NmAD.CoM." {
		t.Errorf("the name's case must go out as it is: %q", got)
	}
	// An answer with a CNAME chain in front of the address, as a CDN name gives.
	cname, _ := dnsmessage.NewName("cname.example.net.")
	ans := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: m.Questions,
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: cname}},
			{Header: dnsmessage.ResourceHeader{Name: cname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{104, 17, 135, 117}}},
		},
	}
	b, err := ans.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ips, err := dohAddrs(b)
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("104.17.135.117") {
		t.Fatalf("addrs = %v, %v", ips, err)
	}
	ans.Header.RCode = dnsmessage.RCodeNameError
	b, _ = ans.Pack()
	if _, err := dohAddrs(b); err == nil {
		t.Error("an NXDOMAIN answer must be an error")
	}
	if _, err := dohAddrs([]byte("not dns")); err == nil {
		t.Error("garbage must be an error")
	}
}

func TestLookupAsksInTheWireFormat(t *testing.T) {
	q, err := dohQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(q)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil || len(m.Questions) != 1 || m.Questions[0].Name.String() != "example.com." {
		t.Fatalf("query = %+v, %v", m, err)
	}
}

func TestLookupOrderWhileTheEngineRuns(t *testing.T) {
	ok := func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil }
	fail := func() ([]netip.Addr, error) { return nil, errors.New("blocked") }
	called := func(n *int, f func() ([]netip.Addr, error)) func() ([]netip.Addr, error) {
		return func() ([]netip.Addr, error) { *n++; return f() }
	}
	var a, b, sys int
	if _, err := lookupVia(called(&a, ok), called(&b, ok), called(&sys, fail)); err != nil || a != 1 || b != 0 || sys != 0 {
		t.Errorf("first answers: a=%d b=%d sys=%d %v", a, b, sys, err)
	}
	a, b, sys = 0, 0, 0
	if ips, err := lookupVia(called(&a, fail), called(&b, fail), called(&sys, ok)); err != nil || len(ips) != 1 || a != 1 || b != 1 || sys != 1 {
		t.Errorf("public resolvers blocked, system answers: %v %v a=%d b=%d sys=%d", ips, err, a, b, sys)
	}
	a, b = 0, 0
	if _, err := lookupVia(called(&a, fail), called(&b, ok)); err != nil || a != 1 || b != 1 {
		t.Errorf("second answers: a=%d b=%d %v", a, b, err)
	}
	if _, err := lookupVia(fail, fail); err == nil {
		t.Error("all failing must be an error")
	}
}
