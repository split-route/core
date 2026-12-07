package geo

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func list(n int, extra ...string) []byte {
	var r []string
	for i := range n {
		r = append(r, fmt.Sprintf("%q", fmt.Sprintf("10.%d.0.0/16", i%250)))
	}
	for _, e := range extra {
		r = append(r, fmt.Sprintf("%q", e))
	}
	return []byte(`{"version":1,"rules":[{"ip_cidr":[` + strings.Join(r, ",") + `]}]}`)
}

func TestParseCDNRefusesBrokenLists(t *testing.T) {
	for name, b := range map[string][]byte{
		"not json":     []byte("<html>"),
		"too few":      list(5),
		"a bad range":  list(150, "not-a-range"),
		"empty object": []byte(`{}`),
	} {
		if _, err := ParseCDN(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if p, err := ParseCDN(list(150)); err != nil || len(p) != 150 {
		t.Fatalf("%d %v", len(p), err)
	}
}

func TestSetCDNKeepsTheCurrentListWhenTheNewOneShrinks(t *testing.T) {
	cur := *cdnRanges.Load()
	t.Cleanup(func() { cdnRanges.Store(&cur) })
	if err := SetCDN(list(minCDN)); err == nil {
		t.Fatalf("a list of %d replaced one of %d", minCDN, len(cur))
	}
	p, _ := ParseCDN(cdnBase)
	if len(p) != len(cur) {
		t.Fatal("the built-in list changed")
	}
	if err := SetCDN(cdnBase); err != nil {
		t.Fatal(err)
	}
	db, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Country(netip.MustParseAddr("104.16.1.1")) != CDN {
		t.Error("a Cloudflare address is not marked after the list was set again")
	}
	if db.Country(netip.MustParseAddr("151.101.1.1")) != CDN {
		t.Error("a Fastly address is not marked: the merged list should hold every CDN")
	}
}
