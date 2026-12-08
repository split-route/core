//go:build !windows

package mobile

import (
	"errors"
	"net/netip"
	"testing"
)

func covers(routes []netip.Prefix, a netip.Addr) bool {
	for _, r := range routes {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

func TestHoleRoutesWithoutLANTakeEverything(t *testing.T) {
	v4, v6 := holeRoutes(false)
	if joinRoutes(v4) != "0.0.0.0/0" || joinRoutes(v6) != "::/0" {
		t.Fatalf("got %v %v", v4, v6)
	}
}

func TestHoleRoutesWithLANLeaveOnlyTheLocalNetworks(t *testing.T) {
	v4, v6 := holeRoutes(true)
	for _, s := range []string{"10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1", "224.0.0.251", "239.255.255.250", "255.255.255.255"} {
		if covers(v4, netip.MustParseAddr(s)) {
			t.Errorf("%s is local and must stay outside the hole", s)
		}
	}
	for _, s := range []string{"0.0.0.0", "1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "169.253.255.255", "169.255.0.0", "223.255.255.255", "240.0.0.0", "255.255.255.254"} {
		if !covers(v4, netip.MustParseAddr(s)) {
			t.Errorf("%s is not local and must enter the hole", s)
		}
	}
	// No prefix may overlap another: the routes are the exact complement.
	for i, a := range v4 {
		for j, b := range v4 {
			if i != j && a.Overlaps(b) {
				t.Errorf("%v overlaps %v", a, b)
			}
		}
	}
	for _, s := range []string{"fe80::1", "fd00::1", "fc00::1", "ff02::fb"} {
		if covers(v6, netip.MustParseAddr(s)) {
			t.Errorf("%s is local and must stay outside the hole", s)
		}
	}
	for _, s := range []string{"::", "2606:4700::1111", "64:ff9b::808:808", "100::1", "fe7f::1", "fec0::1", "fbff::1"} {
		if !covers(v6, netip.MustParseAddr(s)) {
			t.Errorf("%s is not local and must enter the hole (64:ff9b::/96 is NAT64: an IPv6-only network's way to IPv4)", s)
		}
	}
	for i, a := range v6 {
		for j, b := range v6 {
			if i != j && a.Overlaps(b) {
				t.Errorf("%v overlaps %v", a, b)
			}
		}
	}
}

type ksPlatform struct {
	fakePlatform
	on         bool
	v4, v6     string
	calls, err int
	fail       error
}

func (p *ksPlatform) SetKillSwitch(on bool, v4, v6 string) error {
	p.calls++
	if p.fail != nil {
		return p.fail
	}
	p.on, p.v4, p.v6 = on, v4, v6
	return nil
}

func TestKillSwitchArmsAndReleases(t *testing.T) {
	p := &ksPlatform{}
	k := newKillSwitch(p)
	if err := k.Set(true, false); err != nil {
		t.Fatal(err)
	}
	if armed, e := k.Status(); !armed || e != "" || !p.on || p.v4 != "0.0.0.0/0" || p.v6 != "::/0" {
		t.Fatalf("armed=%v err=%q platform=%+v", armed, e, p)
	}
	if err := k.Set(false, false); err != nil {
		t.Fatal(err)
	}
	if armed, _ := k.Status(); armed || p.on || p.v4 != "" || p.v6 != "" {
		t.Fatalf("not released: %+v", p)
	}
}

func TestKillSwitchRefusalStopsTheApplyButReleaseNever(t *testing.T) {
	p := &ksPlatform{fail: errors.New("the VPN permission was revoked")}
	k := newKillSwitch(p)
	if err := k.Set(true, true); err == nil {
		t.Fatal("arming that fails must fail the apply")
	}
	if armed, e := k.Status(); armed || e == "" {
		t.Fatalf("armed=%v err=%q", armed, e)
	}
	// A re-arm that fails after an arm that worked is not armed either, whatever the phone still holds.
	ok := newKillSwitch(&ksPlatform{})
	if err := ok.Set(true, false); err != nil {
		t.Fatal(err)
	}
	ok.p = &ksPlatform{fail: errors.New("no")}
	if err := ok.Set(true, true); err == nil {
		t.Fatal("must fail")
	}
	if armed, e := ok.Status(); armed || e == "" {
		t.Fatalf("armed=%v err=%q", armed, e)
	}
	if err := k.Set(false, true); err != nil {
		t.Fatalf("turning it off must always work: %v", err)
	}
	if armed, _ := k.Status(); armed {
		t.Fatal("must not report armed after off")
	}
}
