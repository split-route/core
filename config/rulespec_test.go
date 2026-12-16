package config

import "testing"

func TestRuleCIDRTakesPrivateSpecialAndBroadRanges(t *testing.T) {
	// The app's Bypass LAN rule: every one of these is a private, special or broad range.
	lan := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	s := RuleSpec{IPCIDR: append(lan, " 10.1.2.3 ", "10.1.2.3/8")}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	got := s.Normalized().IPCIDR
	if got[len(got)-2] != "10.1.2.3/32" || got[len(got)-1] != "10.0.0.0/8" {
		t.Fatalf("a lone address is its /32 and a range is masked: %v", got[len(got)-2:])
	}
	if err := (RuleSpec{IPCIDR: []string{"10.0.0.0/33"}}).Validate(); err == nil {
		t.Fatal("not a range, accepted")
	}
}
