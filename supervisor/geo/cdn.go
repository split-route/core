package geo

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
)

// The address ranges of CDNs (Cloudflare, CloudFront, Fastly, Gcore and the Iranian ones), merged in one list by the routing-rules
// project (geoip-cdn.json, a sing-box rule-set). A server behind one is reached through an edge that can be anywhere, so its own
// country is not in its address. cdn.json is the list as of the build; the service replaces it with a newer one it downloaded (SetCDN).
//
//go:embed cdn.json
var cdnBase []byte

var cdnRanges atomic.Pointer[[]netip.Prefix]

func init() {
	p, err := ParseCDN(cdnBase)
	if err != nil {
		panic("geo: the embedded CDN list is bad: " + err.Error())
	}
	cdnRanges.Store(&p)
}

// minCDN is the fewest ranges a list may hold: a list of a few entries is a broken download, and would unmark every CDN.
const minCDN = 100

// ParseCDN reads a sing-box rule-set of addresses ({"rules":[{"ip_cidr":[...]}]}).
func ParseCDN(b []byte) ([]netip.Prefix, error) {
	var v struct {
		Rules []struct {
			IPCIDR []string `json:"ip_cidr"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, r := range v.Rules {
		for _, s := range r.IPCIDR {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("bad range %q", s)
			}
			out = append(out, p.Masked())
		}
	}
	if len(out) < minCDN {
		return nil, fmt.Errorf("only %d ranges", len(out))
	}
	return out, nil
}

// SetCDN makes b the list of CDN ranges. A list that doesn't parse, or has lost more than half of the ranges the current one has, is
// refused (a bad publish must not unmark every CDN).
func SetCDN(b []byte) error {
	p, err := ParseCDN(b)
	if err != nil {
		return err
	}
	if cur := cdnRanges.Load(); cur != nil && len(p)*2 < len(*cur) {
		return errors.New("the new list is less than half the size of the current one")
	}
	cdnRanges.Store(&p)
	return nil
}

func cdn(ip netip.Addr) bool { return inAny(*cdnRanges.Load(), ip) }
