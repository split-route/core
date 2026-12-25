package config

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/split-route/core/rules"
)

// RuleSpec is a rule built from fields, the way sing-box describes one: the fields keep sing-box's own names
// (domain, domain_suffix, domain_keyword, domain_regex, ip_cidr, port, port_range, process_name, process_path,
// process_path_regex, network) and mean what they mean there. Mode says how the fields combine: "or" (the default: a
// connection matching any field matches the rule) or "and" (it must match every field). Invert negates the whole
// rule. Applications is the one addition: application paths picked from Finder, matched as the application and
// everything inside it (compiled to process_path_regex).
type RuleSpec struct {
	Mode   string `json:"mode,omitempty"`
	Invert bool   `json:"invert,omitempty"`

	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`

	Port      []uint16 `json:"port,omitempty"`
	PortRange []string `json:"port_range,omitempty"` // "8000:9000"

	ProcessName      []string `json:"process_name,omitempty"`
	ProcessPath      []string `json:"process_path,omitempty"`
	ProcessPathRegex []string `json:"process_path_regex,omitempty"`
	Applications     []string `json:"applications,omitempty"`

	Network []string `json:"network,omitempty"` // tcp, udp, icmp

	// The fields below are about the traffic itself, not its destination: sing-box allows them in route rules only, not in a
	// rule-set, so they are not compiled into the file; Build puts them in the route rule that sends the list (see RouteMatch).
	// Protocol is what the engine reads from the first bytes of a connection (bittorrent, quic, stun, tls, http, ssh, rdp, ntp,
	// dtls, dns), Client the client behind it (chromium, safari, firefox, quic-go, unknown), IPVersion 4 or 6 (0: either).
	Protocol  []string `json:"protocol,omitempty"`
	Client    []string `json:"client,omitempty"`
	IPVersion int      `json:"ip_version,omitempty"`
	// The network this device is on: in route rules too.
	NetworkMatch

	// RuleSets are rule-sets as people share them (a binary .srs or sing-box's JSON source), the files behind the rule's URLs: they
	// are one field, which a connection any of them matches matches, joined with the others by Mode like any field.
	RuleSets [][]byte `json:"rule_sets,omitempty"`
}

// Sniffed protocols and clients sing-box names (constant/protocol.go).
var (
	SniffedProtocols = []string{"bittorrent", "dtls", "http", "ntp", "quic", "rdp", "ssh", "stun", "tls"}
	SniffedClients   = []string{"chromium", "firefox", "quic-go", "safari", "unknown"}
)

// RouteMatch is what a list adds to the route rule that sends it, because a rule-set can't say it: the sniffed protocol and
// client, the IP version and the network this device is on. And says how it joins the rule-set (the spec's mode), Invert negates the whole rule, and
// HasSet is whether the list also has a rule-set (a list of only these fields has none).
type RouteMatch struct {
	Protocol  []string `json:"protocol,omitempty"`
	Client    []string `json:"client,omitempty"`
	IPVersion int      `json:"ip_version,omitempty"`
	NetworkMatch
	And    bool `json:"and,omitempty"`
	Invert bool `json:"invert,omitempty"`
	HasSet bool `json:"has_set,omitempty"`
}

// validate checks the values the way RuleSpec does; a nil match is fine.
func (m *RouteMatch) validate() error {
	if m == nil {
		return nil
	}
	if len(m.Protocol)+len(m.Client)+m.count() == 0 && m.IPVersion == 0 {
		return errors.New("a route match needs a protocol, a client, an IP version or a network")
	}
	return RuleSpec{Protocol: m.Protocol, Client: m.Client, IPVersion: m.IPVersion, NetworkMatch: m.NetworkMatch, Domain: []string{"x.example"}}.Validate()
}

// RouteMatch is the route-level part of the rule, or nil when it has none.
func (s RuleSpec) RouteMatch() *RouteMatch {
	if len(s.Protocol)+len(s.Client)+s.count() == 0 && s.IPVersion == 0 {
		return nil
	}
	return &RouteMatch{Protocol: s.Protocol, Client: s.Client, IPVersion: s.IPVersion, NetworkMatch: s.NetworkMatch.normalized(), And: s.Mode == "and", Invert: s.Invert, HasSet: s.HasSet()}
}

// HasSet is whether any field goes into the rule-set file (everything but the route-level fields).
func (s RuleSpec) HasSet() bool {
	return len(s.Domain)+len(s.DomainSuffix)+len(s.DomainKeyword)+len(s.DomainRegex)+len(s.IPCIDR)+len(s.Port)+len(s.PortRange)+
		len(s.ProcessName)+len(s.ProcessPath)+len(s.ProcessPathRegex)+len(s.Applications)+len(s.Network)+len(s.RuleSets) > 0
}

// MaxRuleValues bounds the values of one rule, like an import's entry limit.
const MaxRuleValues = 100_000

// Empty is whether no field has a value.
func (s RuleSpec) Empty() bool {
	return !s.HasSet() && s.RouteMatch() == nil
}

// Validate checks every value the way the engine will use it, and says which one is wrong.
func (s RuleSpec) Validate() error {
	if s.Mode != "" && s.Mode != "or" && s.Mode != "and" {
		return fmt.Errorf("mode must be or or and, not %q", s.Mode)
	}
	if s.Empty() {
		return fmt.Errorf("add at least one value")
	}
	for _, v := range s.Protocol {
		if !slices.Contains(SniffedProtocols, v) {
			return fmt.Errorf("protocol: %q is not one of %s", v, strings.Join(SniffedProtocols, ", "))
		}
	}
	for _, v := range s.Client {
		if !slices.Contains(SniffedClients, v) {
			return fmt.Errorf("client: %q is not one of %s", v, strings.Join(SniffedClients, ", "))
		}
	}
	if s.IPVersion != 0 && s.IPVersion != 4 && s.IPVersion != 6 {
		return fmt.Errorf("ip_version: %d is not 4 or 6", s.IPVersion)
	}
	if err := s.NetworkMatch.validate(); err != nil {
		return err
	}
	n := len(s.Protocol) + len(s.Client) + s.count()
	for _, f := range s.fields() {
		n += len(f.values)
		for _, v := range f.values {
			if err := f.check(v); err != nil {
				return fmt.Errorf("%s: %w", f.name, err)
			}
		}
	}
	for i, b := range s.RuleSets {
		if len(b) == 0 || len(b) > MaxRuleSetBytes {
			return fmt.Errorf("rule-set %d: empty, or larger than %d MB", i+1, MaxRuleSetBytes>>20)
		}
	}
	if n > MaxRuleValues {
		return fmt.Errorf("%d values; the limit is %d", n, MaxRuleValues)
	}
	return nil
}

type specField struct {
	name   string
	values []string
	check  func(string) error
}

// ruleCIDR reads a rule's address or range (a lone address is its /32 or /128). Unlike a list entry, any range is fine: a rule only
// decides where a connection goes, so a private or special range (Bypass LAN is made of them) or a broad one is the person's choice,
// not a route that could take the machine off its own network. Only /0 is refused, like a regex that matches every name.
func ruleCIDR(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		if p.Bits() == 0 {
			return netip.Prefix{}, fmt.Errorf("%q matches every address: that is what the final route is for", v)
		}
		return p.Masked(), nil
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("%q is not an address or an address range", v)
}

// entry checks a value as the list-entry parser would, for the kind that `prefix` names.
func entry(prefix string, want rules.Kind) func(string) error {
	return func(v string) error {
		e, err := rules.ParseEntry(prefix + strings.TrimSpace(v))
		if err != nil {
			return err
		}
		if e.Kind != want {
			return fmt.Errorf("%q is not valid here", v)
		}
		return nil
	}
}

func (s RuleSpec) fields() []specField {
	ports := make([]string, len(s.Port))
	for i, p := range s.Port {
		ports[i] = strconv.Itoa(int(p))
	}
	return []specField{
		{"domain", s.Domain, entry("full:", rules.Domain)},
		{"domain_suffix", s.DomainSuffix, entry("", rules.DomainSuffix)},
		{"domain_keyword", s.DomainKeyword, entry("keyword:", rules.Keyword)},
		{"domain_regex", s.DomainRegex, entry("regexp:", rules.Regex)},
		{"ip_cidr", s.IPCIDR, func(v string) error { _, err := ruleCIDR(v); return err }},
		{"port", ports, func(v string) error {
			if p, err := strconv.ParseUint(v, 10, 16); err != nil || p == 0 {
				return fmt.Errorf("%q is not a port from 1 to 65535", v)
			}
			return nil
		}},
		{"port_range", s.PortRange, checkPortRange},
		{"process_name", s.ProcessName, entry("process:", rules.Process)},
		{"process_path", s.ProcessPath, func(v string) error {
			if p := strings.TrimSpace(v); !strings.HasPrefix(p, "/") || len(p) > 1024 || strings.ContainsAny(p, "\x00\n\r") {
				return fmt.Errorf("%q is not an absolute path", v)
			}
			return nil
		}},
		{"process_path_regex", s.ProcessPathRegex, func(v string) error {
			re, err := regexp.Compile(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("%q is not a valid pattern: %w", v, err)
			}
			if strings.TrimSpace(v) == "" || re.MatchString("") {
				return fmt.Errorf("%q matches every program", v)
			}
			return nil
		}},
		{"applications", s.Applications, entry("app:", rules.App)}, // joins process_path_regex when compiled
		{"network", s.Network, func(v string) error {
			if v != "tcp" && v != "udp" && v != "icmp" {
				return fmt.Errorf("%q is not tcp, udp or icmp", v)
			}
			return nil
		}},
	}
}

func lowered(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "*"), ".")
	}
	return out
}

func trimmed(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strings.TrimSpace(v)
	}
	return out
}

// checkPortRange reads sing-box's "8000:9000" (either side may be left out: ":9000", "8000:").
func checkPortRange(v string) error {
	a, b, ok := strings.Cut(strings.TrimSpace(v), ":")
	if !ok {
		return fmt.Errorf("%q: write a range like 8000:9000", v)
	}
	var from, to uint64 = 0, 65535
	var err error
	if a != "" {
		if from, err = strconv.ParseUint(a, 10, 16); err != nil {
			return fmt.Errorf("%q is not a port range", v)
		}
	}
	if b != "" {
		if to, err = strconv.ParseUint(b, 10, 16); err != nil {
			return fmt.Errorf("%q is not a port range", v)
		}
	}
	if a == "" && b == "" || from >= to {
		return fmt.Errorf("%q: the second port must be larger than the first", v)
	}
	return nil
}

// applicationPatterns are the process_path_regex patterns of Applications: the application's path and everything
// under it, with or without a prefix (the system may report a program's real location, a cryptex path for some Apple apps).
func (s RuleSpec) applicationPatterns() []string {
	var out []string
	for _, a := range s.Applications {
		out = append(out, "(^|/)"+regexp.QuoteMeta(strings.TrimPrefix(strings.TrimRight(strings.TrimSpace(a), "/"), "/"))+"(/|$)")
	}
	return out
}

// Normalized is the spec with its values the way the engine compares them: domains lower-cased and without a leading
// "*." or ".", the other lists trimmed, and the applications folded into ProcessPathRegex as patterns (the application and
// everything under it). It does not validate; call Validate first.
func (s RuleSpec) Normalized() RuleSpec {
	n := s
	n.Domain = lowered(s.Domain)
	n.DomainSuffix = lowered(s.DomainSuffix)
	n.DomainKeyword = lowered(s.DomainKeyword)
	n.DomainRegex = trimmed(s.DomainRegex)
	n.IPCIDR = make([]string, 0, len(s.IPCIDR))
	for _, v := range s.IPCIDR {
		if p, err := ruleCIDR(v); err == nil {
			n.IPCIDR = append(n.IPCIDR, p.String())
		}
	}
	n.PortRange = trimmed(s.PortRange)
	n.ProcessName = trimmed(s.ProcessName)
	n.ProcessPath = trimmed(s.ProcessPath)
	n.ProcessPathRegex = append(trimmed(s.ProcessPathRegex), s.applicationPatterns()...)
	n.Applications = nil
	return n
}

// MaxRuleSetBytes bounds one rule-set file.
const MaxRuleSetBytes = 16 << 20
