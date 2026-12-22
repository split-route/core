package srs

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
)

// matcher loads a binary rule-set with sing-box's own rule code: it matches when any rule of the set does.
func matcher(t *testing.T, data []byte) func(adapter.InboundContext) bool {
	t.Helper()
	compat, err := srs.Read(bytes.NewReader(data), true)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := compat.Upgrade()
	if err != nil {
		t.Fatal(err)
	}
	return func(m adapter.InboundContext) bool {
		for _, r := range plain.Rules {
			hr, err := rule.NewHeadlessRule(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			if hr.Match(&m) {
				return true
			}
		}
		return false
	}
}

func conn(host string, port uint16, network, exe string) adapter.InboundContext {
	m := adapter.InboundContext{Network: network, Destination: M.ParseSocksaddrHostPort(host, port), Domain: host}
	if exe != "" {
		m.ProcessInfo = &adapter.ConnectionOwner{ProcessPath: exe}
	}
	return m
}

func TestRuleModesCombineFieldsAsSingBoxDoes(t *testing.T) {
	spec := config.RuleSpec{DomainSuffix: []string{"example.com"}, Port: []uint16{8443}}
	for name, tc := range map[string]struct {
		spec config.RuleSpec
		c    adapter.InboundContext
		want bool
	}{
		"or: the name":              {spec, conn("a.example.com", 80, "tcp", ""), true},
		"or: the port":              {spec, conn("other.org", 8443, "tcp", ""), true},
		"or: neither":               {spec, conn("other.org", 80, "tcp", ""), false},
		"and: both":                 {config.RuleSpec{Mode: "and", DomainSuffix: spec.DomainSuffix, Port: spec.Port}, conn("a.example.com", 8443, "tcp", ""), true},
		"and: only the name":        {config.RuleSpec{Mode: "and", DomainSuffix: spec.DomainSuffix, Port: spec.Port}, conn("a.example.com", 80, "tcp", ""), false},
		"and: only the port":        {config.RuleSpec{Mode: "and", DomainSuffix: spec.DomainSuffix, Port: spec.Port}, conn("other.org", 8443, "tcp", ""), false},
		"invert: the name":          {config.RuleSpec{Invert: true, DomainSuffix: []string{"example.com"}}, conn("a.example.com", 80, "tcp", ""), false},
		"invert: anything else":     {config.RuleSpec{Invert: true, DomainSuffix: []string{"example.com"}}, conn("other.org", 80, "tcp", ""), true},
		"and + invert":              {config.RuleSpec{Mode: "and", Invert: true, DomainSuffix: spec.DomainSuffix, Port: spec.Port}, conn("a.example.com", 80, "tcp", ""), true},
		"network":                   {config.RuleSpec{Network: []string{"udp"}}, conn("x.org", 53, "udp", ""), true},
		"network, other":            {config.RuleSpec{Network: []string{"udp"}}, conn("x.org", 53, "tcp", ""), false},
		"port range":                {config.RuleSpec{PortRange: []string{"9000:9100"}}, conn("x.org", 9050, "tcp", ""), true},
		"open port range":           {config.RuleSpec{PortRange: []string{":1024"}}, conn("x.org", 22, "tcp", ""), true},
		"applications":              {config.RuleSpec{Applications: []string{"/Applications/Foo.app"}}, conn("x.org", 80, "tcp", "/Applications/Foo.app/Contents/MacOS/Foo"), true},
		"applications, other":       {config.RuleSpec{Applications: []string{"/Applications/Foo.app"}}, conn("x.org", 80, "tcp", "/Applications/Foobar.app/Contents/MacOS/x"), false},
		"app + own regex":           {config.RuleSpec{Applications: []string{"/Applications/Foo.app"}, ProcessPathRegex: []string{`^/opt/tool/`}}, conn("x.org", 80, "tcp", "/opt/tool/bin/t"), true},
		"process name":              {config.RuleSpec{ProcessName: []string{"curl"}}, conn("x.org", 80, "tcp", "/usr/bin/curl"), true},
		"process path":              {config.RuleSpec{ProcessPath: []string{"/usr/bin/curl"}}, conn("x.org", 80, "tcp", "/usr/bin/curl"), true},
		"app and domain (and)":      {config.RuleSpec{Mode: "and", Applications: []string{"/Applications/Foo.app"}, DomainSuffix: []string{"example.com"}}, conn("a.example.com", 80, "tcp", "/Applications/Foo.app/Contents/MacOS/Foo"), true},
		"app and domain, other app": {config.RuleSpec{Mode: "and", Applications: []string{"/Applications/Foo.app"}, DomainSuffix: []string{"example.com"}}, conn("a.example.com", 80, "tcp", "/usr/bin/curl"), false},
	} {
		data, err := CompileRules(tc.spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := matcher(t, data)(tc.c); got != tc.want {
			t.Errorf("%s: matched = %v, want %v", name, got, tc.want)
		}
	}
}

func TestRuleSpecRefusesWhatWouldBeWrong(t *testing.T) {
	for name, s := range map[string]config.RuleSpec{
		"nothing":                      {},
		"bad mode":                     {Mode: "xor", Domain: []string{"a.com"}},
		"domain with a space":          {Domain: []string{"a b.com"}},
		"keyword too short":            {DomainKeyword: []string{"ab"}},
		"regex that won't compile":     {DomainRegex: []string{"["}},
		"regex matching every name":    {DomainRegex: []string{".*"}},
		"ip that is not one":           {IPCIDR: []string{"example.com"}},
		"range too broad":              {IPCIDR: []string{"0.0.0.0/0"}},
		"port zero":                    {Port: []uint16{0}},
		"backwards port range":         {PortRange: []string{"9000:8000"}},
		"port range, no colon":         {PortRange: []string{"8000"}},
		"process name with a path":     {ProcessName: []string{"/usr/bin/curl"}},
		"relative process path":        {ProcessPath: []string{"usr/bin/curl"}},
		"regex matching every program": {ProcessPathRegex: []string{".*"}},
		"relative application":         {Applications: []string{"Foo.app"}},
		"unknown network":              {Network: []string{"sctp"}},
	} {
		if _, err := CompileRules(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormalizeRuleSetKeepsABinaryAsItCameAndReadsJSON(t *testing.T) {
	// A binary rule-set with an AdGuard rule: nothing can be said about it as entries, and it must survive untouched.
	adguard := []option.HeadlessRule{
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{AdGuardDomain: []string{"||ads.example^"}}},
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{"example.org"}, Invert: true}},
	}
	var buf bytes.Buffer
	if err := srs.Write(&buf, option.PlainRuleSet{Rules: adguard}, C.RuleSetVersionCurrent); err != nil {
		t.Fatal(err)
	}
	got, n, err := NormalizeRuleSet(buf.Bytes())
	if err != nil || n != 2 || !bytes.Equal(got, buf.Bytes()) {
		t.Fatalf("a binary rule-set must come back as it was: n=%d err=%v same=%v", n, err, bytes.Equal(got, buf.Bytes()))
	}
	// JSON source becomes the binary file.
	src, _ := json.Marshal(map[string]any{"version": 3, "rules": []map[string]any{{"domain_suffix": []string{"example.net"}, "port": []int{443}, "invert": false}}})
	bin, n, err := NormalizeRuleSet(src)
	if err != nil || n != 1 || !IsRuleSetBinary(bin) {
		t.Fatalf("json source: n=%d err=%v binary=%v", n, err, IsRuleSetBinary(bin))
	}
	for name, bad := range map[string][]byte{
		"not a rule-set":   []byte("example.com\n"),
		"no rules":         []byte(`{"version":3,"rules":[]}`),
		"broken binary":    []byte("SRS\x05not zlib"),
		"unknown version":  []byte(`{"version":99,"rules":[{"domain":["a.com"]}]}`),
		"bad regex inside": []byte(`{"version":3,"rules":[{"domain_regex":["["]}]}`),
	} {
		if _, _, err := NormalizeRuleSet(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRuleSetFilesForABinaryList(t *testing.T) {
	data, err := CompileRules(config.RuleSpec{DomainSuffix: []string{"example.com"}, Port: []uint16{443}, Applications: []string{"/Applications/Foo.app"}})
	if err != nil {
		t.Fatal(err)
	}
	files, programs, ips, err := RuleSetFiles("l-1", rules.Direct, data)
	if err != nil || !programs || ips || !bytes.Equal(files["l-1.srs"], data) {
		t.Fatalf("direct: programs=%v err=%v files=%v", programs, err, files)
	}
	twin := string(files["l-1.dns.json"])
	if !strings.Contains(twin, `"domain_suffix":["example.com"]`) || strings.Contains(twin, "port") || strings.Contains(twin, "process") {
		t.Errorf("the names-only twin = %s", twin)
	}
	if files, _, _, _ := RuleSetFiles("l-1", rules.Block, data); len(files) != 1 {
		t.Errorf("a blocking list has a names-only twin: %v", files)
	}
	plain, err := CompileRules(config.RuleSpec{Domain: []string{"example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, programs, _, _ := RuleSetFiles("l-2", rules.Direct, plain); programs {
		t.Error("programs set for a list that names none")
	}
	byIP, err := CompileRules(config.RuleSpec{IPCIDR: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	nested, err := CompileRules(config.RuleSpec{Mode: "and", Port: []uint16{443}, RuleSets: [][]byte{plain, byIP}})
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string][]byte{"a rule": byIP, "a rule-set in a rule": nested} {
		if _, _, ips, err := RuleSetFiles("l-3", rules.Direct, d); err != nil || !ips {
			t.Errorf("%s: ips=%v err=%v", name, ips, err)
		}
	}
}

func TestRuleSpecRouteLevelFields(t *testing.T) {
	bt := config.RuleSpec{Protocol: []string{"bittorrent"}}
	if bt.Empty() || bt.HasSet() || bt.RouteMatch() == nil || bt.Validate() != nil {
		t.Fatalf("a protocol-only rule: empty=%v hasSet=%v match=%v err=%v", bt.Empty(), bt.HasSet(), bt.RouteMatch(), bt.Validate())
	}
	if _, err := CompileRules(bt); err == nil {
		t.Error("a rule with no rule-set fields has nothing to compile")
	}
	both := config.RuleSpec{Domain: []string{"example.com"}, Protocol: []string{"tls"}, Mode: "and", Invert: true}
	m := both.RouteMatch()
	if m == nil || !m.And || !m.Invert || !m.HasSet {
		t.Errorf("match = %+v", m)
	}
	if _, err := CompileRules(both); err != nil {
		t.Errorf("a rule with a set and route fields: %v", err)
	}
	if (config.RuleSpec{Domain: []string{"example.com"}}).RouteMatch() != nil {
		t.Error("a plain rule has no route match")
	}
	for name, s := range map[string]config.RuleSpec{
		"unknown protocol": {Protocol: []string{"telnet"}},
		"unknown client":   {Client: []string{"curl"}},
		"ip version 5":     {IPVersion: 5},
		"empty":            {},
	} {
		if s.Validate() == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if (config.RuleSpec{IPVersion: 6}).Validate() != nil || (config.RuleSpec{Client: []string{"chromium", "safari"}}).Validate() != nil {
		t.Error("ip version 6 and clients are valid on their own")
	}
	// The inverted rule-set of a mixed rule must not be inverted twice: once at the route rule, never in the file.
	hr, err := headless(both)
	if err != nil || len(hr) != 1 || hr[0].DefaultOptions.Invert {
		t.Errorf("the file's rule must not carry the invert of a rule the route negates: %+v %v", hr, err)
	}
}

// A rule's rule-sets are one field: a connection any of them matches, joined with the other fields by the rule's mode.
func TestRuleSetsAreOneFieldOfTheRule(t *testing.T) {
	set := func(suffix string) []byte {
		var buf bytes.Buffer
		r := []option.HeadlessRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{suffix}}}}
		if err := srs.Write(&buf, option.PlainRuleSet{Rules: r}, C.RuleSetVersionCurrent); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	sets := [][]byte{set("a.example"), set("b.example")}
	for name, tc := range map[string]struct {
		spec config.RuleSpec
		c    adapter.InboundContext
		want bool
	}{
		"the first set":            {config.RuleSpec{RuleSets: sets}, conn("x.a.example", 80, "tcp", ""), true},
		"the second set":           {config.RuleSpec{RuleSets: sets}, conn("x.b.example", 80, "tcp", ""), true},
		"neither":                  {config.RuleSpec{RuleSets: sets}, conn("x.c.example", 80, "tcp", ""), false},
		"or: the port alone":       {config.RuleSpec{RuleSets: sets, Port: []uint16{8443}}, conn("x.c.example", 8443, "tcp", ""), true},
		"and: a set and the port":  {config.RuleSpec{Mode: "and", RuleSets: sets, Port: []uint16{8443}}, conn("x.b.example", 8443, "tcp", ""), true},
		"and: a set, not the port": {config.RuleSpec{Mode: "and", RuleSets: sets, Port: []uint16{8443}}, conn("x.b.example", 80, "tcp", ""), false},
		"invert: one set":          {config.RuleSpec{Invert: true, RuleSets: sets[:1]}, conn("x.a.example", 80, "tcp", ""), false},
		"invert: both sets, other": {config.RuleSpec{Invert: true, RuleSets: sets}, conn("x.c.example", 80, "tcp", ""), true},
	} {
		data, err := CompileRules(tc.spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := matcher(t, data)(tc.c); got != tc.want {
			t.Errorf("%s: matched = %v, want %v", name, got, tc.want)
		}
	}
	if _, err := CompileRules(config.RuleSpec{RuleSets: [][]byte{[]byte("not a rule-set")}}); err == nil {
		t.Error("a rule-set that can't be read was accepted")
	}
}
