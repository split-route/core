// Package srs compiles rules and rule-sets to sing-box's binary format and back: custom rules from fields, shared .srs and
// JSON rule-sets, and the files the engine reads for a list. It imports sing-box.
package srs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	singsrs "github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
)

// headless builds the rules sing-box reads: one default rule per field, joined as Mode says.
func headless(s config.RuleSpec) ([]option.HeadlessRule, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if !s.HasSet() {
		return nil, errors.New("this rule has no rule-set: it only has fields about the traffic itself")
	}
	if s.RouteMatch() != nil {
		s.Invert = false // the route rule that joins the file with the other fields negates the whole
	}
	n := s.Normalized()
	var subs []option.HeadlessRule
	add := func(d option.DefaultHeadlessRule) {
		subs = append(subs, option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: d})
	}
	// The rule-sets first, as one field: every rule of every one of them, any of which matching.
	var sets []option.HeadlessRule
	for i, b := range s.RuleSets {
		rs, err := plainRules(b)
		if err != nil {
			return nil, fmt.Errorf("rule-set %d: %w", i+1, err)
		}
		sets = append(sets, rs...)
	}
	switch {
	case len(sets) == 1:
		subs = append(subs, sets[0])
	case len(sets) > 1:
		subs = append(subs, option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeOr, Rules: sets}})
	}
	// The order is the order the fields have always been compiled in.
	if len(n.Domain) > 0 {
		add(option.DefaultHeadlessRule{Domain: n.Domain})
	}
	if len(n.DomainSuffix) > 0 {
		add(option.DefaultHeadlessRule{DomainSuffix: n.DomainSuffix})
	}
	if len(n.DomainKeyword) > 0 {
		add(option.DefaultHeadlessRule{DomainKeyword: n.DomainKeyword})
	}
	if len(n.DomainRegex) > 0 {
		add(option.DefaultHeadlessRule{DomainRegex: n.DomainRegex})
	}
	if len(n.IPCIDR) > 0 {
		cidrs, err := prefixes(n.IPCIDR)
		if err != nil {
			return nil, err
		}
		add(option.DefaultHeadlessRule{IPCIDR: cidrs})
	}
	if len(n.Port) > 0 {
		add(option.DefaultHeadlessRule{Port: n.Port})
	}
	if len(n.PortRange) > 0 {
		add(option.DefaultHeadlessRule{PortRange: n.PortRange})
	}
	if len(n.ProcessName) > 0 {
		add(option.DefaultHeadlessRule{ProcessName: n.ProcessName})
	}
	if len(n.ProcessPath) > 0 {
		add(option.DefaultHeadlessRule{ProcessPath: n.ProcessPath})
	}
	if len(n.ProcessPathRegex) > 0 {
		add(option.DefaultHeadlessRule{ProcessPathRegex: n.ProcessPathRegex})
	}
	if len(n.Network) > 0 {
		add(option.DefaultHeadlessRule{Network: n.Network})
	}
	mode := s.Mode
	if mode == "" {
		mode = "or"
	}
	switch {
	case len(subs) == 1 && !s.Invert:
		return subs, nil
	case len(subs) == 1 && subs[0].Type == C.RuleTypeDefault:
		subs[0].DefaultOptions.Invert = true
		return subs, nil
	case mode == "or" && !s.Invert:
		return subs, nil // a rule-set matches if any of its rules does
	}
	lm := C.LogicalTypeOr
	if mode == "and" {
		lm = C.LogicalTypeAnd
	}
	return []option.HeadlessRule{{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: lm, Rules: subs, Invert: s.Invert}}}, nil
}

// prefixes are networks (or single addresses) as sing-box's rules hold them.
func prefixes(cidrs []string) ([]*badoption.Prefixable, error) {
	out := make([]*badoption.Prefixable, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, aerr := netip.ParseAddr(c)
			if aerr != nil {
				return nil, fmt.Errorf("ip_cidr %q: %w", c, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		x := badoption.Prefixable(p)
		out = append(out, &x)
	}
	return out, nil
}

// CompileRules builds a rule from fields into sing-box's binary rule-set.
func CompileRules(s config.RuleSpec) ([]byte, error) {
	hr, err := headless(s)
	if err != nil {
		return nil, err
	}
	return writeRuleSet(hr)
}

func writeRuleSet(rs []option.HeadlessRule) ([]byte, error) {
	var buf bytes.Buffer
	if err := singsrs.Write(&buf, option.PlainRuleSet{Rules: rs}, C.RuleSetVersionCurrent); err != nil {
		return nil, fmt.Errorf("rule-set: %w", err)
	}
	if err := checkRules(rs); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// checkRules loads every rule the way the engine will, so a rule-set that can't run is refused when it is added.
func checkRules(rs []option.HeadlessRule) error {
	for i, r := range rs {
		if _, err := rule.NewHeadlessRule(context.Background(), r); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

// IsRuleSetBinary is whether data is a sing-box binary rule-set (.srs): they start with "SRS".
func IsRuleSetBinary(data []byte) bool { return bytes.HasPrefix(data, singsrs.MagicBytes[:]) }

// NormalizeRuleSet reads a rule-set as people share them, a binary .srs or sing-box's JSON source, checks that the engine
// can run it, and returns it as the binary file the engine reads. A binary one is returned as it came: nothing in it
// is changed, so everything sing-box supports in a rule-set is supported here, and the number of rules.
func NormalizeRuleSet(data []byte) (srsData []byte, nRules int, err error) {
	rs, err := plainRules(data)
	if err != nil {
		return nil, 0, err
	}
	if IsRuleSetBinary(data) {
		srsData = data
		err = checkRules(rs)
	} else {
		srsData, err = writeRuleSet(rs)
	}
	if err != nil {
		return nil, 0, err
	}
	return srsData, len(rs), nil
}

// plainRules reads a rule-set as people share them, a binary .srs or sing-box's JSON source, into its rules; one with none is refused.
func plainRules(data []byte) ([]option.HeadlessRule, error) {
	if len(data) > config.MaxRuleSetBytes {
		return nil, fmt.Errorf("the rule-set is larger than %d MB", config.MaxRuleSetBytes>>20)
	}
	var compat option.PlainRuleSetCompat
	var err error
	if IsRuleSetBinary(data) {
		if compat, err = singsrs.Read(bytes.NewReader(data), true); err != nil {
			return nil, fmt.Errorf("rule-set: %w", err)
		}
	} else if err := json.Unmarshal(data, &compat); err != nil {
		return nil, fmt.Errorf("this is not a sing-box rule-set (.srs or JSON): %w", err)
	}
	plain, err := compat.Upgrade()
	if err != nil {
		return nil, fmt.Errorf("rule-set: %w", err)
	}
	if len(plain.Rules) == 0 {
		return nil, fmt.Errorf("the rule-set has no rules")
	}
	return plain.Rules, nil
}

// RuleSetFiles are the files the engine reads for a list that is a binary rule-set: <id>.srs and, unless the list
// blocks, the names-only twin the DNS rules use. ips says whether any rule holds addresses.
func RuleSetFiles(id string, action rules.Action, srsData []byte) (files map[string][]byte, ips bool, err error) {
	compat, err := singsrs.Read(bytes.NewReader(srsData), true)
	if err != nil {
		return nil, false, fmt.Errorf("rule-set: %w", err)
	}
	plain, err := compat.Upgrade()
	if err != nil {
		return nil, false, fmt.Errorf("rule-set: %w", err)
	}
	files = map[string][]byte{id + ".srs": srsData}
	if action != rules.Block {
		twin, _ := json.Marshal(map[string]any{"version": 3, "rules": namesOnly(plain.Rules)})
		files[id+".dns.json"] = twin
	}
	return files, hasAddresses(plain.Rules), nil
}

// namesOnly keeps what names a domain, from the rules that match on their own: the DNS rules use it to pick a resolver
// for a name, and an address, a port or a program says nothing about that. A logical rule is kept only if it is an
// or, and not inverted.
func namesOnly(rs []option.HeadlessRule) []map[string]any {
	out := []map[string]any{}
	for _, r := range rs {
		switch r.Type {
		case C.RuleTypeLogical:
			if r.LogicalOptions.Mode == C.LogicalTypeOr && !r.LogicalOptions.Invert {
				out = append(out, namesOnly(r.LogicalOptions.Rules)...)
			}
		default:
			d := r.DefaultOptions
			if d.Invert {
				continue
			}
			m := map[string]any{}
			if len(d.Domain) > 0 {
				m["domain"] = []string(d.Domain)
			}
			if len(d.DomainSuffix) > 0 {
				m["domain_suffix"] = []string(d.DomainSuffix)
			}
			if len(d.DomainKeyword) > 0 {
				m["domain_keyword"] = []string(d.DomainKeyword)
			}
			if len(d.DomainRegex) > 0 {
				m["domain_regex"] = []string(d.DomainRegex)
			}
			if len(m) > 0 {
				out = append(out, m)
			}
		}
	}
	return out
}

func hasAddresses(rs []option.HeadlessRule) bool {
	return slices.ContainsFunc(rs, func(r option.HeadlessRule) bool {
		if r.Type == C.RuleTypeLogical {
			return hasAddresses(r.LogicalOptions.Rules)
		}
		return len(r.DefaultOptions.IPCIDR) > 0 || r.DefaultOptions.IPSet != nil // a binary rule-set is read into IPSet
	})
}

// EnsureRuleSetFile makes sure a binary list has a file the engine can load before it has any content: an empty rule-set.
func EnsureRuleSetFile(dir, id string, action rules.Action) error {
	files, _, err := RuleSetFiles(id, action, emptyRuleSet())
	if err != nil {
		return err
	}
	return ruleset.WriteFiles(dir, id, files)
}

func emptyRuleSet() []byte {
	var buf bytes.Buffer
	_ = singsrs.Write(&buf, option.PlainRuleSet{}, C.RuleSetVersionCurrent)
	return buf.Bytes()
}
