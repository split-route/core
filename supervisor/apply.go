// Apply: the app's desired state becomes what the host runs. This file decides
// which tunnels the engine loads and builds their options; the host (host.go)
// runs them. Nothing here is stored: a restarted daemon knows nothing until the
// app sends the snapshot again (it does, on a new boot ID).

package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/openvpn"
	"github.com/split-route/core/lists"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
	"github.com/split-route/core/srs"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// engineCheck is why no tunnel can run here, or "". The core's protocols come
// with the sing-box build tags; an app built without them says so.
func engineCheck() string {
	if len(config.Protocols()) == 0 {
		return "this build has no tunnel protocols"
	}
	return ""
}

// desiredTunnels is which tunnels the engine loads while the VPN is on: every
// tunnel with no session of its own (cheap, and then choosing between them needs
// no restart), the selected tunnel, and each session tunnel (OpenVPN, OpenConnect) that a list names (a
// loaded one opens a real login, so no others), unless all is set (a connectivity test).
func desiredTunnels(ts []api.TunnelSpec, selected string, ls []api.ListSpec, final api.FinalSpec, all bool) map[string]bool {
	named := map[string]bool{}
	if final.Tunnel != "" {
		named[strings.ToLower(final.Tunnel)] = true
	}
	for _, l := range ls {
		if l.Tunnel != "" {
			named[strings.ToLower(l.Tunnel)] = true
		}
	}
	want := map[string]bool{}
	for _, t := range ts {
		if all || !config.HasSession(t.Protocol) || t.ID == selected || named[strings.ToLower(t.Name)] {
			want[t.ID] = true
		}
	}
	// A server is loaded with every server it goes through (chains are made of stateless proxies, so that opens no login).
	byID := map[string]api.TunnelSpec{}
	for _, t := range ts {
		byID[t.ID] = t
	}
	for _, t := range ts {
		for cur, hops := t, 0; want[t.ID] && cur.Via != "" && hops <= config.MaxChainHops; hops++ {
			next, ok := byID[cur.Via]
			if !ok {
				break
			}
			want[next.ID] = true
			cur = next
		}
	}
	return want
}

// activeLists are the lists the engine applies: none while routing is off, when only the default route is left.
func activeLists(s api.Snapshot) []api.ListSpec {
	if !s.ListsOn {
		return nil
	}
	return s.Lists
}

// listID is the engine's ID for a list. Names can hold spaces and any script;
// the engine's IDs go into file names, so the ID is a hash of the name. It is
// the daemon's choice, never taken from the socket.
func listID(name string) string {
	h := sha256.Sum256([]byte(name))
	return "l-" + hex.EncodeToString(h[:6])
}

// Apply makes the host run the snapshot. A repeated snapshot changes nothing;
// a tunnel that failed stays failed until Retry names it.
func (a *Supervisor) Apply(s api.Snapshot) error {
	if err := s.Validate(); err != nil {
		return err
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.restored.Do(a.ks.Restore)
	if err := a.applyLists(s); err != nil {
		return err
	}
	// Before the engine starts, so the VPN never comes up unprotected; a failure stops the apply. Off, or the
	// VPN switched off (unless the switch is to hold then too), is the user's intent: that alone removes the rules (a crash never does).
	a.ks.setProxy(s.Proxy != nil && !s.Proxy.Tun)
	if !s.VPN {
		a.ks.clear() // switched off by the person: a barrier a failed restart left must not outlive it
	}
	var tun api.TunSpec
	if s.Tun != nil {
		tun = *s.Tun
	}
	exclude := make([]netip.Prefix, len(tun.Exclude))
	for i, p := range tun.Exclude {
		exclude[i] = netip.MustParsePrefix(p) // checked by Validate
	}
	from := make([]netip.Addr, len(s.KillSwitchFrom))
	for i, p := range s.KillSwitchFrom {
		from[i] = netip.MustParseAddr(p) // checked by Validate
	}
	if err := a.ks.Set(s.KillSwitch && (s.VPN || s.KillSwitchAlways), s.KillSwitchLAN, exclude, from); err != nil {
		return err
	}
	for _, id := range s.Retry {
		if id == "*" {
			id = ""
		}
		a.host.retry(id)
	}
	// With auto select the service owns the pick: Selected is only where it starts, so a repeated snapshot never undoes a move.
	s.Selected = autoSelected(a.auto, s)
	ids := make([]string, 0, len(s.Tunnels))
	sigs := make(map[string]string, len(s.Tunnels))
	warpID := ""
	for _, t := range s.Tunnels {
		ids = append(ids, t.ID)
		sigs[t.ID] = exitSig(t)
		if t.Warp {
			warpID = t.ID
		}
	}
	a.host.setWarpID(warpID)
	a.tests.keep(ids)
	a.exits.keep(sigs)
	a.latency.configure(s.Latency)
	a.host.setSelected(s.Selected)
	a.host.setFinal(s.Final)
	a.host.setBlockQUIC(s.BlockQUIC && s.ListsOn)
	a.host.setBlockSTUN(s.BlockSTUN) // privacy, not routing: it applies with the lists off too
	a.host.setBlockDNSBypass(s.BlockDNSBypass)
	a.host.setBlockIPv6(s.BlockIPv6)
	a.host.setExcludeApps(s.ExcludeApps)
	a.host.setStats(s.Stats)
	a.usage.set(s.Usage, time.Now())
	a.host.setTLSFingerprint(s.TLSFingerprint)
	a.host.setTLSFragment(s.TLSFragment, s.TLSRecordFragment)
	var dns api.DNSSpec
	if s.DNS != nil {
		dns = *s.DNS
	}
	a.host.setDNS(dns.Config())
	a.host.setTun(tun.Stack, tun.MTU, tun.Exclude, tun.UDPNAT)
	a.host.setProxy(s.Proxy)
	w, err := s.Warp.Config()
	if err != nil {
		return err
	}
	if a.host.setWarp(w) {
		a.exit.forget()
	}
	a.host.setVPN(s.VPN)
	a.reconcile(s)
	a.rememberRouting(s)
	a.mu.Lock()
	a.appliedAt = time.Now().UTC()
	a.mu.Unlock()
	return nil
}

// applyLists writes every list as a sing-box rule-set (the engine reloads
// rewritten files without restarting) and tells the host which lists to apply.
// A list that can't be read is an error and changes nothing.
func (a *Supervisor) applyLists(s api.Snapshot) error {
	b, _ := json.Marshal(struct {
		On      bool
		Ordered bool
		Lists   []api.ListSpec
	}{s.ListsOn, s.Ordered, s.Lists})
	sum := sha256.Sum256(b)
	sig := hex.EncodeToString(sum[:])
	if sig == a.listsSig {
		return nil
	}
	// Each list is entries (custom text, an import, a release list) or a binary rule-set (built from rules, or
	// imported as an .srs / JSON source and kept as it is).
	type content struct {
		es    rules.Entries
		srs   []byte // set for a rule-set list
		ips   bool
		match *config.RouteMatch // the route-level fields of a rule built from fields (protocol, client, IP version)
		noSet bool               // a rule of only route-level fields: no rule-set file at all
	}
	data := make([]content, len(s.Lists))
	for i, l := range s.Lists {
		switch l.Format {
		case api.FormatRules:
			data[i].match = l.Rules.RouteMatch()
			if err := l.Rules.Validate(); err != nil {
				return fmt.Errorf("list %s: %w", l.Name, err)
			}
			if !l.Rules.HasSet() {
				data[i].noSet = true
				break
			}
			b, err := srs.CompileRules(*l.Rules)
			if err != nil {
				return fmt.Errorf("list %s: %w", l.Name, err)
			}
			data[i].srs = b
		case api.FormatRuleSet:
			data[i].srs = l.Data
		default:
			es, _, err := entriesOf(l.Format, l.Entries, l.Text)
			if err != nil {
				return fmt.Errorf("list %s: %w", l.Name, err)
			}
			data[i].es, data[i].ips = es, len(es.V4)+len(es.V6) > 0
		}
	}
	dir := ruleset.Dir(a.host.workDir)
	var hl []hostList
	var counts []api.ListCount
	var warn, keep []string
	for i, l := range s.Lists {
		id := listID(l.Name)
		binary := data[i].srs != nil
		if data[i].noSet {
			// Nothing is read for it: the route rule holds the conditions. Its files (from an earlier version of the rule) go.
		} else if binary {
			files, ips, err := srs.RuleSetFiles(id, l.Action, data[i].srs)
			if err == nil {
				err = ruleset.WriteFiles(dir, id, files)
			}
			if err != nil {
				return fmt.Errorf("list %s: %w", l.Name, err)
			}
			data[i].ips = ips
		} else {
			w, err := ruleset.Write(dir, id, l.Action, data[i].es)
			if err != nil {
				return fmt.Errorf("list %s: %w", l.Name, err)
			}
			if w != "" {
				warn = append(warn, l.Name+": "+w)
			}
		}
		if !data[i].noSet {
			keep = append(keep, id)
		}
		counts = append(counts, api.ListCount{Name: l.Name, Action: l.Action, Entries: entryCount(data[i].es)})
		hl = append(hl, hostList{ID: id, Name: l.Name, Action: l.Action, Tunnel: l.Tunnel, Binary: binary, IPs: data[i].ips, Match: data[i].match, Threat: l.Threat && l.Action == rules.Block})
	}
	if err := ruleset.Prune(dir, keep); err != nil {
		log.Printf("rulesets: %v", err)
	}
	if !s.ListsOn {
		hl = nil // lists off: everything goes through the default tunnel
	}
	a.mu.Lock()
	a.counts, a.listWarn = counts, warn
	a.mu.Unlock()
	a.host.setLists(hl, s.Ordered)
	a.listsSig = sig
	return nil
}

func entryCount(es rules.Entries) int {
	return es.Count() - len(es.ASNs) // AS numbers are kept but not routed
}

// entriesOf reads a list's entries in the format it came in, with the parse
// statistics when it was text.
func entriesOf(format string, entries []string, text string) (rules.Entries, lists.Stats, error) {
	switch format {
	case "", api.FormatCustom:
		es, err := rules.ParseEntries(entries)
		return es, lists.Stats{}, err
	case api.FormatImport:
		if strings.TrimSpace(text) == "" {
			return rules.Entries{}, lists.Stats{}, nil // not downloaded yet
		}
		return lists.ParseText([]byte(text))
	case api.FormatRelease:
		return lists.Parse([]byte(text))
	}
	return rules.Entries{}, lists.Stats{}, fmt.Errorf("unknown format %q", format)
}

// reconcile makes the host load what the snapshot says: nothing while the VPN is
// off, the desired tunnels while it is on. A tunnel that failed is not tried
// again here (retrying bad credentials locks accounts); Retry does that.
func (a *Supervisor) reconcile(s api.Snapshot) {
	a.rememberEndpoints(s.Tunnels)
	byID := map[string]bool{}
	names := map[string]string{}
	for _, t := range s.Tunnels {
		byID[t.ID] = true
		names[t.ID] = t.Name
	}
	for _, id := range a.host.known() { // removed in the app: stop wanting it
		if !byID[id] {
			a.host.forget(id)
		}
	}
	if !s.VPN {
		a.host.setSpecs(nil)
		return
	}
	a.host.setSpecs(s.Tunnels)
	want := desiredTunnels(s.Tunnels, s.Selected, activeLists(s), s.Final, s.LoadAll)
	for _, t := range s.Tunnels {
		_, _, wanted := a.host.loaded(t.ID)
		loaded := wanted || a.host.isWaiting(t.ID)
		switch {
		case want[t.ID] && !a.host.isFailed(t.ID):
			if err := a.connect(t, names[t.Via]); err != nil {
				log.Printf("tunnel %s: %v", t.Name, err)
				a.host.markFailed(t.ID, err.Error())
			}
		case !want[t.ID] && loaded:
			a.host.disconnect(t.ID)
		}
	}
}

// fingerprint covers everything the engine's options are built from except the
// name, so a renamed tunnel is renamed in place and a changed one reconnects.
func fingerprint(t api.TunnelSpec) string {
	h := sha256.New()
	// The route (Via) is part of what a tunnel is: a server moved behind another, or out from behind it, must be rebuilt, never left
	// as the engine has it (it would keep its old path, silently).
	for _, p := range []string{t.Protocol, t.Profile, string(t.Options), t.Username, t.Password, t.KeyPassword, t.Via, strconv.FormatBool(t.NoServerDNS)} {
		fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// lacksCredentials is whether a session tunnel needs a sign-in (or an OpenVPN key password) and has none yet.
func lacksCredentials(t api.TunnelSpec) bool {
	if api.SignInBeside(t.Protocol) {
		return t.NeedsAuth && t.Username == "" && t.Password == ""
	}
	if t.Protocol != api.ProtocolOpenVPN {
		return false
	}
	if t.NeedsAuth && t.Username == "" && t.Password == "" {
		return true
	}
	p, err := openvpn.Parse([]byte(t.Profile))
	return err == nil && p.KeyEncrypted && t.KeyPassword == ""
}

// connect asks the host for a tunnel; one that needs credentials and has none
// waits for the app to send them in the next snapshot. A tunnel the host already
// runs from the same source is left alone.
func (a *Supervisor) connect(t api.TunnelSpec, viaName string) error {
	if lacksCredentials(t) {
		if _, _, wanted := a.host.loaded(t.ID); wanted {
			a.host.disconnect(t.ID) // its credentials are gone
		}
		if !a.host.isWaiting(t.ID) {
			a.host.waitForCredentials(t.ID, t.Name)
		}
		return nil
	}
	sig := fingerprint(t)
	if cur, name, ok := a.host.loaded(t.ID); ok && cur == sig {
		if name != t.Name {
			a.host.rename(t.ID, t.Name)
		}
		return nil
	}
	opts, err := options(t)
	if err != nil {
		return err
	}
	var bypass []string
	if t.Protocol == api.ProtocolOpenVPN { // options took the profile, so it parses
		if p, err := openvpn.Parse([]byte(t.Profile)); err == nil {
			bypass = openvpn.Bypass(p)
		}
	}
	a.host.connectChain(t.ID, t.Name, t.Protocol, opts, sig, t.Via, viaName, t.NoServerDNS, bypass)
	return nil
}

// options builds the engine's options for a tunnel. An OpenVPN profile is parsed
// again here and the options come from it; the core refuses options of any other
// protocol that could read a file or steer the engine's own traffic.
func options(t api.TunnelSpec) (json.RawMessage, error) {
	if api.SignInBeside(t.Protocol) {
		return signInOptions(t)
	}
	if t.Protocol != api.ProtocolOpenVPN {
		if err := config.CheckTunnel(t.Protocol, t.Options); err != nil {
			return nil, err
		}
		return t.Options, nil
	}
	p, err := checkProfile([]byte(t.Profile))
	if err != nil {
		return nil, err
	}
	ep, err := openvpn.Endpoint(p, "x", t.Username, t.Password, t.KeyPassword)
	if err != nil {
		return nil, err
	}
	return json.Marshal(ep)
}

// signInOptions checks the saved options (which hold no sign-in) and adds the sign-in the app sent, in memory only. The
// engine uses it for one login. When the server refuses it, OpenConnect forgets the password and asks again, and the tunnel
// then waits for the app (needs_auth) instead of trying the same password a second time; SSTP and IKEv2 stop for good.
func signInOptions(t api.TunnelSpec) (json.RawMessage, error) {
	if err := config.CheckTunnel(t.Protocol, t.Options); err != nil {
		return nil, err
	}
	var o map[string]any
	if err := json.Unmarshal(t.Options, &o); err != nil {
		return nil, err
	}
	if t.Username != "" {
		o["username"] = t.Username
	}
	if t.Password != "" {
		o["password"] = t.Password
	}
	// The engine refuses to start with an IKEv2 client that has nothing to sign in with, and every tunnel would go down with it.
	if t.Protocol == api.ProtocolIKEv2 && t.Username == "" && !config.IKEv2SignsInWithoutUser(o) {
		return nil, errors.New("this server needs a user name, a pre-shared key or a client certificate")
	}
	if t.Protocol == api.ProtocolIKEv1 && t.Username == "" && !config.IKEv1SignsInWithoutUser(o) {
		return nil, errors.New("this server needs a user name")
	}
	return json.Marshal(o)
}

// checkProfile refuses what the engine can't run, by name, so a profile that
// imports is one that starts.
func checkProfile(text []byte) (openvpn.Profile, error) {
	p, err := openvpn.Parse(text)
	if err != nil {
		return p, err
	}
	if len(p.Scripts) > 0 {
		return p, fmt.Errorf("the profile runs %v, which the engine does not support: it runs no scripts or plugins", p.Scripts)
	}
	// An encrypted key is opened later, with the password the app sends: here the profile is only checked, so the
	// key's text is passed through as it is.
	probe := p
	probe.KeyEncrypted = false
	if _, err := openvpn.Endpoint(probe, "x", "x", "x", ""); err != nil {
		return p, fmt.Errorf("the engine can't run this profile: %w", err)
	}
	return p, nil
}

// Test measures the tunnels the app names: a request through each (host.test) or a connect or ping to its server (probe.go).
func (a *Supervisor) Test(ids []string, o api.TestOptions) map[string]api.TestResult {
	if o.Method == api.TestTCP || o.Method == api.TestICMP {
		res := a.probe(ids, o)
		a.tests.add(ids, res, o)
		return res
	}
	res := a.host.test(ids, o)
	a.tests.add(ids, res, o)
	a.auto.observe(ids, res, o)
	return res
}

// TestStream is Test with each result handed to emit as it is ready, and recorded at once. Cancelling ctx drops the tests not
// finished: they are not recorded, and auto select never hears of them (a cancelled test is not a miss).
func (a *Supervisor) TestStream(ctx context.Context, ids []string, o api.TestOptions, emit func(string, api.TestResult)) {
	var mu sync.Mutex
	done := map[string]api.TestResult{}
	each := func(id string, r api.TestResult) {
		one := map[string]api.TestResult{id: r}
		a.tests.add([]string{id}, one, o)
		mu.Lock()
		done[id] = r
		mu.Unlock()
		emit(id, r)
	}
	if o.Method == api.TestTCP || o.Method == api.TestICMP {
		a.probeCtx(ctx, ids, o, each)
		return
	}
	a.host.testCtx(ctx, ids, o, each)
	mu.Lock()
	defer mu.Unlock()
	if len(done) > 0 {
		a.auto.observe(slices.Collect(maps.Keys(done)), done, o)
	}
}

// Answer gives a running tunnel the credentials of a challenge it is waiting for.
func (a *Supervisor) Answer(id string, c api.Credentials) error {
	return a.host.answer(id, status.ChallengeResponse{Username: c.User, Password: c.Pass})
}

// autoSelected is the default tunnel of a snapshot: what auto select chose when the snapshot carries a spec, else Selected.
func autoSelected(c *autoCtl, s api.Snapshot) string {
	if pick := c.configure(s.Auto, s.Selected); pick != "" {
		return pick
	}
	return s.Selected
}
