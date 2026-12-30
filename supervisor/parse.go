// The stateless helpers: the core owns the parsers (share links, OpenVPN
// profiles, list text, entry syntax), so the app asks and keeps the answers.
// Nothing here reads or writes the daemon's state.

package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/files"
	"github.com/split-route/core/importers/links"
	"github.com/split-route/core/importers/openvpn"
	"github.com/split-route/core/lists"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/srs"
	"github.com/split-route/core/supervisor/api"
)

// CheckProfile says what an OpenVPN profile asks for and whether the engine can
// run it. A profile that doesn't parse is an error; one that parses but can't
// run is answered with Refused set, so the app can show what it asked for.
func (a *Supervisor) CheckProfile(text string) (api.TunnelCheck, error) {
	p, err := openvpn.Parse([]byte(text))
	if err != nil {
		return api.TunnelCheck{}, err
	}
	c := api.TunnelCheck{Remotes: p.Remotes, NeedsAuth: p.NeedsAuth, KeyEncrypted: p.KeyEncrypted, Scripts: p.Scripts, ScriptSecurity: p.ScriptSecurity}
	if _, err := checkProfile([]byte(text)); err != nil {
		c.Refused = err.Error()
	}
	return c, nil
}

// ParseLinks reads share links, a subscription body or a sing-box config into
// nodes the engine can run. Nodes it can't run are skipped with a reason; one
// bad node never rejects the rest.
func (a *Supervisor) ParseLinks(text string) (api.Nodes, error) {
	parsed, err := links.Parse([]byte(text))
	if err != nil {
		return api.Nodes{}, err
	}
	return checkNodes(parsed), nil
}

// ParseFile reads a file with servers in it, of any format the importers know. password opens the certificates in it.
func (a *Supervisor) ParseFile(data []byte, password string) (api.Nodes, error) {
	parsed, err := files.Parse(data, password)
	if err != nil {
		return api.Nodes{}, err
	}
	out := checkNodes(parsed.Result)
	out.NeedsPassword, out.Signed = parsed.NeedsPassword, parsed.Signed
	return out, nil
}

// checkNodes keeps the servers the engine can run.
func checkNodes(parsed links.Result) api.Nodes {
	out := api.Nodes{Nodes: []api.Node{}}
	for _, sk := range parsed.Skipped {
		out.Skipped = append(out.Skipped, api.Skipped{Label: sk.Label, Reason: sk.Reason})
	}
	for _, n := range parsed.Nodes {
		var data []byte
		var err error
		if n.Protocol == api.ProtocolOpenVPN {
			data = []byte(n.Profile)
			_, err = checkProfile(data)
		} else if data, err = json.Marshal(n.Options); err == nil {
			err = config.CheckTunnel(n.Protocol, data)
		}
		if err != nil {
			out.Skipped = append(out.Skipped, api.Skipped{Label: n.Name, Reason: err.Error()})
			continue
		}
		out.Nodes = append(out.Nodes, api.Node{Name: n.Name, Protocol: n.Protocol, Options: data, Server: n.Server, Warning: n.Warning, Username: n.Username, Password: n.Password})
	}
	return out
}

// CheckRuleSet reads a rule-set a person shared (a binary .srs or sing-box's JSON source), checks that the engine can run
// it, and returns it as the binary file it will read. A binary one comes back unchanged.
func (a *Supervisor) CheckRuleSet(data []byte) (api.RuleSetInfo, error) {
	bin, n, err := srs.NormalizeRuleSet(data)
	if err != nil {
		return api.RuleSetInfo{}, err
	}
	return api.RuleSetInfo{Data: bin, Rules: n}, nil
}

// CheckRules says whether the engine can run a rule built from fields, or which value is wrong.
func (a *Supervisor) CheckRules(spec config.RuleSpec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	if !spec.HasSet() {
		return nil // only fields about the traffic itself: nothing to compile
	}
	_, err := srs.CompileRules(spec)
	return err
}

// ParseEntries reads list text. "import" applies the checks a download must
// pass before it replaces the last good copy; "custom" is a file the user picked
// for a new list and must hold at least one entry; "release" is a release file.
func (a *Supervisor) ParseEntries(text, format string, wantLines bool) (api.Entries, error) {
	var out api.Entries
	switch format {
	case api.FormatImport, api.FormatCustom:
		es, st, err := lists.ParseText([]byte(text))
		if err != nil {
			return out, err
		}
		out.Count = es.Count()
		out.Skipped = st.Reserved + st.Invalid + st.Other
		if format == api.FormatImport {
			if err := lists.CheckImport(out.Count, st); err != nil {
				return out, err
			}
		} else if out.Count == 0 {
			return out, errors.New("the file has no addresses, ranges, domains or AS numbers")
		}
		if wantLines {
			for _, e := range es.All() {
				out.Lines = append(out.Lines, e.String())
			}
		}
	case api.FormatRelease:
		es, st, err := lists.Parse([]byte(text))
		if err != nil {
			return out, err
		}
		out.Count, out.Skipped = entryCount(es), st.Reserved+st.Invalid+st.Other
	default:
		return out, fmt.Errorf("unknown format %q", format)
	}
	return out, nil
}

// CanonEntries gives each line's canonical form or the reason it isn't an entry.
// Blank lines and "#" notes come back as they are.
func (a *Supervisor) CanonEntries(ls []string) []api.Canon {
	out := make([]api.Canon, len(ls))
	for i, l := range ls {
		out[i].Line = l
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			out[i].Entry = t
			continue
		}
		if e, err := rules.ParseEntry(t); err != nil {
			out[i].Error = err.Error()
		} else {
			out[i].Entry = e.String()
		}
	}
	return out
}
