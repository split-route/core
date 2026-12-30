package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/split-route/core/status"
)

// challengeBrowser is the kind of a challenge that needs a web browser (single sign-on). The engine has none: the tunnel
// fails with browserUnsupported and the challenge is cancelled.
const challengeBrowser = "browser"

const browserUnsupported = "this server asks for a browser sign-in (single sign-on), which isn't supported yet"

// session is a login-session endpoint (OpenVPN, OpenConnect, SSTP, IKEv1, IKEv2) as the engine drives it: its status, a channel that closes when
// the status changes, and the answer to (or the giving up on) a challenge it asks.
type session interface {
	status(id string) status.TunnelStatus
	updated() <-chan struct{}
	answer(challengeID string, r status.ChallengeResponse) error
	cancel(challengeID string) error
}

// asSession wraps an endpoint the engine loaded, or returns nil when it has no session of its own (WireGuard).
func asSession(ep adapter.Endpoint) session {
	if v, ok := ep.(adapter.VPNEndpoint); ok {
		return vpnSession{v}
	}
	return nil
}

// vpnSession is any of sing-box's VPN clients. Only OpenVPN and OpenConnect ask questions (adapter.VPNAuthEndpoint); SSTP, IKEv1
// and IKEv2 have the whole sign-in from the start, and a refused one is a terminal error.
type vpnSession struct{ ep adapter.VPNEndpoint }

func (s vpnSession) status(id string) status.TunnelStatus {
	return convertSession(id, s.ep.VPNStatus())
}
func (s vpnSession) updated() <-chan struct{} { return s.ep.StatusUpdated() }

func (s vpnSession) cancel(id string) error {
	if a, ok := s.ep.(adapter.VPNAuthEndpoint); ok {
		return a.CancelAuthChallenge(id)
	}
	return adapter.ErrNoPendingVPNAuthChallenge
}

// answer fills the form the server asked for from the sign-in the app sends. OpenVPN's fields have fixed names; any other form is
// filled by its fields' kinds (see fillForm). Only a form is answered here; the engine never answers a browser challenge.
func (s vpnSession) answer(id string, r status.ChallengeResponse) error {
	a, ok := s.ep.(adapter.VPNAuthEndpoint)
	if !ok {
		return adapter.ErrNoPendingVPNAuthChallenge
	}
	st := s.ep.VPNStatus()
	c := st.AuthChallenge
	if c == nil || c.ID != id {
		return fmt.Errorf("the challenge %q is no longer pending", id)
	}
	if c.Form == nil {
		return errors.New("this challenge is not a form")
	}
	var values map[string]string
	if st.ProtocolName == C.VPNOpenVPN {
		values = map[string]string{C.VPNFieldUsername: r.Username, C.VPNFieldPassword: r.Password, C.VPNFieldSecret: r.Secret}
	} else {
		var err error
		if values, err = fillForm(c.Form.Fields, r); err != nil {
			return err
		}
	}
	return a.CompleteAuthChallenge(id, adapter.VPNAuthResponse{Form: &adapter.VPNAuthFormResponse{Values: values}})
}

// fillForm answers a form from a sign-in: the first text field gets the user name (only in a form that also asks for a
// password: a lone text field is as likely a one-time code), the first password field the password, a second password
// field the one-time code (Secret); a select field takes its offered value, else the first choice. A field it can't fill is
// an error, not a guess: a wrong answer to a login form can lock the account.
func fillForm(fields []adapter.VPNAuthFormField, r status.ChallengeResponse) (map[string]string, error) {
	values := make(map[string]string, len(fields))
	texts, passwords := 0, 0
	asksPassword := false
	for _, f := range fields {
		asksPassword = asksPassword || f.Kind == "password"
	}
	for _, f := range fields {
		var v string
		switch f.Kind {
		case "password":
			passwords++
			switch passwords {
			case 1:
				v = r.Password
			case 2:
				v = r.Secret
			default:
				return nil, fmt.Errorf("the form asks for a third secret (%q), which can't be filled", f.Label)
			}
			if v == "" {
				return nil, fmt.Errorf("the form asks for %q, and none was given", f.Label)
			}
		case "select":
			v = f.Value
			if v == "" && len(f.Options) > 0 {
				v = f.Options[0].Value
			}
		default: // text
			texts++
			if texts == 1 && r.Username != "" && asksPassword {
				v = r.Username
			} else {
				v = f.Value
			}
			if v == "" {
				return nil, fmt.Errorf("the form asks for %q, which can't be filled", f.Label)
			}
		}
		values[f.SubmissionKey] = v
	}
	return values, nil
}

// refusedPrefix starts the error of a sign-in the server refused. The daemon and the app recognize it ("username or password"
// is what they look for in OpenVPN's too): a refused sign-in fails the tunnel, which drops its credentials and keeps it failed
// until the person types new ones. It is never a challenge to answer again.
const refusedPrefix = "username or password refused by the server"

// convertSession turns a session endpoint's status into the tunnel's.
func convertSession(id string, s adapter.VPNStatus) status.TunnelStatus {
	st := status.TunnelStatus{ID: id, Error: refuseWording(s.Error)}
	if s.ProtocolName == C.VPNIKEv2 && strings.Contains(s.Error, "client authentication failed: ") {
		st.Error = s.Error // with a cause it is the server that failed its own check (its certificate or name): a new password won't help
	}
	switch s.State() {
	case adapter.VPNStateConnected:
		st.State = status.StateConnected
	case adapter.VPNStateAuthPending:
		st.State = status.StateNeedsAuth
	case adapter.VPNStateError:
		st.State = status.StateFailed
	default:
		st.State = status.StateConnecting
	}
	if ti := s.TunnelInfo; ti != nil {
		network := ti.Network
		if network == "" {
			network = ti.Transport
		}
		info := &status.TunnelInfo{Server: ti.Server, Network: network, Cipher: ti.Cipher, MTU: int(ti.MTU), Since: ti.ConnectedSince}
		for _, p := range ti.IPv4 {
			info.IPv4 = append(info.IPv4, p.String())
		}
		for _, p := range ti.IPv6 {
			info.IPv6 = append(info.IPv6, p.String())
		}
		for _, a := range ti.DNS {
			info.DNS = append(info.DNS, a.String())
		}
		st.Info = info
	}
	if c := s.AuthChallenge; c != nil {
		if s.ProtocolName == C.VPNOpenVPN {
			st.Challenge = openVPNChallenge(c)
		} else {
			formChallenge(&st, c)
		}
	}
	return st
}

// openVPNChallenge is a question of OpenVPN's: the sign-in, a one-time code, a page to open or a message.
func openVPNChallenge(c *adapter.VPNAuthChallenge) *status.Challenge {
	ch := &status.Challenge{ID: c.ID, Kind: "message", Username: c.Username, Message: c.Message, URL: c.OpenURL, PreviousError: c.Error, Deadline: c.Deadline}
	if c.OpenURL != "" {
		ch.Kind = "open-url"
	}
	if c.Form == nil {
		return ch
	}
	ch.Kind = "secret"
	for _, f := range c.Form.Fields {
		switch f.SubmissionKey {
		case C.VPNFieldUsername:
			ch.Kind, ch.Username = "credentials", f.Value
		case C.VPNFieldSecret:
			ch.SecretMessage, ch.Echo = f.Label, f.Kind == C.VPNFieldKindText
		}
	}
	return ch
}

// formChallenge puts a question of OpenConnect's into st. A browser challenge is a failure with a plain reason (the engine can't open a
// browser). A form the server asks again after an answer (its Error is set: a wrong password) is a failure too, never a needs_auth
// challenge, so that nothing answers it with the same sign-in a second time: accounts get locked that way. A form with no complaint is
// the first ask and is a needs_auth challenge.
func formChallenge(st *status.TunnelStatus, c *adapter.VPNAuthChallenge) {
	message := strings.TrimSpace(strings.Join(nonEmpty(c.Banner, c.Message), "\n"))
	switch {
	case c.Browser != nil:
		st.State, st.Error = status.StateFailed, browserUnsupported
		st.Challenge = &status.Challenge{ID: c.ID, Kind: challengeBrowser, Message: message, URL: c.Browser.URL}
		st.CancelChallenge = c.ID
	case c.Form != nil && strings.TrimSpace(c.Error) != "":
		st.State, st.Error = status.StateFailed, refusedPrefix+": "+strings.TrimSpace(c.Error)
		st.CancelChallenge = c.ID
	case c.Form != nil:
		ch := &status.Challenge{ID: c.ID, Kind: "form", Message: message}
		for _, f := range c.Form.Fields {
			cf := status.ChallengeField{Key: f.SubmissionKey, Label: f.Label, Kind: f.Kind, Value: f.Value}
			for _, o := range f.Options {
				cf.Options = append(cf.Options, o.Value)
			}
			ch.Fields = append(ch.Fields, cf)
		}
		st.Challenge = ch
	}
}

// refuseWording gives the terminal "authentication failed" some servers report (Pulse, GlobalProtect, SSTP, IKEv2) the same words as a
// refused form, so the app treats both as a refused sign-in.
func refuseWording(msg string) string {
	if strings.Contains(strings.ToLower(msg), "authentication failed") && !strings.Contains(msg, refusedPrefix) {
		return refusedPrefix + ": " + msg
	}
	return msg
}

func nonEmpty(ss ...string) []string {
	var out []string
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}
