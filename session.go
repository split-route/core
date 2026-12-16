package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/split-route/core/status"
)

// challengeBrowser is the kind of a challenge that needs a web browser (single sign-on). The engine has none: the tunnel
// fails with browserUnsupported and the challenge is cancelled.
const challengeBrowser = "browser"

const browserUnsupported = "this server asks for a browser sign-in (single sign-on), which isn't supported yet"

// session is a login-session endpoint (OpenVPN, OpenConnect) as the engine drives it: its status, a channel that closes when
// the status changes, and the answer to (or the giving up on) a challenge it asks.
type session interface {
	status(id string) status.TunnelStatus
	updated() <-chan struct{}
	answer(challengeID string, r status.ChallengeResponse) error
	cancel(challengeID string) error
}

// asSession wraps an endpoint the engine loaded, or returns nil when it has no session of its own (WireGuard).
func asSession(ep adapter.Endpoint) session {
	switch v := ep.(type) {
	case adapter.OpenVPNEndpoint:
		return openVPNSession{v}
	case adapter.OpenConnectEndpoint:
		return openConnectSession{v}
	}
	return nil
}

type openVPNSession struct{ ep adapter.OpenVPNEndpoint }

func (s openVPNSession) status(id string) status.TunnelStatus {
	return convertOpenVPN(id, s.ep.OpenVPNStatus())
}
func (s openVPNSession) updated() <-chan struct{} { return s.ep.StatusUpdated() }
func (s openVPNSession) cancel(id string) error   { return s.ep.CancelChallenge(id) }
func (s openVPNSession) answer(id string, r status.ChallengeResponse) error {
	return s.ep.CompleteChallenge(id, adapter.OpenVPNChallengeResponse{Username: r.Username, Password: r.Password, Secret: r.Secret})
}

// convertOpenVPN is an OpenVPN endpoint's status as the tunnel's.
func convertOpenVPN(id string, s adapter.OpenVPNStatus) status.TunnelStatus {
	st := status.TunnelStatus{ID: id, Error: refuseWording(s.Error)}
	switch s.State {
	case adapter.OpenVPNStateConnected:
		st.State = status.StateConnected
	case adapter.OpenVPNStateAuthPending:
		st.State = status.StateNeedsAuth
	case adapter.OpenVPNStateError:
		st.State = status.StateFailed
	default:
		st.State = status.StateConnecting
	}
	if ti := s.TunnelInfo; ti != nil {
		info := &status.TunnelInfo{Server: ti.Server, Network: ti.Network, Cipher: ti.Cipher, MTU: int(ti.MTU), Since: ti.ConnectedSince}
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
	if c := s.Challenge; c != nil {
		st.Challenge = &status.Challenge{ID: c.ID, Kind: c.Kind, Username: c.Username, Message: c.Message, URL: c.URL,
			SecretMessage: c.SecretMessage, Echo: c.Echo, PreviousError: c.PreviousError, Deadline: c.Deadline}
	}
	return st
}

type openConnectSession struct{ ep adapter.OpenConnectEndpoint }

func (s openConnectSession) status(id string) status.TunnelStatus {
	return convertOpenConnect(id, s.ep.OpenConnectStatus())
}
func (s openConnectSession) updated() <-chan struct{} { return s.ep.StatusUpdated() }
func (s openConnectSession) cancel(id string) error   { return s.ep.CancelAuthChallenge(id) }

// answer fills the form the server asked for from the sign-in the app sends (see fillForm). Only a form is answered here; the
// engine never answers a browser challenge.
func (s openConnectSession) answer(id string, r status.ChallengeResponse) error {
	c := s.ep.OpenConnectStatus().AuthChallenge
	if c == nil || c.ID != id {
		return fmt.Errorf("the challenge %q is no longer pending", id)
	}
	if c.Form == nil {
		return errors.New("this challenge is not a form")
	}
	values, err := fillForm(c.Form.Fields, r)
	if err != nil {
		return err
	}
	return s.ep.CompleteAuthChallenge(id, adapter.OpenConnectAuthResponse{Form: &adapter.OpenConnectAuthFormResponse{Values: values}})
}

// fillForm answers a form from a sign-in: the first text field gets the user name (only in a form that also asks for a
// password: a lone text field is as likely a one-time code), the first password field the password, a second password
// field the one-time code (Secret); a select field takes its offered value, else the first choice. A field it can't fill is
// an error, not a guess: a wrong answer to a login form can lock the account.
func fillForm(fields []adapter.OpenConnectAuthFormField, r status.ChallengeResponse) (map[string]string, error) {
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

// convertOpenConnect turns an OpenConnect endpoint's status into the tunnel's. A browser challenge is a failure with a
// plain reason (the engine can't open a browser). A form the server asks again after an answer (its Error is set: a wrong
// password) is a failure too, never a needs_auth challenge, so that nothing answers it with the same sign-in a second time:
// accounts get locked that way. A form with no complaint is the first ask and is a needs_auth challenge.
func convertOpenConnect(id string, s adapter.OpenConnectStatus) status.TunnelStatus {
	st := status.TunnelStatus{ID: id, Error: refuseWording(s.Error)}
	switch s.State {
	case adapter.OpenConnectStateConnected:
		st.State = status.StateConnected
	case adapter.OpenConnectStateAuthPending:
		st.State = status.StateNeedsAuth
	case adapter.OpenConnectStateError:
		st.State = status.StateFailed
	default:
		st.State = status.StateConnecting
	}
	if ti := s.TunnelInfo; ti != nil {
		info := &status.TunnelInfo{Server: ti.Server, Network: ti.Transport, MTU: int(ti.MTU), Since: ti.ConnectedSince}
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
	return st
}

// refuseWording gives the terminal "authentication failed" some servers report (Pulse, GlobalProtect) the same words as a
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
