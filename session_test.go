package core

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/split-route/core/status"
)

func field(key, label, kind, value string, options ...string) adapter.VPNAuthFormField {
	f := adapter.VPNAuthFormField{SubmissionKey: key, Label: label, Kind: kind, Value: value}
	for _, o := range options {
		f.Options = append(f.Options, adapter.VPNAuthFormChoice{Value: o, Label: o})
	}
	return f
}

func TestFillForm(t *testing.T) {
	cases := []struct {
		name    string
		fields  []adapter.VPNAuthFormField
		r       status.ChallengeResponse
		want    map[string]string
		wantErr string
	}{
		{"user and password", []adapter.VPNAuthFormField{field("u", "Username", "text", ""), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, map[string]string{"u": "ali", "p": "pw"}, ""},
		{"one-time code is the second secret", []adapter.VPNAuthFormField{field("p", "Password", "password", ""), field("s", "Code", "password", "")},
			status.ChallengeResponse{Password: "pw", Secret: "123456"}, map[string]string{"p": "pw", "s": "123456"}, ""},
		{"second secret missing", []adapter.VPNAuthFormField{field("p", "Password", "password", ""), field("s", "Code", "password", "")},
			status.ChallengeResponse{Password: "pw"}, nil, "Code"},
		{"password missing", []adapter.VPNAuthFormField{field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali"}, nil, "Password"},
		{"group select keeps its offered value", []adapter.VPNAuthFormField{field("g", "Group", "select", "staff", "staff", "guests"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Password: "pw"}, map[string]string{"g": "staff", "p": "pw"}, ""},
		{"group select takes the first choice", []adapter.VPNAuthFormField{field("g", "Group", "select", "", "staff", "guests"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Password: "pw"}, map[string]string{"g": "staff", "p": "pw"}, ""},
		{"a second text field with no value is refused", []adapter.VPNAuthFormField{field("u", "Username", "text", ""), field("d", "Domain", "text", ""), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, nil, "Domain"},
		{"a second text field keeps its value", []adapter.VPNAuthFormField{field("u", "Username", "text", ""), field("d", "Domain", "text", "corp"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, map[string]string{"u": "ali", "d": "corp", "p": "pw"}, ""},
		{"a lone text field is not given the user name", []adapter.VPNAuthFormField{field("c", "Code", "text", "")},
			status.ChallengeResponse{Username: "ali"}, nil, "Code"},
		{"a third secret is refused", []adapter.VPNAuthFormField{field("a", "A", "password", ""), field("b", "B", "password", ""), field("c", "C", "password", "")},
			status.ChallengeResponse{Password: "1", Secret: "2"}, nil, "third"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := fillForm(c.fields, c.r)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
				}
				return
			}
			if err != nil || len(got) != len(c.want) {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestConvertSession(t *testing.T) {
	fields := &adapter.VPNAuthForm{Fields: []adapter.VPNAuthFormField{field("p", "Password", "password", "")}}
	// The first ask is a challenge to answer.
	st := convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenConnect, AuthChallenge: &adapter.VPNAuthChallenge{ID: "c1", Banner: "Welcome", Form: fields}})
	if st.State != status.StateNeedsAuth || st.Challenge == nil || st.Challenge.Kind != "form" || len(st.Challenge.Fields) != 1 {
		t.Errorf("a first form = %+v", st)
	}
	// The same form asked again with a complaint is a refused sign-in: a failure, never a challenge, so nothing answers it again.
	st = convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenConnect, AuthChallenge: &adapter.VPNAuthChallenge{ID: "c2", Error: "Login failed", Form: fields}})
	if st.CancelChallenge != "c2" {
		t.Errorf("a refused form is cancelled once, so the endpoint stops waiting on it: %+v", st)
	}
	if st.State != status.StateFailed || st.Challenge != nil || !strings.HasPrefix(st.Error, refusedPrefix) || !strings.Contains(st.Error, "Login failed") {
		t.Errorf("a refused sign-in must fail with the refused wording and no challenge: %+v", st)
	}
	// A terminal "authentication failed" (Pulse, GlobalProtect) reads as refused too.
	st = convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenConnect, Error: "authentication failed: bad credentials"})
	if st.State != status.StateFailed || !strings.HasPrefix(st.Error, refusedPrefix) {
		t.Errorf("a terminal authentication failure = %+v", st)
	}
	if st = convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenConnect, Error: "dial tcp: i/o timeout"}); strings.Contains(st.Error, refusedPrefix) {
		t.Errorf("a network error is not a refused sign-in: %+v", st)
	}
	browser := &adapter.VPNAuthChallenge{ID: "c3", Browser: &adapter.VPNBrowserRequest{URL: "https://sso.example.com"}}
	st = convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenConnect, AuthChallenge: browser})
	if st.State != status.StateFailed || st.Error != browserUnsupported || st.Challenge == nil || st.Challenge.Kind != challengeBrowser || st.CancelChallenge != "c3" {
		t.Errorf("a browser challenge must fail with a reason: %+v", st)
	}
	for want, s := range map[status.State]adapter.VPNStatus{
		status.StateConnecting: {LastError: "dial tcp: i/o timeout"}, // it tries again by itself
		status.StateConnected:  {TunnelInfo: &adapter.VPNTunnelInfo{}},
		status.StateFailed:     {Error: "no route"},
	} {
		if got := convertSession("t1", s).State; got != want {
			t.Errorf("%+v = %q, want %q", s, got, want)
		}
	}
}

// sing-box reads a field's name without regard to case, so a check that compares keys exactly would let "CSD" (which runs a
// program as root) or "Wrapper_Path" through. Every deny check folds case the way sing-box does.

// OpenVPN's terminal "authentication failed" is a refused sign-in, so the app asks for a new one instead of showing the error.
func TestOpenVPNAuthFailedIsRefused(t *testing.T) {
	st := convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenVPN, Error: "authentication failed: terminal (auth-retry none)"})
	if st.State != status.StateFailed || !strings.HasPrefix(st.Error, refusedPrefix) {
		t.Fatalf("got %q %q", st.State, st.Error)
	}
}

// The questions OpenVPN asks keep the kinds they had before sing-box gave every VPN one form.
func TestOpenVPNChallengeKinds(t *testing.T) {
	user := adapter.VPNAuthFormField{SubmissionKey: C.VPNFieldUsername, Kind: C.VPNFieldKindText, Value: "ali"}
	pass := adapter.VPNAuthFormField{SubmissionKey: C.VPNFieldPassword, Kind: C.VPNFieldKindPassword}
	code := adapter.VPNAuthFormField{SubmissionKey: C.VPNFieldSecret, Kind: C.VPNFieldKindText, Label: "Code"}
	for kind, c := range map[string]*adapter.VPNAuthChallenge{
		"credentials": {ID: "1", Error: "wrong", Form: &adapter.VPNAuthForm{Fields: []adapter.VPNAuthFormField{user, pass, code}}},
		"secret":      {ID: "1", Username: "ali", Form: &adapter.VPNAuthForm{Fields: []adapter.VPNAuthFormField{code}}},
		"open-url":    {ID: "1", OpenURL: "https://sso.example.com"},
		"message":     {ID: "1", Message: "wait"},
	} {
		st := convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNOpenVPN, AuthChallenge: c})
		if st.State != status.StateNeedsAuth || st.Challenge == nil || st.Challenge.Kind != kind {
			t.Errorf("%s = %+v %+v", kind, st, st.Challenge)
			continue
		}
		if c.Form != nil && (st.Challenge.Username != "ali" || st.Challenge.SecretMessage != "Code" || !st.Challenge.Echo || st.Challenge.PreviousError != c.Error) {
			t.Errorf("%s lost a field: %+v", kind, st.Challenge)
		}
	}
}

// An IKEv2 server whose certificate or name is wrong ends in the same upstream error as a wrong password, but asking for a new password
// would be a dead end (and hand it to whoever answers).
func TestIKEv2ServerIdentityIsNotARefusedSignIn(t *testing.T) {
	for msg, refused := range map[string]bool{
		"IKEv2 handshake with 192.0.2.1:500 over udp: IKEv2 client authentication failed":                                                true,
		"IKEv2 handshake with 192.0.2.1:500 over udp: IKEv2 client authentication failed: x509: certificate signed by unknown authority": false,
	} {
		st := convertSession("t1", adapter.VPNStatus{ProtocolName: C.VPNIKEv2, Error: msg})
		if st.State != status.StateFailed || strings.HasPrefix(st.Error, refusedPrefix) != refused {
			t.Errorf("%q = %+v", msg, st)
		}
	}
}
