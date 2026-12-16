package core

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/split-route/core/status"
)

func field(key, label, kind, value string, options ...string) adapter.OpenConnectAuthFormField {
	f := adapter.OpenConnectAuthFormField{SubmissionKey: key, Label: label, Kind: kind, Value: value}
	for _, o := range options {
		f.Options = append(f.Options, adapter.OpenConnectAuthFormChoice{Value: o, Label: o})
	}
	return f
}

func TestFillForm(t *testing.T) {
	cases := []struct {
		name    string
		fields  []adapter.OpenConnectAuthFormField
		r       status.ChallengeResponse
		want    map[string]string
		wantErr string
	}{
		{"user and password", []adapter.OpenConnectAuthFormField{field("u", "Username", "text", ""), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, map[string]string{"u": "ali", "p": "pw"}, ""},
		{"one-time code is the second secret", []adapter.OpenConnectAuthFormField{field("p", "Password", "password", ""), field("s", "Code", "password", "")},
			status.ChallengeResponse{Password: "pw", Secret: "123456"}, map[string]string{"p": "pw", "s": "123456"}, ""},
		{"second secret missing", []adapter.OpenConnectAuthFormField{field("p", "Password", "password", ""), field("s", "Code", "password", "")},
			status.ChallengeResponse{Password: "pw"}, nil, "Code"},
		{"password missing", []adapter.OpenConnectAuthFormField{field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali"}, nil, "Password"},
		{"group select keeps its offered value", []adapter.OpenConnectAuthFormField{field("g", "Group", "select", "staff", "staff", "guests"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Password: "pw"}, map[string]string{"g": "staff", "p": "pw"}, ""},
		{"group select takes the first choice", []adapter.OpenConnectAuthFormField{field("g", "Group", "select", "", "staff", "guests"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Password: "pw"}, map[string]string{"g": "staff", "p": "pw"}, ""},
		{"a second text field with no value is refused", []adapter.OpenConnectAuthFormField{field("u", "Username", "text", ""), field("d", "Domain", "text", ""), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, nil, "Domain"},
		{"a second text field keeps its value", []adapter.OpenConnectAuthFormField{field("u", "Username", "text", ""), field("d", "Domain", "text", "corp"), field("p", "Password", "password", "")},
			status.ChallengeResponse{Username: "ali", Password: "pw"}, map[string]string{"u": "ali", "d": "corp", "p": "pw"}, ""},
		{"a lone text field is not given the user name", []adapter.OpenConnectAuthFormField{field("c", "Code", "text", "")},
			status.ChallengeResponse{Username: "ali"}, nil, "Code"},
		{"a third secret is refused", []adapter.OpenConnectAuthFormField{field("a", "A", "password", ""), field("b", "B", "password", ""), field("c", "C", "password", "")},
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

func TestConvertOpenConnect(t *testing.T) {
	fields := &adapter.OpenConnectAuthForm{Fields: []adapter.OpenConnectAuthFormField{field("p", "Password", "password", "")}}
	// The first ask is a challenge to answer.
	st := convertOpenConnect("t1", adapter.OpenConnectStatus{State: adapter.OpenConnectStateAuthPending, AuthChallenge: &adapter.OpenConnectAuthChallenge{ID: "c1", Banner: "Welcome", Form: fields}})
	if st.State != status.StateNeedsAuth || st.Challenge == nil || st.Challenge.Kind != "form" || len(st.Challenge.Fields) != 1 {
		t.Errorf("a first form = %+v", st)
	}
	// The same form asked again with a complaint is a refused sign-in: a failure, never a challenge, so nothing answers it again.
	st = convertOpenConnect("t1", adapter.OpenConnectStatus{State: adapter.OpenConnectStateAuthPending, AuthChallenge: &adapter.OpenConnectAuthChallenge{ID: "c2", Error: "Login failed", Form: fields}})
	if st.CancelChallenge != "c2" {
		t.Errorf("a refused form is cancelled once, so the endpoint stops waiting on it: %+v", st)
	}
	if st.State != status.StateFailed || st.Challenge != nil || !strings.HasPrefix(st.Error, refusedPrefix) || !strings.Contains(st.Error, "Login failed") {
		t.Errorf("a refused sign-in must fail with the refused wording and no challenge: %+v", st)
	}
	// A terminal "authentication failed" (Pulse, GlobalProtect) reads as refused too.
	st = convertOpenConnect("t1", adapter.OpenConnectStatus{State: adapter.OpenConnectStateError, Error: "authentication failed: bad credentials"})
	if st.State != status.StateFailed || !strings.HasPrefix(st.Error, refusedPrefix) {
		t.Errorf("a terminal authentication failure = %+v", st)
	}
	if st = convertOpenConnect("t1", adapter.OpenConnectStatus{State: adapter.OpenConnectStateError, Error: "dial tcp: i/o timeout"}); strings.Contains(st.Error, refusedPrefix) {
		t.Errorf("a network error is not a refused sign-in: %+v", st)
	}
	browser := &adapter.OpenConnectAuthChallenge{ID: "c3", Browser: &adapter.OpenConnectBrowserRequest{URL: "https://sso.example.com"}}
	st = convertOpenConnect("t1", adapter.OpenConnectStatus{State: adapter.OpenConnectStateAuthPending, AuthChallenge: browser})
	if st.State != status.StateFailed || st.Error != browserUnsupported || st.Challenge == nil || st.Challenge.Kind != challengeBrowser || st.CancelChallenge != "c3" {
		t.Errorf("a browser challenge must fail with a reason: %+v", st)
	}
	for state, want := range map[string]status.State{adapter.OpenConnectStateConnecting: status.StateConnecting, adapter.OpenConnectStateConnected: status.StateConnected, adapter.OpenConnectStateError: status.StateFailed} {
		if got := convertOpenConnect("t1", adapter.OpenConnectStatus{State: state}).State; got != want {
			t.Errorf("state %q = %q, want %q", state, got, want)
		}
	}
}

// sing-box reads a field's name without regard to case, so a check that compares keys exactly would let "CSD" (which runs a
// program as root) or "Wrapper_Path" through. Every deny check folds case the way sing-box does.

// OpenVPN's terminal "authentication failed" is a refused sign-in, so the app asks for a new one instead of showing the error.
func TestOpenVPNAuthFailedIsRefused(t *testing.T) {
	st := convertOpenVPN("t1", adapter.OpenVPNStatus{State: adapter.OpenVPNStateError, Error: "authentication failed: terminal (auth-retry none)"})
	if st.State != status.StateFailed || !strings.HasPrefix(st.Error, refusedPrefix) {
		t.Fatalf("got %q %q", st.State, st.Error)
	}
}
