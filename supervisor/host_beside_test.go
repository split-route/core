package supervisor

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// besideApp is a VPN on with a proxy, beside which Work (OpenVPN) is not loaded. sign says what a second engine's sign-in comes to.
func besideApp(t *testing.T, sign status.TunnelStatus) (*Supervisor, *fakes, api.Snapshot) {
	t.Helper()
	a, f := testApp(t)
	work := ovpn("t3", "Work")
	work.Username, work.Password = "u", "p"
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), work}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	first := a.host.newEngine
	a.host.newEngine = func(c config.Config) (Engine, error) {
		e, err := first(c)
		sign.ID = "t3"
		fe := e.(*fakeEngine)
		fe.set(status.Status{Running: true, Tunnels: []status.TunnelStatus{sign}})
		fe.tests = map[string]time.Duration{"t3": 70 * time.Millisecond}
		return e, err
	}
	a.host.testTimeout = 100 * time.Millisecond
	return a, f, s
}

// A session nobody uses is tested by an engine of its own: the running one, and every connection it carries, is left alone.
func TestASessionThatIsNotLoadedIsTestedBesideTheEngine(t *testing.T) {
	a, f, _ := besideApp(t, status.TunnelStatus{State: status.StateConnected})
	main := f.latest()
	if got := a.Test([]string{"t3"}, api.TestOptions{})["t3"]; got.MS != 70 || got.Error != "" {
		t.Fatalf("%+v", got)
	}
	for _, c := range main.cfgs {
		if tunnelNames(c) != "Alpha" || main.isClosed() {
			t.Error("the running engine was touched")
		}
	}
	side := f.latest()
	cfg := side.last()
	if side == main || !side.isClosed() {
		t.Error("the test's engine is still there")
	}
	if cfg.Inbound.Mode != "none" || tunnelNames(cfg) != "Work" || cfg.WorkDir == main.last().WorkDir || cfg.Validate() != nil {
		t.Errorf("%+v, %v", cfg, cfg.Validate())
	}
	if _, err := os.Stat(cfg.WorkDir); !os.IsNotExist(err) {
		t.Error("its files are left behind")
	}
	if !strings.HasPrefix(side.testLinks["t3"], "http://1.1.1.1") {
		t.Errorf("tested by name: %v", side.testLinks)
	}
}

// The same refused password is never sent twice: that locks accounts. A new one, or a retry the user asked for, is.
func TestARefusedSignInIsNotTestedAgain(t *testing.T) {
	a, f, s := besideApp(t, status.TunnelStatus{State: status.StateFailed, Error: "refused by the server"})
	test := func() api.TestResult { return a.Test([]string{"t3"}, api.TestOptions{})["t3"] }
	for range 2 {
		if got := test(); got.Error != "Failed" || got.Detail != "refused by the server" {
			t.Fatalf("%+v", got)
		}
	}
	if f.count() != 2 {
		t.Fatalf("%d engines: the refused sign-in was tried again", f.count())
	}
	s.Tunnels[1].Password = "new"
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	test()
	if f.count() != 3 {
		t.Error("a new password was not tried")
	}
	s.Retry = []string{"t3"}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	test()
	if f.count() != 4 {
		t.Error("a retry was not tried")
	}
}

func TestATestBesideTheEngineSaysWhyItCanNot(t *testing.T) {
	a, f, s := besideApp(t, status.TunnelStatus{State: status.StateConnecting, Error: "no route to host"})
	test := func() api.TestResult { return a.Test([]string{"t3"}, api.TestOptions{})["t3"] }
	if got := test(); got.Error != "Failed" || !strings.Contains(got.Detail, "no route to host") {
		t.Errorf("never connected: %+v", got)
	}
	n := f.count()
	a.host.warp = &config.Warp{}
	if got := test(); got.Error != "Not loaded" || !strings.Contains(got.Detail, "WARP") {
		t.Errorf("behind WARP: %+v", got)
	}
	a.host.warp = nil
	s.Tunnels[1].Username, s.Tunnels[1].Password = "", ""
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := test(); got.Error != "Not loaded" || !strings.Contains(got.Detail, "sign-in") {
		t.Errorf("no sign-in: %+v", got)
	}
	if f.count() != n {
		t.Error("an engine was started all the same")
	}
	s.VPN = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if a.host.specs != nil {
		t.Error("sign-ins are kept with the VPN off")
	}
}

func TestTurningTheVPNOffEndsATestBesideTheEngine(t *testing.T) {
	a, f, _ := besideApp(t, status.TunnelStatus{State: status.StateConnecting})
	a.host.testTimeout = time.Minute
	done := make(chan map[string]api.TestResult)
	go func() { done <- a.Test([]string{"t3"}, api.TestOptions{}) }()
	for f.count() < 2 {
		time.Sleep(time.Millisecond)
	}
	a.host.setVPN(false)
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Errorf("a test cut short says something: %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("it went on")
	}
	if !f.engines[1].isClosed() {
		t.Error("its engine is still there")
	}
}
