package supervisor

import (
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

func TestTestLogKeepsAnswersAndDropsNonAnswers(t *testing.T) {
	l := newTestLog()
	l.now = func() time.Time { return time.UnixMilli(5000) }
	l.add([]string{"a", "b", "c"}, map[string]api.TestResult{
		"a": {MS: 40}, "b": {Error: "Timeout"}, "c": {Error: "Not loaded"},
	}, api.TestOptions{Method: "tcp"})
	got := l.snapshot()
	if got["a"].MS != 40 || got["a"].AtMS != 5000 || got["a"].Method != "tcp" || got["b"].Error != "Timeout" {
		t.Fatalf("got %+v", got)
	}
	if _, ok := got["c"]; ok {
		t.Fatal("a non-answer was kept")
	}
	l.add([]string{"a"}, map[string]api.TestResult{"a": {Error: "The VPN is off"}}, api.TestOptions{})
	if _, ok := l.snapshot()["a"]; ok {
		t.Fatal("a non-answer did not clear the old result")
	}
	l.keep([]string{"b"})
	if len(l.snapshot()) != 1 {
		t.Fatalf("keep: %+v", l.snapshot())
	}
}

func TestSupervisorStatusCarriesEveryTest(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	f.latest().tests = map[string]time.Duration{"t1": 80 * time.Millisecond, "t2": 120 * time.Millisecond}
	a.Test([]string{"t1", "t2"}, api.TestOptions{})
	got := a.Status().Tested
	if got["t1"].MS != 80 || got["t2"].MS != 120 {
		t.Fatalf("tested %+v", got)
	}
	s.Tunnels = s.Tunnels[:1]
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Status().Tested["t2"]; ok {
		t.Fatal("a removed tunnel's result stayed")
	}
}
