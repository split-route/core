package supervisor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

func TestTryServersLeavesTheConnectionAlone(t *testing.T) {
	a, f := testApp(t)
	if err := a.Apply(api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	main := f.latest()
	first := a.host.newEngine
	a.host.newEngine = func(c config.Config) (Engine, error) {
		e, err := first(c)
		e.(*fakeEngine).tests = map[string]time.Duration{"t1": 0, "try-fragment": 90 * time.Millisecond, "t2": 40 * time.Millisecond}
		return e, err
	}
	behind := proxy("t2", "Beta")
	behind.Via = "hop"
	broken := proxy("t4", "Delta")
	broken.Options = []byte(`{"type":"vless","server":"example.com","server_port":443,"detour":"x"}`)
	s := api.Snapshot{TLSFragment: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("try-fragment", "Alpha 2"), behind, proxy("hop", "Hop"), ovpn("t3", "Work"), broken}}
	try := func() map[string]api.TestResult {
		got := map[string]api.TestResult{}
		if err := a.TryServers(context.Background(), s, []string{"try-fragment", "t2", "t3", "t4", "gone"}, func(id string, r api.TestResult) { got[id] = r }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := try()
	if len(got) != 5 || got["try-fragment"].MS != 90 || got["t2"].MS != 40 {
		t.Errorf("%+v", got)
	}
	for _, id := range []string{"t3", "t4", "gone"} { // a login, options the service refuses, and one that was not sent
		if got[id].Error == "" {
			t.Errorf("%s was tried: %+v", id, got[id])
		}
	}
	side := f.latest()
	if cfg := side.last(); side == main || !side.isClosed() || main.isClosed() || cfg.Inbound.Mode != "none" || !cfg.TLSFragment || tunnelNames(cfg) != "Alpha 2,Beta,Hop" || cfg.Validate() != nil {
		t.Errorf("%s, %+v, %v", tunnelNames(cfg), cfg, cfg.Validate())
	}
	a.host.setVPN(false)
	if got := try(); got["t2"].MS != 40 {
		t.Errorf("with the VPN off: %+v", got)
	}
	a.host.warp = &config.Warp{}
	if err := a.TryServers(context.Background(), s, []string{"t2"}, func(string, api.TestResult) {}); err == nil {
		t.Error("tried around the WARP that hides the address")
	}
}

func TestAskPages(t *testing.T) {
	page := func(h http.HandlerFunc) string {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return s.URL
	}
	right := page(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusNoContent)
	})
	cached := func(age string) string {
		return page(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Date", time.Now().Add(-40*time.Hour).UTC().Format(http.TimeFormat))
			if age != "" {
				w.Header().Set("Age", age)
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
	now := page(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	login := page(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) })
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for name, c := range map[string]struct {
		urls   []string
		portal bool
		off    time.Duration
	}{
		"a clock ahead":      {[]string{right}, false, 10 * time.Minute},
		"from a cache":       {[]string{cached("144000")}, false, 0},
		"a cache, no age":    {[]string{cached(""), now}, false, 0},
		"a sign-in":          {[]string{login, login}, true, 0},
		"one page is wrong":  {[]string{login, right}, false, 10 * time.Minute},
		"one doesn't answer": {[]string{login, "http://127.0.0.1:1"}, false, 0},
	} {
		var pages []knownPage
		for _, u := range c.urls {
			pages = append(pages, knownPage{u, http.StatusNoContent, ""})
		}
		portal, off := askPages(context.Background(), client, pages)
		if portal != c.portal || (off-c.off).Abs() > 5*time.Second {
			t.Errorf("%s: %v, %v", name, portal, off)
		}
	}
}
