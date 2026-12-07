package supervisor

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

type fakeExit struct {
	up      bool
	tunnel  string
	pool    bool
	ip      string
	err     error
	lookups int
}

func (f *fakeExit) ready() bool           { return f.up }
func (f *fakeExit) defaultTunnel() string { return f.tunnel }
func (f *fakeExit) pooled() bool          { return f.pool }
func (f *fakeExit) lookup() (api.ExitIP, error) {
	f.lookups++
	return api.ExitIP{IP: f.ip, Country: "FI"}, f.err
}

func TestExitCacheLooksUpOnConnectAndOnTunnelChangeAndClearsWithThem(t *testing.T) {
	f := &fakeExit{up: true, tunnel: "t1", ip: "1.1.1.1"}
	now := time.Unix(1000, 0)
	c := newExitCtl(f)
	c.now = func() time.Time { return now }
	c.tick()
	if f.lookups != 0 || c.status() != nil {
		t.Fatal("looked up before the settle time")
	}
	now = now.Add(exitSettle)
	c.tick()
	if s := c.status(); s == nil || s.IP != "1.1.1.1" || s.Tunnel != "t1" {
		t.Fatalf("status %+v", s)
	}
	c.tick()
	if f.lookups != 1 {
		t.Fatalf("%d lookups: a fresh answer is looked up again", f.lookups)
	}
	f.tunnel, f.ip = "t2", "2.2.2.2" // the tunnel changed: the old address is not this one's
	c.tick()
	if c.status() != nil {
		t.Fatal("the old tunnel's address was kept")
	}
	now = now.Add(exitSettle)
	c.tick()
	if s := c.status(); s == nil || s.IP != "2.2.2.2" {
		t.Fatalf("status %+v", s)
	}
	f.pool = true // a pool has no single address
	c.tick()
	if c.status() != nil {
		t.Fatal("a pool kept an address")
	}
	f.pool, f.up = false, false
	c.tick()
	if c.status() != nil {
		t.Fatal("the connection is off but the address stayed")
	}
}

func TestExitCacheBacksOffAfterAFailureAndRefreshes(t *testing.T) {
	f := &fakeExit{up: true, tunnel: "t1", err: errors.New("no")}
	now := time.Unix(1000, 0)
	c := newExitCtl(f)
	c.now = func() time.Time { return now }
	c.tick()
	now = now.Add(exitSettle)
	c.tick()
	c.tick()
	if f.lookups != 1 {
		t.Fatalf("%d lookups: a failure must wait", f.lookups)
	}
	f.err, f.ip = nil, "3.3.3.3"
	now = now.Add(exitRetry)
	c.tick()
	if c.status() == nil {
		t.Fatal("no answer after the retry")
	}
	now = now.Add(exitRefresh)
	f.ip = "4.4.4.4"
	c.tick()
	if c.status().IP != "4.4.4.4" {
		t.Fatal("not refreshed")
	}
}

func TestTrafficLogSurvivesARestartUntilTheAppAsksPastIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work", "traffic-log.json")
	l := newTrafficLog()
	l.load(path)
	base := time.Now().Truncate(5 * time.Minute)
	st := status.Stats{Since: base, ProxyDown: 100}
	l.add(base, st, time.Time{})
	st.ProxyDown = 250
	l.add(base.Add(6*time.Minute), st, time.Time{}) // the next bucket
	l.save()

	again := newTrafficLog() // the service restarted
	again.load(path)
	got := again.since(0)
	if len(got) != 2 || got[0].ProxyDown != 100 || got[1].ProxyDown != 150 {
		t.Fatalf("after restart: %+v", got)
	}
	// The app stored the first and asks from the second: the first goes, from memory and from the file.
	again.ack(got[1].Bucket)
	again.save()
	third := newTrafficLog()
	third.load(path)
	if r := third.since(0); len(r) != 1 || r[0].Bucket != got[1].Bucket {
		t.Fatalf("after ack: %+v", r)
	}
	// Asking from 0 (an app with nothing stored) keeps everything.
	third.ack(0)
	if len(third.since(0)) != 1 {
		t.Fatal("ack(0) dropped buckets")
	}
}
