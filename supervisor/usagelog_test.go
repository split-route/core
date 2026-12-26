package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

func usageConn(id, app, host, tunnel string, started time.Time, up, down int64) status.Connection {
	return status.Connection{ID: id, App: app, Host: host, Tunnel: tunnel, Direct: tunnel == "", Started: started, Up: up, Down: down}
}

func usageOf(t *testing.T, l *usageLog, slot int64) map[api.UsageKey][2]int64 {
	t.Helper()
	list, on := l.from(slot)
	if !on {
		t.Fatal("recording is off")
	}
	out := map[api.UsageKey][2]int64{}
	for _, u := range list {
		out[u.UsageKey] = [2]int64{u.Up, u.Down}
	}
	return out
}

func TestUsageCountsEachByteOnceByAppSiteAndServer(t *testing.T) {
	l := newUsageLog("")
	t0 := at(1800 * 1000)
	l.set(true, t0)
	old := usageConn("old", "/a", "www.example.com", "de", t0.Add(-time.Hour), 100, 9_000)
	l.add(t0.Add(time.Second), []status.Connection{old, usageConn("1", "/a", "x.example.com", "de", t0, 10, 100)})
	old.Down += 5
	closed := usageConn("1", "/a", "x.example.com", "de", t0, 15, 300)
	closed.Closed = t0.Add(2 * time.Second)
	direct := usageConn("2", "/b", "", "", t0.Add(time.Second), 1, 2)
	l.add(t0.Add(2*time.Second), []status.Connection{old, closed, direct})
	l.add(t0.Add(3*time.Second), []status.Connection{closed, direct}) // the closed one is reported again
	l.add(t0.Add(1800*time.Second), []status.Connection{usageConn("2", "/b", "", "", t0.Add(time.Second), 1, 12)})
	want := map[api.UsageKey][2]int64{
		{Slot: 1000, App: "/a", Site: "example.com", Tunnel: "de"}: {15, 305}, // nothing of what "old" carried before
		{Slot: 1000, App: "/b", Direct: true}:                      {1, 2},
		{Slot: 1001, App: "/b", Direct: true}:                      {0, 10},
	}
	got := usageOf(t, l, 0)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	if got = usageOf(t, l, 1001); len(got) != 1 {
		t.Errorf("after the app stored slot 1000: %v", got)
	}
}

func TestUsageIsOffByDefaultAndDeletedWhenTurnedOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work", "usage-log.json")
	l := newUsageLog(path)
	t0 := time.Now()
	conns := []status.Connection{usageConn("1", "/a", "example.com", "de", t0, 1, 1)}
	l.add(t0, conns)
	if _, on := l.from(0); on || len(l.entries) != 0 {
		t.Fatal("recorded without being asked to")
	}
	l.set(true, t0)
	l.add(t0, conns)
	l.save()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", st, err)
	}

	again := newUsageLog(path) // the service restarted, and the app sent its snapshot
	again.set(true, t0)
	if len(usageOf(t, again, 0)) != 1 {
		t.Error("a restart lost what the app had not fetched")
	}
	if len(usageOf(t, again, usageSlot(t0)+1)) != 0 {
		t.Error("deleted entries came back")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("deleted entries are still in the file")
	}

	l.dirty = true
	l.save()
	restarted := newUsageLog(path)
	restarted.set(false, t0) // turned off while the service was away
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("turned off, the file stays")
	}
}

func TestUsageStaysSmall(t *testing.T) {
	l := newUsageLog("")
	t0 := at(1800 * 1000)
	l.set(true, t0)
	var sent int64
	for s := range 3 {
		conns := make([]status.Connection, 0, 8000)
		for i := range 8000 {
			conns = append(conns, usageConn(fmt.Sprint(s, "-", i), "/a", fmt.Sprintf("s%d.com", i), "de", t0, 0, 1))
			sent++
		}
		l.add(t0.Add(time.Duration(s)*1800*time.Second), conns)
	}
	if len(l.entries) > usageMax {
		t.Fatalf("%d entries", len(l.entries))
	}
	var total int64
	for k, b := range l.entries {
		total += b.down
		if (k.Site == api.UsageOtherSites) != (k.Slot == 1001) {
			t.Fatalf("%+v: the oldest gives up its sites, but not the one the app may hold in part", k)
		}
	}
	if total != sent {
		t.Errorf("%d bytes of %d", total, sent)
	}
}

func TestSiteOf(t *testing.T) {
	for host, want := range map[string]string{
		"": "", "1.2.3.4": "", "2001:db8::1": "", "R3---sn.GoogleVideo.com.": "googlevideo.com", "a.b.example.co.uk": "example.co.uk",
		"divar.ir": "divar.ir", "x.gov.ir": "x.gov.ir", "printer": "printer", "nas.local": "nas.local",
	} {
		if got := siteOf(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}
