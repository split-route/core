package supervisor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/split-route/core/status"
)

// The file is written for a new threat with no app there, once, and not for one an app was told of or that goes on.
func TestThreatMark(t *testing.T) {
	var all []status.Blocked
	app := false
	m := &threatMark{path: filepath.Join(t.TempDir(), "threat"), threats: func() []status.Blocked { return all }, connected: func() bool { return app }}
	wrote := func() bool {
		t.Helper()
		m.look()
		err := os.Remove(m.path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return err == nil
	}
	at := time.Unix(1700000000, 0)
	if wrote() {
		t.Error("written with no threat")
	}
	all = []status.Blocked{{ID: "1", First: at, Last: at}}
	if !wrote() {
		t.Error("not written for the first one")
	}
	all[0].Last, all[0].Count = at.Add(time.Hour), 9
	if wrote() {
		t.Error("written again for one that goes on")
	}
	app = true
	all = append(all, status.Blocked{ID: "2", First: at.Add(time.Minute)})
	if wrote() {
		t.Error("written with an app there")
	}
	app = false
	if wrote() {
		t.Error("written for one the app has")
	}
	all = append(all, status.Blocked{ID: "3", First: at.Add(2 * time.Minute)})
	if !wrote() {
		t.Error("not written after the app has gone")
	}
}
