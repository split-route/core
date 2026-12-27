package supervisor

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/split-route/core/status"
)

const threatMarkEvery = 3 * time.Second

// threatMark writes a file when a threat is blocked and no app is connected to tell the person. The system watches the file for the app
// (a launch agent of the user's) and starts it. It says only when, by its time: anyone on the machine can read it.
type threatMark struct {
	path      string
	threats   func() []status.Blocked
	connected func() bool
	last      time.Time // when the latest one that was looked at was first blocked
}

func (m *threatMark) loop(ctx context.Context) {
	if m.path == "" {
		return
	}
	// There before the first threat, for whoever watches it, and old, so that it says nothing yet.
	if _, err := os.Stat(m.path); os.IsNotExist(err) {
		m.write()
		_ = os.Chtimes(m.path, time.Unix(0, 0), time.Unix(0, 0))
	}
	t := time.NewTicker(threatMarkEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.look()
		}
	}
}

func (m *threatMark) look() {
	news := false
	for _, b := range m.threats() {
		if b.First.After(m.last) {
			m.last, news = b.First, true
		}
	}
	if news && !m.connected() {
		m.write()
	}
}

func (m *threatMark) write() {
	if err := os.WriteFile(m.path, []byte("1"), 0o644); err != nil {
		log.Printf("threat mark: %v", err)
	}
}
