package core

import (
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/split-route/core/status"
)

// A flood of log lines leaves room for a tunnel's change of state, and debug lines never take any.
func TestLogLinesNeverPushOutATunnelsState(t *testing.T) {
	e := &Instance{events: make(chan status.Event, 8)}
	logWriter{e}.WriteMessage(log.LevelDebug, "match[1] => sniff")
	if len(e.events) != 0 {
		t.Fatal("a debug line was kept")
	}
	for range 100 {
		logWriter{e}.WriteMessage(log.LevelInfo, "connection")
	}
	e.emit(status.Event{Kind: status.EventTunnel})
	var tunnel bool
	for len(e.events) > 0 {
		tunnel = tunnel || (<-e.events).Kind == status.EventTunnel
	}
	if !tunnel {
		t.Fatal("the tunnel's event was dropped")
	}
}
