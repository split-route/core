package supervisor

// Following the running engine: its status, the tunnels it runs, its log and what it carried, and stopping it.

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// pump re-reads the engine when it reports something, and keeps its log lines.
func (h *host) pump(e Engine) {
	for ev := range e.Events() {
		switch ev.Kind {
		case status.EventLog:
			h.keepLine(api.LogLine{At: ev.Time, Text: redactLog(ev.Message)})
		case status.EventTunnel:
			h.sync(e)
		}
	}
}

// sync reads the engine's status into the views. A tunnel the engine reports
// failed is final: it is dropped from the wanted set now, so no later reload
// brings its credentials back.
func (h *host) sync(e Engine) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.eng != e {
		return
	}
	h.syncLocked()
}

func (h *host) syncLocked() {
	if h.eng == nil {
		return
	}
	for _, ts := range h.eng.Status().Tunnels {
		if h.wantedIndex(ts.ID) < 0 {
			continue
		}
		v := h.viewLocked(ts.ID)
		switch ts.State {
		case status.StateReady:
			// No session to prove the server answers: say Ready, not Connected. Only the
			// selected tunnel is shown as in use; the others are loaded but idle.
			v.err, v.need = "", ""
			if ts.ID == h.selected {
				v.state = api.Ready
			} else {
				v.state = api.Disconnected
			}
		case status.StateConnected:
			v.state, v.err, v.need, v.wasConnected = api.Connected, "", "", true
			if ts.Info != nil {
				v.local = ""
				if len(ts.Info.IPv4) > 0 {
					v.local, _, _ = strings.Cut(ts.Info.IPv4[0], "/")
				}
				v.remote, _, _ = net.SplitHostPort(ts.Info.Server)
				if !ts.Info.Since.IsZero() {
					v.since = ts.Info.Since
				}
			}
		case status.StateNeedsAuth:
			v.state, v.need = api.NeedsAuth, "auth"
		case status.StateFailed:
			h.failLocked(ts.ID, ts.Error)
		case status.StateConnecting:
			v.state, v.need = api.Connecting, ""
			if v.wasConnected {
				v.state = api.Reconnecting
			}
		}
	}
}

// snapshot is a tunnel's state for the API, read from the engine first.
func (h *host) snapshot(id string) view {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	if v := h.views[id]; v != nil {
		return *v
	}
	return view{state: api.Disconnected}
}

// engineStatus is what the status page needs.
func (h *host) engineStatus() (running bool, connected int, warnings []string, err string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	// What carries traffic: OpenVPN sessions that are up, and the selected tunnel if it is ready.
	for _, w := range h.wanted {
		if v := h.views[w.id]; v != nil && (v.state == api.Connected || v.state == api.Ready) {
			connected++
		}
	}
	return h.eng != nil, connected, slices.Clone(h.warns), h.err
}

// tunnelsRunning reports whether any tunnel is wanted.
func (h *host) tunnelsRunning() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.wanted) > 0
}

// note adds a line to the log (auto select's decisions).
func (h *host) note(msg string) { h.keepLine(api.LogLine{At: time.Now(), Text: msg}) }

// keepLine adds a line to the log, which keeps its last logLines.
func (h *host) keepLine(x api.LogLine) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, x)
	if len(h.logs) > logLines {
		h.logs = append(h.logs[:0], h.logs[len(h.logs)-logLines:]...)
	}
}

// carried is the bytes the engine has carried (a total that only grows while it runs), or false while it is stopped or not counting.
func (h *host) carried() (int64, bool) {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface{ Carried() (int64, bool) }); ok {
		return c.Carried()
	}
	return 0, false
}

// connections are the engine's (see api.Backend); false while it is stopped.
func (h *host) connections(closedSince time.Time) ([]status.Connection, bool) {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface {
		Connections(time.Time) ([]status.Connection, bool)
	}); ok {
		return c.Connections(closedSince)
	}
	return nil, false
}

// speedTests are the engine's (see core's Instance.SpeedTests).
func (h *host) speedTests() []status.Connection {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface{ SpeedTests() []status.Connection }); ok {
		return c.SpeedTests()
	}
	return nil
}

func (h *host) blocked(since time.Time) []status.Blocked {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface {
		Blocked(time.Time) []status.Blocked
	}); ok {
		return c.Blocked(since)
	}
	return nil
}

// threats is what the lists marked as threats refused (see core's Instance.Threats).
func (h *host) threats() []status.Blocked {
	h.mu.Lock()
	eng := h.eng
	var ids []string
	for _, l := range h.lists {
		if l.Threat {
			ids = append(ids, l.ID)
		}
	}
	h.mu.Unlock()
	if c, ok := eng.(interface {
		Threats([]string) []status.Blocked
	}); ok && len(ids) > 0 {
		return c.Threats(ids)
	}
	return nil
}

func (h *host) closeConnections(ids []string) {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface{ CloseConnections([]string) }); ok {
		c.CloseConnections(ids)
	}
}

func (h *host) logLines() []api.LogLine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.logs)
}

// close stops the engine (its tun goes away) and applies nothing afterwards.
func (h *host) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.timer != nil {
		h.timer.Stop()
	}
	h.endScanLocked()
	h.discardLocked()
}

const (
	testURL = "http://captive.apple.com/hotspot-detect.html"
	// An OpenVPN endpoint resolves a hostname with the engine's own DNS, which goes through the selected tunnel: a test
	// by name would depend on which tunnel is selected. An address needs no lookup.
	testURLOpenVPN = "http://1.1.1.1/generate_204"
	// hostTestTimeout is the first try's limit when the caller gives none: a lost first packet is sent again twice by then.
	hostTestTimeout = 5 * time.Second
	testParallelism = 10
	// testRetryGap is the least time from the start of a failed test to the start of its second try (a timeout has used more
	// already), and testRetryJitter the most added to it at random: tests that failed together (a burst of handshakes to one CDN
	// address reset at once) try again spread out, not as a second burst.
	testRetryGap    = time.Second
	testRetryJitter = time.Second
	// testRetryMin is the least time a second try gets (less only when the first had less).
	testRetryMin = 3 * time.Second
)

// retryTimeout is the second try's limit: half of the first one's, but no less than testRetryMin.
func retryTimeout(first time.Duration) time.Duration { return min(first, max(testRetryMin, first/2)) }

// retryWait is how long a test that failed after took waits before its second try: up to testRetryGap from its start, plus a
// random part of testRetryJitter.
func retryWait(took time.Duration) time.Duration {
	return max(testRetryGap-took, 0) + rand.N(testRetryJitter)
}

// retryable is whether a failed test is worth one more try (see testCtx).
func retryable(err error) bool {
	m := strings.ToLower(err.Error())
	for _, no := range []string{"refused by the server", "not loaded", "isn't running", "is not loaded"} {
		if strings.Contains(m, no) {
			return false
		}
	}
	return true
}

// isReset is whether err is a connection reset or an early end of the stream: a failure worth one more try.
func isReset(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "connection reset") || strings.Contains(m, "unexpected eof") || strings.HasSuffix(m, ": eof")
}
