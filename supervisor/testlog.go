package supervisor

import (
	"context"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The last test of each tunnel, whoever asked for it (the app's own test, auto select's passes). It lives in memory only: it is what
// the app shows when it opens, so it sees the latest numbers without having been there. Dropped for tunnels the snapshot no longer has.
type testLog struct {
	mu   sync.Mutex
	last map[string]api.TestRecord
	now  func() time.Time
}

func newTestLog() *testLog { return &testLog{last: map[string]api.TestRecord{}, now: time.Now} }

// add keeps the answers of ids; "The VPN is off" and "Not loaded" say nothing about a server and are not kept (and clear what was).
func (l *testLog) add(ids []string, res map[string]api.TestResult, o api.TestOptions) {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := l.now().UnixMilli()
	for _, id := range ids {
		r, ok := res[id]
		if !ok {
			continue
		}
		if notAnAnswer(r) {
			delete(l.last, id)
			continue
		}
		l.last[id] = api.TestRecord{MS: r.MS, Error: r.Error, Detail: r.Detail, AtMS: at, Method: o.Method, URL: o.URL}
	}
}

// keep drops the tunnels that are not in ids.
func (l *testLog) keep(ids []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	have := make(map[string]bool, len(ids))
	for _, id := range ids {
		have[id] = true
	}
	for id := range l.last {
		if !have[id] {
			delete(l.last, id)
		}
	}
}

func (l *testLog) snapshot() map[string]api.TestRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.last) == 0 {
		return nil
	}
	out := make(map[string]api.TestRecord, len(l.last))
	for k, v := range l.last {
		out[k] = v
	}
	return out
}

// loggedHost is the host as auto select sees it, its passes noted in the log.
type loggedHost struct {
	*host
	log *testLog
}

func (h loggedHost) test(ids []string, o api.TestOptions) map[string]api.TestResult {
	res := h.host.test(ids, o)
	h.log.add(ids, res, o)
	return res
}

// testEach is test with each result handed over as it is ready.
func (h loggedHost) testEach(ids []string, o api.TestOptions, each func(string, api.TestResult)) map[string]api.TestResult {
	res := h.host.testCtx(context.Background(), ids, o, each)
	h.log.add(ids, res, o)
	return res
}
