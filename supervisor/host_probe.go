package supervisor

// Testing servers: each one is started on its own, beside the running engine, to measure its latency and find its exit.

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// test measures the tunnels the engine has loaded, a few at a time, OpenVPN included
// (its endpoint dials like an outbound). A login session that isn't loaded is tested by an
// engine of its own (host_beside.go), or says why it can't be.
func (h *host) test(ids []string, o api.TestOptions) map[string]api.TestResult {
	return h.testCtx(context.Background(), ids, o, nil)
}

// testCtx is test with each result handed to each (when not nil) as it is ready. When ctx ends, the tests not finished are
// dropped: not in the result, not given to each. A cancelled request says nothing about the server, so it must never look like a
// timeout.
func (h *host) testCtx(parent context.Context, ids []string, o api.TestOptions, each func(string, api.TestResult)) map[string]api.TestResult {
	timeout := o.Timeout(h.testTimeout)
	h.mu.Lock()
	// The VPN turning off ends the run: what has not answered is dropped, as when the caller cancels.
	var cancelRun context.CancelFunc
	parent, cancelRun = context.WithCancel(parent)
	defer cancelRun()
	defer context.AfterFunc(h.testStop, cancelRun)()
	// A change that is still settling (servers just added) is given to the engine now: a tunnel that is wanted but not loaded yet
	// would fail the test as not loaded.
	if h.timer != nil && h.timer.Stop() {
		h.applyLocked()
	}
	eng := h.eng
	loaded := map[string]string{} // tunnel ID → the address to request
	for _, w := range h.wanted {
		loaded[w.id] = testURL
		if config.HasSession(w.protocol) {
			loaded[w.id] = testURLOpenVPN
		}
		if o.URL != "" { // validated by the API: http or https
			loaded[w.id] = o.URL
		}
	}
	// The login sessions the engine doesn't run, and why one can't be tested.
	beside, cant := map[string]*besidePlan{}, map[string]api.TestResult{}
	if eng != nil {
		for _, id := range ids {
			if _, ok := loaded[id]; !ok {
				if p, no := h.besideLocked(id); p != nil {
					beside[id] = p
				} else {
					cant[id] = no
				}
			}
		}
	}
	h.mu.Unlock()
	out := make(map[string]api.TestResult, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, testParallelism)
	for _, id := range ids {
		link, ok := loaded[id]
		if p := beside[id]; p != nil {
			link = testURLOpenVPN
			if o.URL != "" {
				link = o.URL
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-parent.Done():
					return
				}
				r, ok := h.testBeside(parent, id, link, p, timeout)
				if !ok {
					return
				}
				mu.Lock()
				out[id] = r
				mu.Unlock()
				if each != nil {
					each(id, r)
				}
			}()
			continue
		}
		if eng == nil || !ok {
			why := cant[id]
			if eng == nil {
				why = api.TestResult{Error: "The VPN is off"}
			}
			mu.Lock()
			out[id] = why
			mu.Unlock()
			if each != nil {
				each(id, out[id])
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// try is one test of the server in one of the run's slots; ok is false when the run ended first.
			try := func(limit time.Duration) (r api.TestResult, again, ok bool) {
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-parent.Done():
					return r, false, false
				}
				ctx, cancel := context.WithTimeout(parent, limit)
				defer cancel()
				type answer struct {
					d   time.Duration
					err error
				}
				got := make(chan answer, 1)
				go func() {
					d, err := eng.Test(ctx, id, link)
					got <- answer{d, err}
				}()
				var a answer
				select {
				case a = <-got:
				case <-time.After(limit + 2*time.Second):
					// An engine whose dial ignores its deadline (a native library may) must not hold the run for good: the stray call
					// ends when the engine lets go.
					a.err = context.DeadlineExceeded
				case <-parent.Done():
					return r, false, false
				}
				if parent.Err() != nil {
					return r, false, false
				}
				if a.err != nil {
					return testFailure(ctx, a.err), retryable(a.err), true
				}
				return api.TestResult{MS: int(a.d.Milliseconds())}, false, true
			}
			began := time.Now()
			r, again, ok := try(timeout)
			// One more, shorter try for any failure: a reset on the way (a CDN edge refusing a burst, a middlebox), a slow or lost first
			// handshake, a refused upgrade that the next one is not. The slot is free while it waits, so servers that don't answer hold
			// up the others as little as possible. What can't change on a second try is not repeated: a refused sign-in (retrying bad
			// credentials locks accounts), a tunnel that is not loaded, an engine that is not running.
			if ok && again {
				select {
				case <-time.After(retryWait(time.Since(began))):
				case <-parent.Done():
					return
				}
				r, _, ok = try(retryTimeout(timeout))
			}
			if !ok {
				return
			}
			mu.Lock()
			out[id] = r
			mu.Unlock()
			if each != nil {
				each(id, r)
			}
			// The server answered: where it leaves is looked up apart from the test (queued, never waited for).
			if h.tested != nil && r.Error == "" && r.MS > 0 {
				h.tested(id)
			}
		}()
	}
	wg.Wait()
	return out
}

// testFailure is "Timeout" for a request that ran out of time, and "Failed" with the engine's own message
// (refused, reset, a TLS error...) for anything else.
func testFailure(ctx context.Context, err error) api.TestResult {
	var ne net.Error
	msg := strings.ToLower(err.Error())
	// sing-box wraps its errors in ways that don't always unwrap, so the text is the last resort.
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout()) || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
		return api.TestResult{Error: "Timeout"}
	}
	return api.TestResult{Error: "Failed", Detail: err.Error()}
}

// isListenError reports whether err is the engine failing to listen on its proxy inbound.
func isListenError(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "address already in use") || strings.Contains(m, "proxy-in") || strings.Contains(m, "listen tcp") || strings.Contains(m, "permission denied")
}
