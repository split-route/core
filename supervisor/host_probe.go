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
// (its endpoint dials like an outbound). A tunnel that isn't loaded says so: an OpenVPN
// tunnel no list names is never started just to be tested, it would open a session.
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
	h.mu.Unlock()
	out := make(map[string]api.TestResult, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, testParallelism)
	for _, id := range ids {
		link, ok := loaded[id]
		if eng == nil || !ok {
			why := "Not loaded"
			if eng == nil {
				why = "The VPN is off"
			}
			mu.Lock()
			out[id] = api.TestResult{Error: why}
			mu.Unlock()
			if each != nil {
				each(id, out[id])
			}
			continue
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
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			// An engine whose dial ignores its deadline (a native library may) must not hold the run for good: after the
			// longest a first try and its wait can take, the second try's timeout and two seconds, the test counts as failed and the
			// run goes on (the stray call ends when the engine lets go).
			type answer struct {
				d    time.Duration
				err  error
				used context.Context // the context of the try that gave the answer: a failure is called a timeout by its own deadline
				done func()          // ends that context, once the answer is read
			}
			got := make(chan answer, 1)
			go func() {
				began := time.Now()
				used, done := ctx, func() {}
				d, err := eng.Test(ctx, id, link)
				// One more try for any failure: a reset on the way (a CDN edge refusing a burst, a middlebox), a slow or lost first
				// handshake, a refused upgrade that the next one is not. Each try has its deadline, and the second starts 3 to 6 seconds
				// after the first did, or up to 3 after a timeout (retryWait), so a short bad moment can pass. What can't
				// change on a second try is not repeated: a refused sign-in (retrying bad credentials locks accounts), a tunnel that is
				// not loaded, an engine that is not running.
				if err != nil && parent.Err() == nil && retryable(err) {
					if wait := retryWait(time.Since(began)); wait > 0 {
						select {
						case <-time.After(wait):
						case <-parent.Done():
						}
					}
					if parent.Err() == nil {
						ctx2, cancel2 := context.WithTimeout(parent, timeout)
						used, done = ctx2, cancel2
						d, err = eng.Test(ctx2, id, link)
					}
				}
				got <- answer{d, err, used, done}
			}()
			var d time.Duration
			var err error
			used := ctx
			select {
			case r := <-got:
				d, err, used = r.d, r.err, r.used
				defer r.done()
			case <-time.After(max(timeout, testRetryGap) + testRetryJitter + timeout + 2*time.Second):
				err = context.DeadlineExceeded
			case <-parent.Done():
				return
			}
			if parent.Err() != nil {
				return
			}
			r := api.TestResult{MS: int(d.Milliseconds())}
			if err != nil {
				r = testFailure(used, err)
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
