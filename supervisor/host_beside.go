package supervisor

// Testing a login session (OpenVPN, OpenConnect, SSTP, IKEv2) that the engine doesn't run. Loading it would restart the engine, and end
// every connection twice: a small engine of its own is started beside the running one instead, only for the test.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

const besidePoll = 50 * time.Millisecond

// besideRuns is whether a second engine can run beside the first: the phones watch the network, and protect sockets, for one only.
var besideRuns = runtime.GOOS != "android" && runtime.GOOS != "ios"

// besidePlan is what a test beside the engine needs: the engine's config, and what the sign-in was, to know a refused one again.
type besidePlan struct {
	cfg config.Config
	sig string
}

// setSpecs keeps what the snapshot says of every tunnel, with its sign-in, for tests beside the engine. nil (the VPN is off) drops it.
func (h *host) setSpecs(ts []api.TunnelSpec) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ts == nil {
		h.specs = nil
		return
	}
	h.specs = make(map[string]api.TunnelSpec, len(ts))
	for _, t := range ts {
		h.specs[t.ID] = t
	}
	for id, r := range h.refused { // another sign-in, or none any more
		if t, ok := h.specs[id]; !ok || fingerprint(t) != r.sig {
			delete(h.refused, id)
		}
	}
}

// besideLocked is the plan to test tunnel id beside the engine, or why it can't be.
func (h *host) besideLocked(id string) (*besidePlan, api.TestResult) {
	no := func(why string) (*besidePlan, api.TestResult) {
		return nil, api.TestResult{Error: "Not loaded", Detail: why}
	}
	t, ok := h.specs[id]
	if v := h.views[id]; v != nil && v.state == api.Failed {
		return nil, api.TestResult{Error: "Failed", Detail: v.err} // stays out until the user acts, for a test too
	}
	switch {
	case !ok || !config.HasSession(t.Protocol):
		return no("")
	case lacksCredentials(t):
		return no("it has no sign-in yet")
	case !besideRuns:
		return no("this system tests such a server only while it is in use")
	case h.warp != nil && !h.warp.After:
		// WARP holds one connection at a time, and without it the server would see the address WARP hides.
		return no("with WARP before the servers it is tested only while it is in use")
	}
	sig := fingerprint(t)
	if r, ok := h.refused[id]; ok && r.sig == sig {
		return nil, api.TestResult{Error: "Failed", Detail: r.why}
	}
	cfg := config.Config{WorkDir: h.workDir + "-test-" + id, Default: id, Inbound: config.Inbound{Mode: "none"}, Log: config.Log{Level: "error"},
		TLSFingerprint: h.tlsPrint, TLSFragment: h.tlsFrag, TLSRecordFragment: h.tlsRecord}
	for cur, hops := t, 0; ; hops++ {
		opts, err := options(cur)
		if err != nil {
			return nil, api.TestResult{Error: "Failed", Detail: err.Error()}
		}
		// The test asks an address, so nothing needs the server's own DNS.
		cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: cur.ID, Name: cur.Name, Protocol: cur.Protocol, Options: opts, Via: cur.Via, NoServerDNS: true})
		if cur.Via == "" {
			return &besidePlan{cfg, sig}, api.TestResult{}
		}
		next, ok := h.specs[cur.Via]
		if !ok || hops >= config.MaxChainHops {
			return no("the server it goes through is not there")
		}
		cur = next
	}
}

// testBeside signs in to tunnel id with an engine of its own, measures one request through it, and signs out. The sign-in has twice limit,
// and is not part of what is measured.
func (h *host) testBeside(parent context.Context, id, link string, p *besidePlan, limit time.Duration) (api.TestResult, bool) {
	ctx, cancel := context.WithTimeout(parent, 3*limit)
	defer cancel()
	ms, err := h.runBeside(ctx, id, link, p, limit)
	if parent.Err() != nil {
		return api.TestResult{}, false
	}
	if err != nil {
		return testFailure(ctx, err), true
	}
	return api.TestResult{MS: ms}, true
}

func (h *host) runBeside(ctx context.Context, id, link string, p *besidePlan, limit time.Duration) (int, error) {
	if err := os.MkdirAll(p.cfg.WorkDir, 0o700); err != nil {
		return 0, err
	}
	defer os.RemoveAll(p.cfg.WorkDir)
	eng, err := h.newEngine(p.cfg)
	if err != nil {
		return 0, err
	}
	defer eng.Close()
	if err := eng.Start(); err != nil {
		return 0, err
	}
	if err := h.signedIn(ctx, eng, id, p.sig, 2*limit); err != nil {
		return 0, err
	}
	type answer struct {
		d   time.Duration
		err error
	}
	tctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	got := make(chan answer, 1)
	go func() { // a dial that ignores its deadline must not hold the test
		d, err := eng.Test(tctx, id, link)
		got <- answer{d, err}
	}()
	select {
	case a := <-got:
		return int(a.d.Milliseconds()), a.err
	case <-tctx.Done():
		return 0, tctx.Err()
	}
}

// signedIn waits until id is connected. A sign-in the server refused is remembered: the same one is not sent again by the next test, as
// that locks accounts. A new sign-in, or a retry the user asked for, forgets it.
func (h *host) signedIn(ctx context.Context, eng Engine, id, sig string, limit time.Duration) error {
	late := time.After(limit)
	tick := time.NewTicker(besidePoll)
	defer tick.Stop()
	last := ""
	for {
		for _, ts := range eng.Status().Tunnels {
			if ts.ID != id {
				continue
			}
			why := ""
			switch ts.State {
			case status.StateConnected, status.StateReady:
				return nil
			case status.StateNeedsAuth:
				why = "it asks for more than the saved sign-in: connect to it to answer"
			case status.StateFailed:
				why = ts.Error
				if why == "" {
					why = "the connection was refused"
				}
			default:
				last = ts.Error
			}
			if why != "" {
				h.mu.Lock()
				if h.refused == nil {
					h.refused = map[string]refusal{}
				}
				h.refused[id] = refusal{sig, why}
				h.mu.Unlock()
				return errors.New(why)
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return ctx.Err()
		case <-late:
			if last != "" {
				return fmt.Errorf("could not connect: %s", last)
			}
			return context.DeadlineExceeded
		}
	}
}

// refusal is a sign-in (by its tunnel's fingerprint) that a test found refused, and why.
type refusal struct{ sig, why string }
