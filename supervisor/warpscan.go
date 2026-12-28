package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
	"github.com/split-route/core/warp"
)

const (
	scanTimeout     = 5 * time.Second
	scanParallelism = 6
)

// warpScan is a search that runs. An engine of its own does it: the main one waits for its end before it starts, since a WARP account holds
// one connection at a time and Android watches the network for one engine only.
type warpScan struct {
	stop context.CancelFunc
	done chan struct{}
}

// endScanLocked ends a search and waits until its engine is gone. The search never takes h.mu before that.
func (h *host) endScanLocked() {
	if h.scan != nil {
		h.scan.stop()
		<-h.scan.done
		h.scan = nil
	}
}

// WarpScan tries the places WARP answers at, each with a request through it, and tells emit of every one as it is known. Only while the VPN
// is off; turning it on ends the search.
func (a *Supervisor) WarpScan(ctx context.Context, keys []byte, serverName string, emit func(api.WarpPlace)) error {
	all := warp.Candidates(keys)
	if len(all) == 0 {
		return errors.New("WARP has no account on this device")
	}
	h := a.host
	return h.runScan(ctx, func() error {
		if h.vpnOn {
			return errors.New("turn the VPN off first")
		}
		return nil
	}, func(ctx context.Context, cfg config.Config) error {
		return h.scanWarp(ctx, cfg, all, warp.Settings{ServerName: serverName}, keys, emit)
	})
}

// runScan runs one search at a time, with the config its engine starts from. allowed, called with h.mu held, may refuse it.
func (h *host) runScan(ctx context.Context, allowed func() error, run func(context.Context, config.Config) error) error {
	h.mu.Lock()
	var no error
	switch {
	case h.closed:
		no = errors.New("the service is stopping")
	case h.scan != nil:
		no = errors.New("a search is already running")
	default:
		no = allowed()
	}
	if no != nil {
		h.mu.Unlock()
		return no
	}
	if !h.vpnOn {
		h.discardLocked() // one that is on its way out
	}
	ctx, stop := context.WithCancel(ctx)
	s := &warpScan{stop: stop, done: make(chan struct{})}
	h.scan = s
	cfg := config.Config{WorkDir: h.workDir + "-scan", Inbound: config.Inbound{Mode: "none"}, Log: config.Log{Level: "error"},
		TLSFragment: h.tlsFrag, TLSRecordFragment: h.tlsRecord}
	h.mu.Unlock()
	err := run(ctx, cfg)
	stopped := ctx.Err() != nil
	stop()
	close(s.done)
	h.mu.Lock()
	if h.scan == s {
		h.scan = nil
	}
	h.mu.Unlock()
	if err == nil && stopped {
		return errors.New("the search was stopped")
	}
	return err
}

func (h *host) scanWarp(ctx context.Context, cfg config.Config, all []warp.Candidate, set warp.Settings, keys []byte, emit func(api.WarpPlace)) error {
	for i, c := range all {
		set.Protocol, set.Server, set.Port = c.Protocol, c.Server, c.Port
		w, err := set.Config(keys)
		if err != nil {
			return err
		}
		id := fmt.Sprintf("c%d", i)
		cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: id, Name: id, Protocol: w.Protocol, Options: w.Options})
	}
	done := 0
	return h.tryEach(ctx, cfg, len(all), func(i int) string { return cfg.Tunnels[i].ID }, func(i int, r api.TestResult) {
		done++
		emit(api.WarpPlace{Done: done, Total: len(all), Protocol: all[i].Protocol, Server: all[i].Server, Port: all[i].Port, MS: r.MS})
	})
}

// startScratch starts an engine beside the host's own. Its work directory is the caller's to remove.
func (h *host) startScratch(cfg config.Config) (Engine, error) {
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return nil, err
	}
	eng, err := h.newEngine(cfg)
	if err != nil {
		return nil, err
	}
	if err := eng.Start(); err != nil {
		eng.Close()
		return nil, err
	}
	return eng, nil
}

// tryEach starts an engine with cfg, sends a request through each of its n tunnels named by id, a few at a time, and hands emit each result,
// one at a time.
func (h *host) tryEach(ctx context.Context, cfg config.Config, n int, id func(int) string, emit func(int, api.TestResult)) error {
	defer os.RemoveAll(cfg.WorkDir)
	eng, err := h.startScratch(cfg)
	if err != nil {
		return err
	}
	defer eng.Close()
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, scanParallelism)
	for i := range n {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			tctx, cancel := context.WithTimeout(ctx, scanTimeout)
			defer cancel()
			got := make(chan api.TestResult, 1)
			go func() { // a dial that ignores its deadline must not hold up the search, or the VPN that waits for its end
				d, err := eng.Test(tctx, id(i), testURLOpenVPN)
				if err != nil {
					got <- testFailure(tctx, err)
					return
				}
				got <- api.TestResult{MS: int(d.Milliseconds())}
			}()
			var r api.TestResult
			select {
			case r = <-got:
			case <-tctx.Done():
				r = api.TestResult{Error: "Timeout"}
			}
			if ctx.Err() != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			emit(i, r)
		}()
	}
	wg.Wait()
	return nil
}

// CheckNetwork is what works without the VPN, asked around it: a network, a connection to the internet, looking up a name, and what the
// network does to a web page.
func (a *Supervisor) CheckNetwork(ctx context.Context) (n api.NetworkCheck) {
	bound, err := a.net.PhysicalInterface()
	if n.Network = err == nil; !n.Network {
		return n
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); n.Internet = latencyMeasurer{a}.online("") }()
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(ctx, 2*scanTimeout)
		defer cancel()
		n.Portal, n.ClockOff = askPages(ctx, &http.Client{
			Transport:     &http.Transport{DisableKeepAlives: true, DialContext: a.directDial(bound)},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // a sign-in page is mostly behind one
		}, knownPages)
	}()
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(ctx, 2*scanTimeout)
		defer cancel()
		_, err := resolveServer(ctx, a.net, "www.cloudflare.com", bound)
		n.DNS = err == nil
	}()
	wg.Wait()
	return n
}

// knownPages are plain pages whose answer is known: a network that wants a sign-in first answers in their place.
var knownPages = []knownPage{
	{"http://captive.apple.com/hotspot-detect.html", http.StatusOK, "Success"},
	{"http://connectivitycheck.gstatic.com/generate_204", http.StatusNoContent, ""},
}

type knownPage struct {
	url  string
	code int
	has  string
}

// askPages asks every page. portal is that all of them were answered, and none as it should be: one alone may be a filter. off is how far the
// clock is ahead by the right answer nearest to it, 0 when there is none: an answer out of a cache is older than now, by its Age or by more.
func askPages(ctx context.Context, client *http.Client, pages []knownPage) (portal bool, off time.Duration) {
	wrong, timed := 0, false
	for _, p := range pages {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
		if err != nil {
			return false, off
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if resp.StatusCode != p.code || !strings.Contains(string(body), p.has) {
			wrong++
			continue
		}
		if at, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			age, _ := strconv.Atoi(resp.Header.Get("Age")) // 0 without one
			if d := time.Since(at.Add(time.Duration(age) * time.Second)); !timed || d.Abs() < off.Abs() {
				off, timed = d, true
			}
		}
	}
	return wrong > 0 && wrong == len(pages), off
}
