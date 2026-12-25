package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	h.mu.Lock()
	switch {
	case h.closed:
		h.mu.Unlock()
		return errors.New("the service is stopping")
	case h.vpnOn:
		h.mu.Unlock()
		return errors.New("turn the VPN off first")
	case h.scan != nil:
		h.mu.Unlock()
		return errors.New("a search is already running")
	}
	h.discardLocked() // one that is on its way out
	ctx, stop := context.WithCancel(ctx)
	s := &warpScan{stop: stop, done: make(chan struct{})}
	h.scan = s
	cfg := config.Config{WorkDir: h.workDir + "-scan", Inbound: config.Inbound{Mode: "none"}, Log: config.Log{Level: "error"},
		TLSFragment: h.tlsFrag, TLSRecordFragment: h.tlsRecord}
	h.mu.Unlock()
	err := h.scanWarp(ctx, cfg, all, warp.Settings{ServerName: serverName}, keys, emit)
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
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(cfg.WorkDir)
	eng, err := h.newEngine(cfg)
	if err != nil {
		return err
	}
	defer eng.Close()
	if err := eng.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	sem := make(chan struct{}, scanParallelism)
	for i, c := range all {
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
			took := make(chan time.Duration, 1)
			go func() { // a dial that ignores its deadline must not hold up the search, or the VPN that waits for its end
				d, err := eng.Test(tctx, cfg.Tunnels[i].ID, testURLOpenVPN)
				if err != nil {
					d = 0
				}
				took <- d
			}()
			var d time.Duration
			select {
			case d = <-took:
			case <-tctx.Done():
			}
			if ctx.Err() != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			done++
			emit(api.WarpPlace{Done: done, Total: len(all), Protocol: c.Protocol, Server: c.Server, Port: c.Port, MS: int(d.Milliseconds())})
		}()
	}
	wg.Wait()
	return nil
}

// CheckNetwork is what works without the VPN, asked around it: a network, a connection to the internet, and looking up a name.
func (a *Supervisor) CheckNetwork(ctx context.Context) (n api.NetworkCheck) {
	bound, err := a.net.PhysicalInterface()
	if n.Network = err == nil; !n.Network {
		return n
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); n.Internet = latencyMeasurer{a}.online("") }()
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
