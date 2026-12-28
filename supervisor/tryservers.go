package supervisor

import (
	"context"
	"errors"
	"slices"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// TryServers sends a request through each server of s that ids names, with an engine of its own beside the running one.
func (a *Supervisor) TryServers(ctx context.Context, s api.Snapshot, ids []string, emit func(string, api.TestResult)) error {
	h := a.host
	return h.runScan(ctx, func() error {
		if h.vpnOn && !besideRuns {
			return errors.New("turn the VPN off first")
		}
		if h.warp != nil && !h.warp.After {
			return errors.New("with WARP before the servers, trying them would show them the address it hides")
		}
		return nil
	}, func(ctx context.Context, cfg config.Config) error {
		cfg.TLSFingerprint, cfg.TLSFragment, cfg.TLSRecordFragment = s.TLSFingerprint, s.TLSFragment, s.TLSRecordFragment
		byID := make(map[string]api.TunnelSpec, len(s.Tunnels))
		for _, t := range s.Tunnels {
			byID[t.ID] = t
		}
		bad := map[string]api.TestResult{}
		with := func(ids []string) (config.Config, []string) {
			c := cfg
			var try []string
			in := map[string]bool{}
			for _, id := range ids {
				hops, no := chainOf(byID, id)
				if no.Error != "" {
					bad[id] = no
					continue
				}
				for _, t := range hops {
					if !in[t.ID] {
						in[t.ID] = true
						c.Tunnels = append(c.Tunnels, t)
					}
				}
				try = append(try, id)
			}
			return c, try
		}
		// One server the engine refuses keeps it from starting, and its error may not name it: the ones that start are found by halves.
		var starting func(ids []string) []string
		starting = func(ids []string) []string {
			if len(ids) == 0 || ctx.Err() != nil {
				return nil
			}
			c, _ := with(ids)
			eng, err := h.startScratch(c)
			if err == nil {
				eng.Close()
				return ids
			}
			if len(ids) == 1 {
				bad[ids[0]] = api.TestResult{Error: "Failed", Detail: err.Error()}
				return nil
			}
			half := len(ids) / 2
			return slices.Concat(starting(ids[:half]), starting(ids[half:]))
		}
		c, try := with(ids)
		test := func() error {
			if len(try) == 0 {
				return nil
			}
			return h.tryEach(ctx, c, len(try), func(i int) string { return try[i] }, func(i int, r api.TestResult) { emit(try[i], r) })
		}
		if err := test(); err != nil { // it did not start: nothing was tried yet
			c, try = with(starting(try))
			if err := test(); err != nil {
				return err
			}
		}
		for _, id := range ids {
			if r, ok := bad[id]; ok && ctx.Err() == nil {
				emit(id, r)
			}
		}
		return nil
	})
}

// chainOf is a server and the ones it goes through, for the engine, or why it can't be tried.
func chainOf(byID map[string]api.TunnelSpec, id string) ([]config.Tunnel, api.TestResult) {
	var out []config.Tunnel
	for cur := id; cur != ""; {
		t, ok := byID[cur]
		if !ok || len(out) > config.MaxChainHops {
			return nil, api.TestResult{Error: "Not loaded"}
		}
		if config.HasSession(t.Protocol) || t.Warp {
			return nil, api.TestResult{Error: "Not loaded", Detail: "a server that signs in is not tried"}
		}
		opts, err := options(t)
		if err != nil {
			return nil, api.TestResult{Error: "Failed", Detail: err.Error()}
		}
		out = append(out, config.Tunnel{ID: t.ID, Name: t.Name, Protocol: t.Protocol, Options: opts, Via: t.Via})
		cur = t.Via
	}
	return out, api.TestResult{}
}
