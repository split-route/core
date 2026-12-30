package supervisor

// Building the engine's configuration from what is wanted and (re)starting the engine with it, a moment after the last change.

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/supervisor/api"
)

func (h *host) scheduleLocked() {
	if h.closed {
		return
	}
	if h.timer != nil {
		h.timer.Stop()
	}
	h.timer = time.AfterFunc(h.settle, h.applyNow)
}

// applyNow applies the wanted tunnels and lists to the engine.
func (h *host) applyNow() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.applyLocked()
}

// badTunnelRE finds the tunnel an engine error names: its tag, or its ShadowTLS outbound's ("stls/t-<id>", which no tunnel ID
// can be), which is the same tunnel's.
var badTunnelRE = regexp.MustCompile(`\[(?:stls/)?t-([a-z0-9_-]+)\]`)

// blockedLocked is the wanted tunnels that can't be given to the engine now, by ID, with the name of the hop they wait for: the
// ones that go through a server that is not wanted (it failed, or isn't loaded yet), and, repeated, the ones that go through those.
// The engine would refuse the whole config for a missing hop, and a server must never fall back to connecting directly. Nothing
// here is remembered: it is worked out again on every apply, so a server whose hop comes back (retried, edited, applied a moment
// later) is let in again without anyone asking.
func (h *host) blockedLocked() map[string]string {
	blocked := map[string]string{}
	for changed := true; changed; {
		changed = false
		for _, w := range h.wanted {
			if _, done := blocked[w.id]; done || w.via == "" {
				continue
			}
			_, hopBlocked := blocked[w.via]
			if h.wantedIndex(w.via) < 0 || hopBlocked {
				name := w.viaName
				if name == "" {
					name = w.via
				}
				blocked[w.id] = name
				changed = true
			}
		}
	}
	return blocked
}

// markWaitingLocked shows the blocked tunnels as waiting for their hop, and lets back in (as connecting) the ones that were waiting
// and no longer are.
func (h *host) markWaitingLocked(blocked map[string]string) {
	for _, w := range h.wanted {
		v := h.viewLocked(w.id)
		if hop, ok := blocked[w.id]; ok {
			*v = view{state: api.Failed, err: fmt.Sprintf("waiting for %s, which it goes through, to be available", hop), waiting: true}
		} else if v.waiting {
			*v = view{state: api.Connecting}
		}
	}
}

func (h *host) applyLocked() {
	if h.stopFirst {
		h.stopLocked()
		h.stopFirst = false
	}
	// Each failed pass drops one tunnel, or once the proxy beside the tun, so this ends.
	for attempt := 0; attempt <= len(h.wanted)+2; attempt++ {
		blocked := h.blockedLocked()
		h.markWaitingLocked(blocked)
		if _, selectedBlocked := blocked[h.selected]; !h.vpnOn || len(h.wanted) == 0 || h.wantedIndex(h.selected) < 0 || selectedBlocked {
			h.stopLocked()
			h.err = ""
			return
		}
		err := h.runLocked(h.buildLocked())
		if err == nil {
			h.err = ""
			h.syncSystemDNSLocked()
			return
		}
		bad := ""
		if m := badTunnelRE.FindStringSubmatch(err.Error()); m != nil && h.wantedIndex(m[1]) >= 0 {
			bad = m[1]
		}
		// A failed (re)start leaves the engine stopped. One that turned the config down first still runs with the old one, and goes on
		// while the server at fault is left out.
		var rejected *core.RejectedError
		if bad == "" || !errors.As(err, &rejected) {
			h.discardLocked()
		}
		if bad != "" {
			h.failLocked(bad, err.Error())
			continue
		}
		if in := h.inboundLocked(); in.Mode == "tun" && in.Port != 0 && strings.Contains(err.Error(), "proxy-in") {
			h.proxyErr = err.Error() // the VPN matters more than sharing it: go on with the tun alone
			continue
		}
		if h.warp != nil {
			// No server is named, so it may be WARP's fault: nothing runs (going on without it would show what it hides), and the servers
			// stay for when its settings change, or it is switched off.
			h.err = err.Error()
			return
		}
		if in := h.inboundLocked(); in.Mode == "proxy" && isListenError(err) {
			// The proxy could not listen (a port taken): that is the proxy's, not any server's. The servers stay, so changing the port
			// brings them back without retrying each of them.
			h.err = err.Error()
			return
		}
		for _, w := range slices.Clone(h.wanted) {
			h.failLocked(w.id, err.Error())
		}
		h.err = err.Error()
		return
	}
}

func (h *host) runLocked(cfg config.Config) error {
	if h.eng == nil {
		h.endScanLocked()
		e, err := h.newEngine(cfg)
		if err != nil {
			return err
		}
		if p, ok := e.(interface{ OnDialFail(func(string)) }); ok && h.dialFail != nil {
			p.OnDialFail(h.dialFail)
		}
		if err := e.Start(); err != nil {
			e.Close()
			return err
		}
		h.eng = e
		go h.pump(e)
		return nil
	}
	_, err := h.eng.Reload(cfg)
	return err
}

// failLocked marks a tunnel failed and drops it, with its credentials, from the wanted set.
func (h *host) failLocked(id, msg string) {
	if i := h.wantedIndex(id); i >= 0 {
		h.wanted[i].options = nil
		h.wanted = slices.Delete(h.wanted, i, i+1)
	}
	*h.viewLocked(id) = view{state: api.Failed, err: msg}
}

func (h *host) discardLocked() {
	if h.sysDNS != nil {
		h.sysDNS.Clear() // before the tun goes away: nothing may ask an address nothing answers
	}
	if h.eng != nil {
		h.eng.Close()
		h.eng = nil
	}
}

func (h *host) stopLocked() {
	h.discardLocked()
	for id, v := range h.views {
		if (v.state != api.Failed && v.state != api.NeedsAuth) || v.waiting {
			*h.views[id] = view{state: api.Disconnected}
		}
	}
}

func (h *host) buildLocked() config.Config {
	inbound := h.inboundLocked()
	if inbound.Mode == "" || inbound.Mode == "tun" { // the stack and the MTU are the tun's
		inbound.Stack, inbound.MTU = h.tunStack, h.tunMTU
	}
	cfg := config.Config{WorkDir: h.workDir, Default: h.selected, BlockQUIC: h.blockQUIC, BlockSTUN: h.blockSTUN, BlockDNSBypass: h.blockDNS, BlockIPv6: h.blockIPv6, ExcludeApps: h.exclude, TunExclude: h.tunExcl, Ordered: h.ordered, Stats: h.stats, TLSFingerprint: h.tlsPrint, TLSFragment: h.tlsFrag, TLSRecordFragment: h.tlsRecord, Inbound: inbound,
		DNS: h.dns, UDPNAT: h.udpNAT, Warp: h.warp, Log: config.Log{Level: "warn"}} // of what is written to the log file: "info" has a line for every connection, with where it went
	byName := map[string]string{}
	blocked := h.blockedLocked()
	for _, w := range h.wanted {
		if _, held := blocked[w.id]; held {
			continue // waits for its hop; lists and the default route that name it are blocked below, like any tunnel that isn't connected
		}
		cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: w.id, Name: w.name, Protocol: w.protocol, Options: w.options, Via: w.via, NoServerDNS: w.noServerDNS, Bypass: w.bypass})
		byName[strings.ToLower(w.name)] = w.id
	}
	if p := h.pool; p != nil {
		// Only the members the engine is loading; with none left the default tunnel carries everything.
		var members []string
		for _, id := range p.Members {
			if h.wantedIndex(id) >= 0 {
				if _, held := blocked[id]; held {
					continue
				}
				members = append(members, id)
			}
		}
		if len(members) > 0 {
			cfg.Pool = &config.Pool{Strategy: p.Strategy, Members: members, TTLSec: p.TTLSec}
		}
	}
	h.warns = nil
	cfg.Final = config.Final{Action: h.final.Action}
	if h.final.Action == rules.Tunnel && h.final.Tunnel != "" {
		if id, ok := byName[strings.ToLower(h.final.Tunnel)]; ok {
			cfg.Final.Tunnel = id
		} else {
			// Like a list: a tunnel that isn't connected never hands its traffic to another path.
			cfg.Final = config.Final{Action: rules.Block}
			h.warns = append(h.warns, fmt.Sprintf("default route: the tunnel %q isn't connected, so that traffic is blocked", h.final.Tunnel))
		}
	}
	for _, l := range h.lists {
		cl := config.List{ID: l.ID, Name: l.Name, Action: l.Action, IPs: l.IPs, Binary: l.Binary, Match: l.Match}
		if l.Action == rules.Tunnel && l.Tunnel != "" {
			if id, ok := byName[strings.ToLower(l.Tunnel)]; ok {
				cl.Tunnel = id
			} else {
				// The list asked for a tunnel that isn't connected: block it, never use another path.
				cl.Action = rules.Block
				h.warns = append(h.warns, fmt.Sprintf("%s: the tunnel %q isn't connected, so this list's traffic is blocked", l.Name, l.Tunnel))
			}
		}
		cfg.Lists = append(cfg.Lists, cl)
	}
	return cfg
}

// secretInLog finds what sing's proxy servers put in the error of a failed login: the attempted password, or the raw
// Proxy-Authorization header. A client that has the right password and a wrong user name would show the real one in the log, which
// the control API returns.
var secretInLog = regexp.MustCompile(`(?i)(password=|Proxy-Authorization=|tskey-).*`)

// redactLog hides the credentials in an engine log line.
func redactLog(s string) string { return secretInLog.ReplaceAllString(s, "${1}[hidden]") }
