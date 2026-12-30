// Package supervisor runs the core engine for a desired state and answers
// the app about it. It keeps no settings, tunnels or lists on disk: the app owns
// them and sends the desired state (Apply), which the supervisor hands to the
// host (host.go), which runs the engine. It implements api.Backend except for
// what belongs to the platform (Restart): the daemon, the Network
// Extension or the VpnService wraps it and adds those.
//
// What differs by platform comes in through Config: the kill switch, the way
// sockets are bound to the physical interface, and the engine itself.
package supervisor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/ruleset"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// KillSwitch blocks traffic that would leave outside the tunnel. Implementations
// are platform firewalls (pf, WFP, nftables) or, where the OS owns it, a no-op
// that reports not armed.
type KillSwitch interface {
	// Set arms or disarms it. exclude are the networks the tun leaves out and from this machine's addresses in other VPNs: armed, it
	// lets what goes to the first or leaves from the second pass. An error stops the apply: the VPN
	// never comes up unprotected.
	Set(on, lan bool, exclude []netip.Prefix, from []netip.Addr) error
	// Restore re-arms it from what was recorded before a restart. It runs first at start. True: it is armed only for the service's own
	// replacement, whatever the setting, until the VPN is back.
	Restore() (updating bool)
	// Status is whether it is armed, and why the last change failed.
	Status() (armed bool, err string)
}

// SystemDNS points the system's resolver at the engine's tun, so lookups the system makes enter it. Optional: nil leaves the
// system's resolvers alone and the engine's DNS hijack answers what enters the tun.
type SystemDNS interface {
	// Set makes addr the system's resolver; the same address again is a no-op.
	Set(addr netip.Addr) error
	// Clear removes it. It always runs the removal, so it also cleans up what an earlier run left.
	Clear()
	// Restore removes what a crash left behind. It runs first at start.
	Restore()
}

// Network binds sockets to the physical interface, so a probe measures the
// network and not the tunnel (or loops back into it) while the engine's tun is up.
type Network interface {
	// PhysicalInterface is the index the machine reaches the internet by, outside the tun.
	PhysicalInterface() (int, error)
	// BindControl is a net.Dialer Control that binds a socket to the interface; nil binds nothing.
	BindControl(ifIndex int) func(network, address string, c syscall.RawConn) error
	// Ping sends one echo to ip, bound to the interface.
	Ping(ctx context.Context, ip netip.Addr, bound int) (time.Duration, error)
}

// Config is what a Supervisor is built from.
type Config struct {
	Version string // reported in the status; the app compares it to its own
	WorkDir string // the engine's files (rule sets); nothing the user owns
	// KillSwitch and Network are required: a missing one is a bug in the platform wiring, never "nothing to do".
	KillSwitch KillSwitch
	Network    Network
	// SystemDNS is optional (see SystemDNS).
	SystemDNS SystemDNS
	// NewEngine builds the engine. Nil is the core's.
	NewEngine func(config.Config) (Engine, error)
	// Cleanup runs once at start, after the kill switch is restored: it removes what earlier versions left behind. Optional.
	Cleanup func()
	// ThreatMark is a file written when a threat is blocked and no app is connected (see threatMark). Optional.
	ThreatMark string
}

type Supervisor struct {
	speeding sync.Mutex // held by the speed test that runs
	version  string
	host     *host
	ks       *killGuard // the platform kill switch, with the restart barrier
	net      Network
	cleanup  func()
	mark     *threatMark
	traffic  *trafficLog // what the engine carried, by time (see trafficlog.go)
	usage    *usageLog   // by program, site and server; only while the snapshot asks for it
	auto     *autoCtl    // auto select: tests the members and moves the default route (auto.go)
	tests    *testLog
	hub      *hub        // the events Watch sends (hub.go)
	exit     *exitCtl    // the address the internet sees, looked up by the service (exitcache.go)
	exits    *exitsCtl   // where each server's own traffic leaves (exits.go)
	workDir  string      // the engine's files; the CDN list refreshed from the network is kept here
	warp     *warpCheck  // whether WARP carries traffic (warpcheck.go)
	link     *linkCheck  // whether the default tunnel does, for the real VPNs (linkcheck.go)
	latency  *latencyCtl // the default tunnel's latency, measured on a schedule (latency.go)
	bootID   string      // new for every run: the app sends its snapshot when this changes

	applyMu   sync.Mutex                 // one Apply at a time
	restored  sync.Once                  // the kill switch's Restore: before the first Apply, whichever of it and Run comes first
	listsSig  string                     // fingerprint of the lists last written, so a repeated snapshot rewrites nothing
	mu        sync.Mutex                 // below
	routing   routingState               // what the last snapshot said about lists and routes, for route_test
	endpoints map[string]config.Endpoint // every tunnel's server by ID, as the last snapshot said (a TCP or ping test needs no engine)
	counts    []api.ListCount
	listWarn  []string
	appliedAt time.Time
}

// New builds a Supervisor. It starts nothing: Run does.
func New(c Config) (*Supervisor, error) {
	if c.KillSwitch == nil || c.Network == nil {
		return nil, errors.New("supervisor: KillSwitch and Network are required")
	}
	if c.WorkDir == "" {
		return nil, errors.New("supervisor: WorkDir is required")
	}
	f := c.NewEngine
	if f == nil {
		f = coreEngine
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	kg := newKillGuard(c.KillSwitch)
	inner := f
	f = func(cfg config.Config) (Engine, error) {
		e, err := inner(cfg)
		if g, ok := e.(restartGuarded); err == nil && ok {
			g.SetRestartGuard(kg.hold, kg.release)
		}
		return e, err
	}
	h := newHost(c.WorkDir, f, c.SystemDNS)
	tl := newTestLog()
	s := &Supervisor{
		version: c.Version,
		bootID:  hex.EncodeToString(b[:]),
		ks:      kg,
		net:     c.Network,
		cleanup: c.Cleanup,
		host:    h,
		auto:    newAutoCtl(loggedHost{h, tl}),
		tests:   tl,
		hub:     newHub(),
		traffic: newTrafficLog(),
		usage:   newUsageLog(filepath.Join(c.WorkDir, "usage-log.json")),
	}
	s.auto.emit = func(id string, r api.TestResult, at time.Time) {
		if s.hub.count() > 0 {
			s.hub.publish(api.Event{AutoTest: &api.AutoTestEvent{ID: id, Result: r, AtMS: at.UnixMilli()}})
		}
	}
	s.traffic.load(filepath.Join(c.WorkDir, "traffic-log.json"))
	loadCDN(c.WorkDir)
	s.workDir = c.WorkDir
	s.mark = &threatMark{path: c.ThreatMark, threats: h.threats, connected: func() bool { return s.hub.count() > 0 }}
	s.latency = newLatencyCtl(latencyMeasurer{s})
	s.warp = newWarpCheck(s)
	s.link = newLinkCheck(linkMeasurer{latencyMeasurer{s}})
	s.link.moved = s.warp.kick
	s.exit = newExitCtl(exitMeasurer{s})
	s.exits = newExitsCtl(s.lookupVia)
	s.exits.load(filepath.Join(c.WorkDir, "exits.json"))
	h.tested = s.exits.enqueue
	s.auto.cachePath = autoCachePath(c.WorkDir)
	h.dialFail = func(id string) {
		s.auto.memberFailed(id) // auto select tests it and moves
		s.latency.failed(id)    // no auto select: measured, and the person is told when it is down
		s.link.failed(id)       // a VPN: checked, and connected again when it is dead
	}
	return s, nil
}

// ---- api.Backend (the part that is the same everywhere) ----

func (a *Supervisor) Status() api.Status {
	s := api.Status{Version: a.version, APIRev: api.APIRevision, BootID: a.bootID, Lists: []api.ListCount{}, Unavailable: engineCheck()}
	running, connected, warns, herr := a.host.engineStatus()
	s.Running, s.Connected, s.Error = running, connected, herr
	s.Tunnels = a.host.tunnelStatuses()
	a.link.apply(s.Tunnels)
	if t := a.host.connectedSince(); !t.IsZero() {
		s.ConnectedSince = t.UnixMilli()
	}
	s.KillSwitch.Armed, s.KillSwitch.Error = a.ks.Status()
	s.ProxyError = a.host.proxyError()
	s.Auto = a.auto.status()
	s.Latency = a.latency.status()
	s.Warp = a.warp.status(a.host.warpWanted())
	s.Exit = a.exit.status()
	s.Exits = a.exits.snapshot()
	s.Tested = a.tests.snapshot()
	s.Threats = a.host.threats()
	a.mu.Lock()
	s.AppliedAt, s.Lists = a.appliedAt, append([]api.ListCount{}, a.counts...) // never null: the app decodes an array
	s.Warnings = append(slices.Clone(a.listWarn), warns...)
	a.mu.Unlock()
	return s
}

// Traffic is the log of what the engine carried, from `sinceBucket` on; false while recording is off.
func (a *Supervisor) Traffic(sinceBucket int64) (api.Traffic, bool) {
	if !a.host.recording() {
		return api.Traffic{}, false
	}
	a.traffic.ack(sinceBucket)
	return api.Traffic{Buckets: a.traffic.since(sinceBucket), Session: a.traffic.currentSession(a.host.connectedSince())}, true
}

// Usage is api.Backend's.
func (a *Supervisor) Usage(sinceSlot int64) ([]api.UsageEntry, bool) { return a.usage.from(sinceSlot) }

// Speeds are the per-second rates after `sinceMS`; nothing while recording is off (no tracker is attached).
func (a *Supervisor) Speeds(sinceMS int64) []api.SpeedSample {
	if !a.host.recording() {
		return nil
	}
	return a.traffic.speedsSince(sinceMS)
}

// Connections (and Blocked, and CloseConnections): see api.Backend.
func (a *Supervisor) Connections(closedSinceMS int64) ([]status.Connection, bool) {
	return a.host.connections(time.UnixMilli(closedSinceMS))
}
func (a *Supervisor) Blocked(sinceMS int64) []status.Blocked {
	return a.host.blocked(time.UnixMilli(sinceMS))
}
func (a *Supervisor) CloseConnections(ids []string) { a.host.closeConnections(ids) }

func (a *Supervisor) Logs() []api.LogLine { return a.host.logLines() }

// Run keeps the supervisor up until ctx ends. It has nothing to apply at start:
// the app sends the snapshot once it sees a new boot ID. The order is fixed:
// the kill switch is restored first (after a reboot the network stays closed
// until the app sends its snapshot), then the platform's cleanup, then the rule
// sets of an earlier run go.
func (a *Supervisor) Run(ctx context.Context) error {
	defer a.host.close() // the engine's tun goes away with the supervisor
	go a.recordTraffic(ctx)
	go a.watch(ctx)
	a.exits.start(ctx)
	go cdnLoop(ctx, a.workDir)
	go a.auto.run(ctx)
	go a.latency.loop(ctx)
	go a.warp.loop(ctx)
	go a.link.loop(ctx)
	go a.exit.loop(ctx)
	go a.mark.loop(ctx)
	a.restored.Do(a.ks.Restore)
	if a.host.sysDNS != nil {
		a.host.sysDNS.Restore()
	}
	if a.cleanup != nil {
		a.cleanup()
	}
	// Rule sets from an earlier run: the next Apply writes the ones it needs.
	if err := os.RemoveAll(ruleset.Dir(a.host.workDir)); err != nil {
		log.Printf("rulesets: %v", err)
	}
	<-ctx.Done()
	return nil
}

// RunLatency asks for a measurement of the default tunnel now.
func (a *Supervisor) RunLatency() { a.latency.request() }
