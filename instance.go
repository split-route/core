package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
	"github.com/split-route/core/ruleset"
	"github.com/split-route/core/status"
)

const eventBuffer = 256

// Instance runs one sing-box instance for a Config. Methods are safe for
// concurrent use.
//
// Two locks. life serializes the lifecycle: Start, Stop, Reload and Close each
// hold it from start to finish, so two callers can never run two instances (two
// tun devices). mu guards what apps read while that happens (status, the tunnels'
// endpoints) and is never held across a wait.
type Instance struct {
	life                    sync.Mutex
	cfg                     config.Config
	platform                adapter.PlatformInterface // nil: the engine opens the tun and binds sockets itself
	built                   []byte                    // the sing-box config the running instance was built from
	inst                    *box.Box
	stats                   *statsTracker           // counts what this instance carries (see Stats)
	end                     context.CancelFunc      // ends the context inst runs in; see closeEngine
	guardHold, guardRelease func()                  // see SetRestartGuard
	dnsRouter               adapter.DNSRouter       // to drop its cache when the resolver changes
	pool                    *poolState              // the pool outbound's settings (pool_outbound.go); nil while stopped
	asked                   map[string]bool         // the tunnels that asked for more than a sign-in (a one-time code)
	dialFail                func(id string)         // told when a connection fails through a pool member; kept across restarts
	dns                     *dnsSettings            // the resolver the tunnels use, swapped live (see dns_live.go); nil while stopped
	modes                   *clashmode.Manager      // the run-time mode (Config.Mode); nil while stopped
	flows                   *trafficcontrol.Manager // the connections open, so a change of the final route can end them
	conns                   *connections            // reads flows for Connections; nil while stopped
	blocked                 *blocked                // what rules refused (see Blocked); kept across restarts
	cancel                  context.CancelFunc
	wg                      sync.WaitGroup // the watchers

	mu      sync.Mutex
	running bool
	def     string   // the selected (default) tunnel's ID
	ids     []string // tunnel IDs in config order
	status  map[string]*status.TunnelStatus
	vpn     map[string]session

	evMu   sync.RWMutex
	events chan status.Event
	closed bool
}

// defaultID is the tunnel that carries traffic no list names: Config.Default, or the first tunnel.
func defaultID(c config.Config) string {
	return c.DefaultID()
}

func tunnelIDs(c config.Config) []string {
	ids := make([]string, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		ids = append(ids, t.ID)
	}
	return ids
}

// Option changes how an Instance is built.
type Option func(*Instance)

// WithPlatform gives the engine the system's own way to open the tunnel, protect its sockets and watch the network, where the
// engine can't do those itself (Android's VpnService hands over the tun file descriptor). Without it the engine does them itself.
func WithPlatform(p adapter.PlatformInterface) Option { return func(e *Instance) { e.platform = p } }

// New validates cfg and returns an engine that has started nothing.
func New(cfg config.Config, opts ...Option) (*Instance, error) {
	if _, err := config.Build(cfg); err != nil {
		return nil, err
	}
	e := &Instance{cfg: cfg, ids: tunnelIDs(cfg), def: defaultID(cfg), events: make(chan status.Event, eventBuffer), status: map[string]*status.TunnelStatus{}, blocked: newBlocked()}
	for _, o := range opts {
		o(e)
	}
	return e, nil
}

// Events delivers state changes and log lines until Close.
func (e *Instance) Events() <-chan status.Event { return e.events }

// emit never blocks and never sends on a closed channel.
func (e *Instance) emit(ev status.Event) {
	ev.Time = time.Now()
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	if e.closed {
		return
	}
	select {
	case e.events <- ev:
	default:
	}
}

// logWriter hands sing-box's log lines to the events channel. sing-box calls it with every line there is, whatever the config's level:
// the debug ones (a dozen for a connection) are dropped here. Lines only get the first half of the channel, so a burst of them can't
// push out a tunnel's change of state.
type logWriter struct{ e *Instance }

func (w logWriter) WriteMessage(level log.Level, message string) {
	if level > log.LevelInfo || len(w.e.events) > cap(w.e.events)/2 {
		return
	}
	w.e.emit(status.Event{Kind: status.EventLog, Level: log.FormatLevel(level), Message: message})
}

// Start builds the sing-box config, starts the instance and begins watching
// the tunnels. The rule-set files of lists that have none yet are created
// empty, so an app can start before it has downloaded anything.
func (e *Instance) Start() error {
	e.life.Lock()
	defer e.life.Unlock()
	err := e.start()
	if err == nil && e.guardRelease != nil {
		e.guardRelease() // a restart that failed earlier left the barrier up; this engine is running
	}
	return err
}

// SetRestartGuard registers what to do around a restart: hold before the engine stops (so nothing can leave outside the tunnel while
// it is down) and release once the new one is running. A restart that fails does not release: the guard stays up, and traffic stays
// blocked instead of going out. Release also runs when an engine first starts, which ends a hold a failed restart left. Both are
// optional and must not call back into the engine.
func (e *Instance) SetRestartGuard(hold, release func()) {
	e.life.Lock()
	defer e.life.Unlock()
	e.guardHold, e.guardRelease = hold, release
}

// outboundIndexRE is how sing-box names what it could not read ("outbounds[2].tls...") or create ("initialize outbound[2]").
var outboundIndexRE = regexp.MustCompile(`\b(outbound|endpoint)s?\[(\d+)\]`)

// nameOutbound puts the tag in the place of the index in an error about an outbound or endpoint of built, so that the host can tell which
// server it is (see the supervisor's badTunnelRE) and run the others.
func nameOutbound(err error, built []byte) error {
	msg := err.Error()
	m := outboundIndexRE.FindStringSubmatchIndex(msg)
	if m == nil {
		return err
	}
	type tagged struct {
		Tag string `json:"tag"`
	}
	var c struct {
		Outbounds []tagged `json:"outbounds"`
		Endpoints []tagged `json:"endpoints"`
	}
	i, bad := strconv.Atoi(msg[m[4]:m[5]])
	if bad != nil || json.Unmarshal(built, &c) != nil {
		return err
	}
	list := c.Outbounds
	if msg[m[2]:m[3]] == "endpoint" {
		list = c.Endpoints
	}
	if i >= len(list) || list[i].Tag == "" {
		return err
	}
	return errors.New(msg[:m[4]] + list[i].Tag + msg[m[5]:])
}

// parseOptions reads built as sing-box does; ctx is newContext's.
func parseOptions(ctx context.Context, built []byte) (opts option.Options, err error) {
	if err := json.UnmarshalContext(ctx, built, &opts); err != nil {
		err = nameOutbound(err, built)
		if strings.Contains(err.Error(), "unknown") {
			return opts, fmt.Errorf("%w (is the app built with the sing-box tags %s?)", err, config.RequiredTags)
		}
		return opts, fmt.Errorf("sing-box config: %w", err)
	}
	return opts, nil
}

// RejectedError is a config that Reload turned down before it touched the running engine, which goes on with the one it had.
type RejectedError struct{ Err error }

func (e *RejectedError) Error() string { return e.Err.Error() }
func (e *RejectedError) Unwrap() error { return e.Err }

func (e *Instance) start() error {
	if e.inst != nil {
		return errors.New("the engine is already running")
	}
	built, origins, err := config.BuildRoutes(e.cfg)
	if err != nil {
		return err
	}
	dir := ruleset.Dir(e.cfg.WorkDir)
	if err := os.MkdirAll(e.cfg.WorkDir, 0o700); err != nil {
		return err
	}
	// The cache file would restore the selector's last choice over the one the app
	// made. Nothing else in it is needed, so start without it.
	if err := os.Remove(config.CachePath(e.cfg.WorkDir)); err != nil && !os.IsNotExist(err) {
		return err
	}
	ids := make([]string, 0, len(e.cfg.Lists))
	for _, l := range e.cfg.Lists {
		ids = append(ids, l.ID)
		if err := ruleset.Ensure(dir, l.ID, l.Action); err != nil {
			return fmt.Errorf("list %s: %w", l.ID, err)
		}
	}
	if err := ruleset.Prune(dir, ids); err != nil {
		return err
	}

	var watchNetwork func(adapter.NetworkManager)
	if e.cfg.UsesNetworkType() && !config.NativeNetworkType() {
		if watchNetwork, err = followNetworkType(dir); err != nil {
			return err
		}
	}

	base, dnsSet := newContext(e.cfg.DNS)
	ctx, end := context.WithCancel(base) // ended by closeEngine
	started := false
	defer func() {
		if !started {
			end()
		}
	}()
	if e.platform != nil {
		service.MustRegister[adapter.PlatformInterface](ctx, e.platform)
	}
	opts, err := parseOptions(ctx, built)
	if err != nil {
		return err
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: logWriter{e}})
	if err != nil {
		return fmt.Errorf("sing-box: %w", nameOutbound(err, built))
	}
	// Only when asked for: a tracker is attached before Start (sing-box can't add one to a running router, or remove one), so
	// an engine that doesn't record carries none.
	var tracker *statsTracker
	if e.cfg.Stats {
		tracker = newStatsTracker()
		inst.Router().AppendTracker(tracker)
	}
	e.blocked.watch(inst.Router().Rules(), origins)
	if watchNetwork != nil {
		watchNetwork(service.FromContext[adapter.NetworkManager](ctx))
	}
	if err := inst.Start(); err != nil {
		_ = closeEngine(inst, end)
		return fmt.Errorf("sing-box: %w", err)
	}
	// sing-box chooses the selector's first member until told otherwise: say which one.
	e.pool = service.PtrFromContext[poolState](ctx)
	if e.pool != nil && e.dialFail != nil {
		e.pool.picker.SetOnFailed(e.dialFail)
	}
	if err := e.selectDefault(inst, e.cfg); err != nil {
		_ = closeEngine(inst, end)
		e.pool = nil
		return err
	}
	// And the mode: the final route and the default tunnel's resolver. Nothing is carried yet, so there is nothing to end.
	e.dns, e.dnsRouter = dnsSet, service.FromContext[adapter.DNSRouter](ctx)
	e.modes, e.flows = service.PtrFromContext[clashmode.Manager](ctx), service.PtrFromContext[trafficcontrol.Manager](ctx)
	if err := e.setMode(e.cfg.Mode()); err != nil {
		_ = closeEngine(inst, end)
		e.modes, e.flows, e.dns, e.dnsRouter = nil, nil, nil, nil
		return err
	}
	e.conns = newConnections(e.flows, inst.Router().Rules(), origins, e.pool)
	wctx, cancel := context.WithCancel(context.Background())
	e.inst, e.cancel, e.built, e.stats, e.end, started = inst, cancel, built, tracker, end, true
	if tracker != nil {
		tracker.setEnabled(true)
	}

	states := map[string]*status.TunnelStatus{}
	vpn := map[string]session{}
	for _, t := range e.cfg.Tunnels {
		st := &status.TunnelStatus{ID: t.ID, State: status.StateReady}
		states[t.ID] = st
		if !config.HasEndpoint(t.Protocol) {
			continue
		}
		if ep, ok := inst.Endpoint().Get(config.TunnelTag(t.ID)); ok {
			if v := asSession(ep); v != nil {
				vpn[t.ID] = v
				st.State = status.StateConnecting
			}
		}
	}
	e.mu.Lock()
	e.running, e.ids, e.status, e.vpn, e.def = true, tunnelIDs(e.cfg), states, vpn, defaultID(e.cfg)
	e.mu.Unlock()
	for id, v := range vpn {
		e.wg.Add(1)
		go e.watch(wctx, id, v)
	}
	return nil
}

// applyDNS swaps the resolver the tunnels use to d's. Answers cached from the old one are dropped, so none outlives the choice.
func (e *Instance) applyDNS(d config.DNS) error { return e.applyDNSAt(d, 0) }

// applyDNSAt is applyDNS at a port other than the one in d; only a test names one.
func (e *Instance) applyDNSAt(d config.DNS, port uint16) error {
	tun := d.Tunnel()
	if port != 0 {
		tun[0].Port = port
	}
	changed, err := e.dns.apply(tun, d.DirectList())
	if changed && e.dnsRouter != nil {
		e.dnsRouter.ClearCache()
	}
	return err
}

// routePolicy is what a mode decides about the route: every mode that leaves the final route to the selector is one policy, because
// the selector closes the connections of the tunnel it leaves by itself.
func routePolicy(mode string) string {
	if strings.HasPrefix(mode, "t:") || mode == config.ModeNeutral {
		return config.ModeNeutral
	}
	return mode
}

// setMode switches the engine to mode. When the final route changes (direct, blocked, another tunnel, or back to the selector), the
// connections open were routed by the old one and are ended, as a restart would have; a change of only which resolvers come first
// ends none (the DNS cache is dropped by sing-box). It reports an error when sing-box did not take the mode, which would leave
// the rules of the old one in force.
func (e *Instance) setMode(mode string) error {
	if e.modes == nil || e.flows == nil {
		return errors.New("sing-box has no mode manager")
	}
	old := e.modes.Mode()
	if strings.EqualFold(old, mode) {
		return nil
	}
	e.modes.SetMode(mode)
	if !strings.EqualFold(e.modes.Mode(), mode) {
		return fmt.Errorf("sing-box did not switch to the mode %q", mode)
	}
	if routePolicy(old) != routePolicy(mode) {
		e.flows.CloseAllConnections()
	}
	return nil
}

// selectDefault points the selector at tunnel id. Connections already open
// through another member are closed (interrupt_exist_connections).
func selectDefault(inst *box.Box, tag string) error {
	ob, ok := inst.Outbound().Outbound(config.SelectorTag)
	if !ok {
		return errors.New("sing-box has no selector outbound")
	}
	sel, ok := ob.(interface{ SelectOutbound(string) bool })
	if !ok {
		return errors.New("the selector outbound can't be switched")
	}
	if !sel.SelectOutbound(tag) {
		return fmt.Errorf("outbound %q is not in the selector", tag)
	}
	return nil
}

// selectDefault points the selector at cfg's default: the pool when cfg has one (its servers and strategy are set first), else the
// default tunnel.
func (e *Instance) selectDefault(inst *box.Box, cfg config.Config) error {
	if p := cfg.Pool; p != nil && e.pool != nil {
		e.pool.picker.Set(p.Strategy, p.Members, time.Duration(p.TTLSec)*time.Second)
		return selectDefault(inst, config.PoolTag)
	}
	return selectDefault(inst, config.TunnelTag(defaultID(cfg)))
}

// watch turns a session endpoint's status into the tunnel's state until ctx ends.
func (e *Instance) watch(ctx context.Context, id string, ep session) {
	defer e.wg.Done()
	// OpenVPN announces a session that connects, not one that is lost: without this it would read as connected until it is back.
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	cancelled := "" // the browser challenge already given up, so it is cancelled once
	for {
		updated := ep.updated() // before the read, so no update is missed
		st := ep.status(id)
		e.setStatus(id, st)
		if id := st.CancelChallenge; id != "" && id != cancelled {
			cancelled = id
			_ = ep.cancel(id)
		}
		select {
		case <-ctx.Done():
			return
		case <-updated:
		case <-poll.C:
		}
	}
}

func (e *Instance) setStatus(id string, st status.TunnelStatus) {
	e.mu.Lock()
	old := e.status[id]
	if old == nil || !e.running { // stopped meanwhile
		e.mu.Unlock()
		return
	}
	if c := st.Challenge; c != nil && c.Kind != "credentials" {
		if e.asked == nil {
			e.asked = map[string]bool{}
		}
		e.asked[id] = true
	}
	if reflect.DeepEqual(*old, st) {
		e.mu.Unlock()
		return
	}
	*old = st
	cp := st
	e.mu.Unlock()
	e.emit(status.Event{Kind: status.EventTunnel, Tunnel: &cp})
}

// Stop stops the instance; the engine can be started again.
func (e *Instance) Stop() error {
	e.life.Lock()
	defer e.life.Unlock()
	return e.stop()
}

func (e *Instance) stop() error {
	if e.inst == nil {
		return nil
	}
	e.mu.Lock()
	e.running = false // the watchers stop reporting
	e.mu.Unlock()
	e.cancel()
	e.wg.Wait()
	err := closeEngine(e.inst, e.end)
	if e.stats != nil {
		e.stats.setEnabled(false)
	}
	e.inst, e.cancel, e.stats, e.modes, e.flows, e.conns, e.dns, e.dnsRouter, e.pool = nil, nil, nil, nil, nil, nil, nil, nil, nil
	e.mu.Lock()
	e.vpn = nil
	var stopped []status.TunnelStatus
	for _, id := range e.ids {
		if st := e.status[id]; st != nil {
			st.State, st.Error, st.Info, st.Challenge = status.StateStopped, "", nil, nil
			stopped = append(stopped, *st)
		}
	}
	e.mu.Unlock()
	for i := range stopped {
		e.emit(status.Event{Kind: status.EventTunnel, Tunnel: &stopped[i]})
	}
	return err
}

// Close stops the engine and closes the events channel; it can't be used after.
func (e *Instance) Close() error {
	e.life.Lock()
	defer e.life.Unlock()
	err := e.stop()
	e.evMu.Lock()
	if !e.closed {
		e.closed = true
		close(e.events)
	}
	e.evMu.Unlock()
	return err
}

// Reload applies a new config. When the sing-box config it builds is the same
// as the running one (an edit to names, or to a list's entries, which are in
// rule-set files) nothing restarts; otherwise a running engine stops and starts
// again, which reconnects every tunnel. It reports whether it restarted. A
// config that fails validation changes nothing, nor does one sing-box can't
// read (a RejectedError).
func (e *Instance) Reload(cfg config.Config) (restarted bool, err error) {
	e.life.Lock()
	defer e.life.Unlock()
	return e.reload(cfg)
}

// reload is Reload with life held.
func (e *Instance) reload(cfg config.Config) (restarted bool, err error) {
	built, err := config.Build(cfg)
	if err != nil {
		return false, err
	}
	same := e.inst != nil && string(built) == string(e.built)
	// A tracker can only be attached as the engine starts: recording turned on while it runs needs a restart. Turned off, the
	// tracker stays but counts nothing.
	if same && cfg.Stats && e.stats == nil {
		same = false
	}
	// WARP over WireGuard keeps its session when the server under it changes, and Cloudflare doesn't answer that session from another
	// address: nothing would pass until WireGuard gives it up, 15 seconds later. A restart makes a new one in about a second.
	if w := cfg.Warp; same && w != nil && w.After && w.Protocol == "wireguard" && (defaultID(cfg) != defaultID(e.cfg) || !reflect.DeepEqual(cfg.Pool, e.cfg.Pool)) {
		same = false
	}
	if e.inst != nil && !same {
		// Read before the engine stops: a server with broken options must not cost the connections of the others.
		ctx, _ := newContext(cfg.DNS)
		if _, err := parseOptions(ctx, built); err != nil {
			return false, &RejectedError{err}
		}
	}
	if same && e.stats != nil {
		e.stats.setEnabled(cfg.Stats)
	}
	e.cfg = cfg
	e.mu.Lock()
	e.ids = tunnelIDs(cfg)
	e.def = defaultID(cfg)
	e.mu.Unlock()
	if e.inst == nil {
		return false, nil // stopped: takes effect at Start
	}
	if same {
		// Build depends on none of the default tunnel, the final route (the selector and the mode) or the tunnels' resolver (a
		// live transport), so a change of any lands here: switch them, no restart, no reconnect.
		if err := e.selectDefault(e.inst, cfg); err != nil {
			return false, err
		}
		if err := e.applyDNS(cfg.DNS); err != nil {
			return false, err
		}
		return false, e.setMode(cfg.Mode())
	}
	if e.guardHold != nil {
		e.guardHold()
	}
	if err := e.stop(); err != nil {
		return false, err
	}
	err = e.start()
	if err == nil && e.guardRelease != nil {
		e.guardRelease()
	}
	return true, err
}

// OnDialFail sets what is told when a connection fails through the default tunnel, or a member of the auto select pool. It is called from the connection's
// goroutine, so it must not block.
func (e *Instance) OnDialFail(fn func(id string)) {
	e.life.Lock()
	defer e.life.Unlock()
	e.dialFail = fn
	if e.pool != nil {
		e.pool.picker.SetOnFailed(fn)
	}
}

// CountTest makes conn, which a speed test opened with Dial through tunnel id ("" is a pool) to addr, count in Stats and SpeedTests.
func (e *Instance) CountTest(conn net.Conn, id, addr string) net.Conn {
	e.life.Lock()
	t := e.stats
	e.life.Unlock()
	if t == nil {
		return conn
	}
	if c, ok := conn.(pooledConn); ok && id == "" {
		id = c.tunnel
	}
	return t.countTest(conn, id, addr)
}

// SpeedTests is what speed tests carried since the engine started, as connections of the program status.SpeedTests: one for each
// server and host. They are not in Connections.
func (e *Instance) SpeedTests() []status.Connection {
	e.life.Lock()
	t := e.stats
	e.life.Unlock()
	if t == nil {
		return nil
	}
	return t.speedTests()
}

// Carried is every byte the engine has carried since it started, direct or not, or false while it does not count. Unlike Stats it
// changes nothing: it can be read as often as wanted. Speed tests are left out:
// auto select makes them, and would never find the line idle.
func (e *Instance) Carried() (int64, bool) {
	e.life.Lock()
	t := e.stats
	e.life.Unlock()
	if t == nil || !t.enabled.Load() {
		return 0, false
	}
	return t.directDown.Load() + t.directUp.Load() + t.proxyDown.Load() + t.proxyUp.Load(), true
}

// Stats is what the running engine has carried since it started, and the fastest second since the last call (see Stats). It
// reports false while the engine is stopped. A restart starts the counters again.
func (e *Instance) Stats() (status.Stats, bool) {
	e.life.Lock()
	t := e.stats
	e.life.Unlock()
	if t == nil || !t.enabled.Load() {
		return status.Stats{}, false
	}
	return t.snapshot(), true
}

// Select makes tunnel id the one that carries traffic no list names. A running
// engine switches at once without restarting; connections open through the
// previous tunnel are closed. A stopped engine uses it from Start.
func (e *Instance) Select(id string) error {
	e.life.Lock()
	defer e.life.Unlock()
	found := false
	for _, t := range e.cfg.Tunnels {
		found = found || t.ID == id
	}
	if !found {
		return fmt.Errorf("tunnel %q is not in the engine's config", id)
	}
	// Through reload, not selectDefault alone: the default tunnel decides the final route's DNS (see Build), so a switch can
	// need a restart.
	cfg := e.cfg
	cfg.Default = id
	_, err := e.reload(cfg)
	return err
}

// Test measures how long one request to link (an HTTP or HTTPS URL that answers
// with a small body, like a generate_204 endpoint) takes through tunnel id, which
// must be loaded in the running engine. It returns an error on a timeout (ctx) or
// any failure. It never holds the lifecycle lock while it waits.
func (e *Instance) Test(ctx context.Context, id, link string) (time.Duration, error) {
	e.life.Lock()
	inst := e.inst
	e.life.Unlock()
	if inst == nil {
		return 0, errors.New("the engine isn't running")
	}
	ob, ok := inst.Outbound().Outbound(config.TunnelTag(id))
	if !ok {
		return 0, fmt.Errorf("tunnel %q is not loaded", id)
	}
	ms, err := urltest.URLTest(ctx, link, ob)
	if err != nil {
		return 0, err
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// ErrNoAddress is Lookup's error for a name that DNS answered for but that has no address.
var ErrNoAddress = errors.New("the name has no address")

// Lookup finds the addresses of name the way a connection's route does: by the DNS rules, never a fake address, IPv4 first.
func (e *Instance) Lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	e.life.Lock()
	router := e.dnsRouter
	e.life.Unlock()
	if router == nil {
		return nil, errors.New("the engine isn't running")
	}
	addrs, err := router.Lookup(ctx, name, adapter.DNSQueryOptions{Strategy: C.DomainStrategyPreferIPv4})
	// sing-box has no error value for an answer without addresses, only this text.
	if errors.Is(err, dns.RcodeNameError) || (err != nil && strings.HasSuffix(err.Error(), "empty result")) {
		return nil, ErrNoAddress
	}
	return addrs, err
}

// Fetch makes one HTTPS GET to link through the selected tunnel (the one that carries what no list names) and returns the
// body, at most max bytes (more is an error). The address is the caller's and must be https; the lookup of its name is
// made by the tunnel. It is for what an app wants to know about the connection itself, such as the address the
// internet sees. It never holds the lifecycle lock while it waits.
func (e *Instance) Fetch(ctx context.Context, link string, max int64) ([]byte, error) {
	return e.fetch(ctx, "", link, max)
}

// FetchVia is Fetch through tunnel id, which must be loaded in the running engine: what that server's own exit looks like.
func (e *Instance) FetchVia(ctx context.Context, id, link string, max int64) ([]byte, error) {
	if id == "" {
		return nil, errors.New("a tunnel is needed")
	}
	return e.fetch(ctx, id, link, max)
}

func (e *Instance) fetch(ctx context.Context, id, link string, max int64) ([]byte, error) {
	resp, err := e.get(ctx, id, link, false)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("the answer is larger than %d bytes", max)
	}
	return body, nil
}

// Speed downloads link through tunnel id for at most long, counted from the answer's first byte (so the handshakes are not part of
// it), and returns the speed in kbit/s. Reaching the time is not a failure: what came until then is the measurement.
func (e *Instance) Speed(ctx context.Context, id, link string, long time.Duration) (int, error) {
	if id == "" {
		return 0, errors.New("a tunnel is needed")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	resp, err := e.get(ctx, id, link, true)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return measure(resp.Body, long, cancel)
}

// measure reads r to its end or for long, whichever is first; stop unblocks a read that waits.
func measure(r io.Reader, long time.Duration, stop func()) (int, error) {
	buf := make([]byte, 64<<10)
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return 0, err
	}
	began := time.Now()
	timer := time.AfterFunc(long, stop)
	defer timer.Stop()
	n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, r, buf)
	took := time.Since(began)
	if err != nil && took < long {
		return 0, err // cut in the middle: not a measurement
	}
	if n < 1<<10 || took <= 0 {
		return 0, errors.New("too little came to measure")
	}
	return max(1, int(float64(n)*8/1000/took.Seconds())), nil
}

// Dial opens a connection to host:port through tunnel id ("" is the selected one).
func (e *Instance) Dial(ctx context.Context, id, network, addr string) (net.Conn, error) {
	ob, err := e.outbound(id)
	if err != nil {
		return nil, err
	}
	if id != "" {
		return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}
	ctx, md := adapter.ExtendContext(ctx)
	md.OutboundChain = []adapter.Outbound{ob}
	c, err := ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
	if err != nil {
		return nil, err
	}
	e.life.Lock()
	p := e.pool
	e.life.Unlock()
	t := p.tunnel(md.OutboundChain)
	if ob.Tag() == config.WarpTag {
		t = p.warpTunnel()
	}
	if t != "" {
		c = pooledConn{c, t}
	}
	return c, nil
}

// pooledConn is a connection that the pool gave to tunnel.
type pooledConn struct {
	net.Conn
	tunnel string
}

// DialWarp opens a connection through Cloudflare WARP (Config.Warp), wherever it is. addr must be an IP address and port.
func (e *Instance) DialWarp(ctx context.Context, network, addr string) (net.Conn, error) {
	e.life.Lock()
	inst := e.inst
	e.life.Unlock()
	if inst == nil {
		return nil, errors.New("the engine isn't running")
	}
	ob, ok := inst.Outbound().Outbound(config.WarpTag)
	if !ok {
		return nil, errors.New("WARP isn't on")
	}
	return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
}

// outbound is what carries tunnel id's traffic; "" is the default route's, which is WARP when that comes after the servers.
func (e *Instance) outbound(id string) (adapter.Outbound, error) {
	e.life.Lock()
	inst, behindWarp := e.inst, e.cfg.Warp != nil && e.cfg.Warp.After
	e.life.Unlock()
	if inst == nil {
		return nil, errors.New("the engine isn't running")
	}
	tag := config.SelectorTag
	if id != "" {
		tag = config.TunnelTag(id)
	} else if behindWarp {
		tag = config.WarpTag
	}
	ob, ok := inst.Outbound().Outbound(tag)
	if !ok {
		if id != "" {
			return nil, fmt.Errorf("tunnel %q is not loaded", id)
		}
		return nil, errors.New("no tunnel is selected")
	}
	return ob, nil
}

// get makes one HTTPS GET to link through tunnel id ("" is the selected one). The caller closes the body, which ends the connection.
func (e *Instance) get(ctx context.Context, id, link string, speedTest bool) (*http.Response, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("the address must be an https address")
	}
	ob, err := e.outbound(id)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
			if err == nil && speedTest {
				c = e.CountTest(c, id, addr)
			}
			return c, err
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// Status returns the engine's state; tunnels are in config order.
func (e *Instance) Status() status.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := status.Status{Running: e.running, Default: e.def, Tunnels: make([]status.TunnelStatus, 0, len(e.ids))}
	for _, id := range e.ids {
		if st := e.status[id]; st != nil {
			s.Tunnels = append(s.Tunnels, *st)
		} else {
			s.Tunnels = append(s.Tunnels, status.TunnelStatus{ID: id, State: status.StateStopped})
		}
	}
	return s
}

// AnswerChallenge answers the challenge a tunnel is waiting on.
func (e *Instance) AnswerChallenge(tunnelID string, r status.ChallengeResponse) error {
	e.mu.Lock()
	ep, st := e.vpn[tunnelID], e.status[tunnelID]
	var id string
	if st != nil && st.Challenge != nil {
		id = st.Challenge.ID
	}
	e.mu.Unlock()
	if ep == nil || id == "" {
		return fmt.Errorf("tunnel %q has no pending challenge", tunnelID)
	}
	return ep.answer(id, r)
}

// Reconnect makes tunnel id connect to its server again: a session starts over, WireGuard gets a new socket and handshake. Not one that
// asked for a one-time code: it would ask again.
func (e *Instance) Reconnect(id string) {
	if ep := e.endpointOf(id); ep != nil {
		restartEndpoint(ep)
	}
}

// Pause makes a session stop trying to connect, or connect at once: its own retries grow apart while there is no internet.
func (e *Instance) Pause(id string, paused bool) {
	ep := e.endpointOf(id)
	if k, ok := ep.(interface{ SetKeepIdleConnections(bool) }); ok && asSession(ep) != nil {
		k.SetKeepIdleConnections(!paused)
	}
}

// ReconnectWarp makes WARP (Config.Warp) connect again.
func (e *Instance) ReconnectWarp() {
	e.life.Lock()
	inst := e.inst
	e.life.Unlock()
	if inst == nil {
		return
	}
	if ep, ok := inst.Endpoint().Get(config.WarpTag); ok {
		restartEndpoint(ep)
	}
}

func restartEndpoint(ep adapter.Endpoint) {
	if l, ok := ep.(adapter.InterfaceUpdateListener); ok {
		l.InterfaceUpdated(context.Background())
	}
}

// endpointOf is tunnel id's endpoint, nil when it has none or asked for a one-time code.
func (e *Instance) endpointOf(id string) adapter.Endpoint {
	e.life.Lock()
	inst := e.inst
	e.life.Unlock()
	e.mu.Lock()
	asked := e.asked[id]
	e.mu.Unlock()
	if inst == nil || asked {
		return nil
	}
	ep, _ := inst.Endpoint().Get(config.TunnelTag(id))
	return ep
}

// CancelChallenge gives up on the pending challenge, which stops the tunnel's client.
func (e *Instance) CancelChallenge(tunnelID string) error {
	e.mu.Lock()
	ep, st := e.vpn[tunnelID], e.status[tunnelID]
	var id string
	if st != nil && st.Challenge != nil {
		id = st.Challenge.ID
	}
	e.mu.Unlock()
	if ep == nil || id == "" {
		return fmt.Errorf("tunnel %q has no pending challenge", tunnelID)
	}
	return ep.cancel(id)
}
