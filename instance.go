package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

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
	life   sync.Mutex
	cfg    config.Config
	built  []byte // the sing-box config the running instance was built from
	inst   *box.Box
	stats  *statsTracker // counts what this instance carries (see Stats)
	cancel context.CancelFunc
	wg     sync.WaitGroup // the watchers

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
	if c.Default != "" {
		return c.Default
	}
	return c.Tunnels[0].ID
}

func tunnelIDs(c config.Config) []string {
	ids := make([]string, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		ids = append(ids, t.ID)
	}
	return ids
}

// New validates cfg and returns an engine that has started nothing.
func New(cfg config.Config) (*Instance, error) {
	if _, err := config.Build(cfg); err != nil {
		return nil, err
	}
	return &Instance{cfg: cfg, ids: tunnelIDs(cfg), def: defaultID(cfg), events: make(chan status.Event, eventBuffer), status: map[string]*status.TunnelStatus{}}, nil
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

// logWriter hands sing-box's log lines to the events channel.
type logWriter struct{ e *Instance }

func (w logWriter) WriteMessage(level log.Level, message string) {
	w.e.emit(status.Event{Kind: status.EventLog, Level: log.FormatLevel(level), Message: message})
}

// Start builds the sing-box config, starts the instance and begins watching
// the tunnels. The rule-set files of lists that have none yet are created
// empty, so an app can start before it has downloaded anything.
func (e *Instance) Start() error {
	e.life.Lock()
	defer e.life.Unlock()
	return e.start()
}

func (e *Instance) start() error {
	if e.inst != nil {
		return errors.New("the engine is already running")
	}
	built, err := config.Build(e.cfg)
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

	ctx := include.Context(context.Background())
	var opts option.Options
	if err := json.UnmarshalContext(ctx, built, &opts); err != nil {
		if strings.Contains(err.Error(), "unknown") {
			return fmt.Errorf("%w (is the app built with the sing-box tags %s?)", err, config.RequiredTags)
		}
		return fmt.Errorf("sing-box config: %w", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: logWriter{e}})
	if err != nil {
		return fmt.Errorf("sing-box: %w", err)
	}
	// Only when asked for: a tracker is attached before Start (sing-box can't add one to a running router, or remove one), so
	// an engine that doesn't record carries none.
	var tracker *statsTracker
	if e.cfg.Stats {
		tracker = newStatsTracker()
		inst.Router().AppendTracker(tracker)
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		return fmt.Errorf("sing-box: %w", err)
	}
	// sing-box chooses the selector's first member until told otherwise: say which one.
	if err := selectDefault(inst, defaultID(e.cfg)); err != nil {
		inst.Close()
		return err
	}
	wctx, cancel := context.WithCancel(context.Background())
	e.inst, e.cancel, e.built, e.stats = inst, cancel, built, tracker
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

// selectDefault points the selector at tunnel id. Connections already open
// through another member are closed (interrupt_exist_connections).
func selectDefault(inst *box.Box, id string) error {
	ob, ok := inst.Outbound().Outbound(config.SelectorTag)
	if !ok {
		return errors.New("sing-box has no selector outbound")
	}
	sel, ok := ob.(interface{ SelectOutbound(string) bool })
	if !ok {
		return errors.New("the selector outbound can't be switched")
	}
	if !sel.SelectOutbound(config.TunnelTag(id)) {
		return fmt.Errorf("tunnel %q is not in the selector", id)
	}
	return nil
}

// watch turns a session endpoint's status into the tunnel's state until ctx ends.
func (e *Instance) watch(ctx context.Context, id string, ep session) {
	defer e.wg.Done()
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
	err := e.inst.Close()
	if e.stats != nil {
		e.stats.setEnabled(false)
	}
	e.inst, e.cancel, e.stats = nil, nil, nil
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
// config that fails validation changes nothing.
func (e *Instance) Reload(cfg config.Config) (restarted bool, err error) {
	built, err := config.Build(cfg)
	if err != nil {
		return false, err
	}
	e.life.Lock()
	defer e.life.Unlock()
	same := e.inst != nil && string(built) == string(e.built)
	// A tracker can only be attached as the engine starts: recording turned on while it runs needs a restart. Turned off, the
	// tracker stays but counts nothing.
	if same && cfg.Stats && e.stats == nil {
		same = false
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
		// Build doesn't depend on the default tunnel, so a change of it lands
		// here: switch the selector, no restart, no reconnect.
		return false, selectDefault(e.inst, defaultID(cfg))
	}
	if err := e.stop(); err != nil {
		return false, err
	}
	return true, e.start()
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
	if e.inst != nil {
		if err := selectDefault(e.inst, id); err != nil {
			return err
		}
	}
	e.cfg.Default = id
	e.mu.Lock()
	e.def = id
	e.mu.Unlock()
	return nil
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

// Fetch makes one HTTPS GET to link through the selected tunnel (the one that carries what no list names) and returns the
// body, at most max bytes (more is an error). The address is the caller's and must be https; the lookup of its name is
// made by the tunnel. It is for what an app wants to know about the connection itself, such as the address the
// internet sees. It never holds the lifecycle lock while it waits.
func (e *Instance) Fetch(ctx context.Context, link string, max int64) ([]byte, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("the address must be an https address")
	}
	e.life.Lock()
	inst := e.inst
	e.life.Unlock()
	if inst == nil {
		return nil, errors.New("the engine isn't running")
	}
	ob, ok := inst.Outbound().Outbound(config.SelectorTag)
	if !ok {
		return nil, errors.New("no tunnel is selected")
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("the answer is larger than %d bytes", max)
	}
	return body, nil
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
