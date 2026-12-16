package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// Engine is the part of core.Instance the host uses. It is an interface so the
// host's rules (below) are tested without root or sing-box.
type Engine interface {
	Start() error
	Reload(config.Config) (restarted bool, err error)
	Status() status.Status
	Stats() (status.Stats, bool)
	Events() <-chan status.Event
	AnswerChallenge(tunnelID string, r status.ChallengeResponse) error
	Test(ctx context.Context, tunnelID, link string) (time.Duration, error)
	Fetch(ctx context.Context, link string, max int64) ([]byte, error)
	Close() error // stops the engine too
}

type engineFactory func(config.Config) (Engine, error)

func coreEngine(c config.Config) (Engine, error) { return core.New(c) }

// hostList is a list as the host needs it: the app resolved its ID, and Tunnel
// is the tunnel's name (empty: the default tunnel).
type hostList struct {
	ID, Name string
	Action   rules.Action
	Tunnel   string
	Programs bool               // the list names applications or processes: the engine must look up which program owns a connection
	Binary   bool               // the list is a binary rule-set, not entries
	Match    *config.RouteMatch // the route rule's own conditions (sniffed protocol, client, IP version); nil for most lists
}

// wantedTunnel is a tunnel the user asked to have connected. Its options hold
// the credentials; they live here, in memory, for as long as the tunnel is
// wanted: every reload rebuilds all the options and nothing else holds them.
type wantedTunnel struct {
	id, name    string
	protocol    string // the core's protocol name
	options     json.RawMessage
	sig         string   // fingerprint of what the options were built from; Apply skips a tunnel that still matches
	via         string   // the tunnel this one connects to its own server through (config.Tunnel.Via), "" for none
	viaName     string   // its name, for the message when it isn't available
	noServerDNS bool     // config.Tunnel.NoServerDNS
	bypass      []string // config.Tunnel.Bypass
}

// view is what the API shows for a tunnel.
type view struct {
	state         api.State
	err           string
	need          string
	local, remote string
	since         time.Time
	wasConnected  bool
	// waiting: the tunnel is held out of the engine because a server it goes through isn't available. It reads as failed (with
	// the reason) but is not a lasting failure: it is worked out again on every apply and comes back by itself when the hop does.
	waiting bool
}

// host runs the core engine for the tunnels the user wants. Rules it keeps,
// each with a test:
//
//   - Credentials stay in memory while a tunnel is wanted.
//   - A tunnel that failed is dropped from the wanted set at once and its
//     credentials are cleared, so no later reload retries them (retrying bad
//     credentials locks accounts). The user connects again to try.
//   - One bad tunnel (a start that names it) is failed and dropped; the others start.
//   - Changes are applied after a short settle time, so a burst of edits is one
//     restart, not one reconnect of every tunnel per edit. A restart of proxy
//     tunnels takes a fraction of a second, so the time is short.
//   - The engine runs only while the VPN is on and the selected tunnel is loaded.
//     The selected tunnel is the engine's default: it carries all traffic no list
//     names. If it can't be loaded (it waits for credentials, or failed) the
//     engine stops and traffic goes direct: never through another tunnel.
//   - The API answers from the engine's Status; events only prompt a re-read.
type host struct {
	newEngine   engineFactory
	tested      func(id string) // told when a server answered a test (a lookup of its exit is queued); set at New
	poolFail    func(id string) // told when a connection fails through a member of the auto select pool; set before the engine starts
	workDir     string
	settle      time.Duration
	testTimeout time.Duration
	// testStop ends the tests that run now when the VPN is turned off (a new one is made for the next run): a test holds a dial through the
	// engine, and an engine that is closing must not wait for it.
	testStop   context.Context
	testCancel context.CancelFunc
	inbound    config.Inbound // zero: the tun; a test runs the proxy (a tun needs root)
	proxy      config.Inbound // the snapshot's local proxy: Mode "proxy" when it asked for one, else zero
	sysDNS     SystemDNS      // nil: the system's resolvers are left alone

	mu        sync.Mutex
	vpnOn     bool
	selected  string            // the core ID of the default tunnel; "" for none
	pool      *config.Pool      // auto select's per-connection set sharing the default route; nil for none
	blockQUIC bool              // refuse QUIC no list matched
	blockSTUN bool              // refuse STUN
	blockIPv6 bool              // refuse IPv6
	stats     bool              // count the bytes the engine carries (config.Config.Stats); a tracker is only attached as the engine starts
	vpnSince  time.Time         // when the VPN switch was turned on; zero while it is off
	tlsPrint  string            // config.Config.TLSFingerprint
	tlsFrag   bool              // config.Config.TLSFragment
	tlsRecord bool              // config.Config.TLSRecordFragment
	dnsType   string            // config.DNS.Type: how the tunnels' resolver is asked
	dnsServer string            // config.DNS.Remote
	dnsPort   uint16            // config.DNS.Port
	dnsPath   string            // config.DNS.Path
	dnsMore   []config.Resolver // config.DNS.Fallback
	dnsDirect []config.Resolver // config.DNS.Direct
	fakeIP    bool              // config.DNS.FakeIP; a change restarts the engine
	fakeRange string            // config.DNS.FakeIPRange
	tunStack  string            // config.Inbound.Stack (tun mode)
	tunMTU    int               // config.Inbound.MTU (tun mode)
	final     api.FinalSpec     // where traffic no list matches goes; the tunnel is named, like a list's
	wanted    []*wantedTunnel   // the tunnels the engine loads
	waiting   map[string]string
	views     map[string]*view
	lists     []hostList
	eng       Engine
	timer     *time.Timer
	logs      []string
	warns     []string
	err       string
	closed    bool
}

const (
	hostSettle = 250 * time.Millisecond
	logLines   = 500
)

func newHost(workDir string, f engineFactory, sys SystemDNS) *host {
	h := &host{newEngine: f, sysDNS: sys, workDir: workDir, settle: hostSettle, testTimeout: hostTestTimeout, waiting: map[string]string{}, views: map[string]*view{}}
	h.testStop, h.testCancel = context.WithCancel(context.Background())
	return h
}

// tunnelID is the core ID for a stored tunnel.
func tunnelID(dbID int64) string { return fmt.Sprintf("t%d", dbID) }

func (h *host) viewLocked(id string) *view {
	v := h.views[id]
	if v == nil {
		v = &view{state: api.Disconnected}
		h.views[id] = v
	}
	return v
}

func (h *host) wantedIndex(id string) int {
	return slices.IndexFunc(h.wanted, func(w *wantedTunnel) bool { return w.id == id })
}

// setVPN turns the VPN on or off. Off drops every wanted tunnel and its
// credentials; the engine stops.
func (h *host) setVPN(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vpnOn == on {
		return
	}
	h.vpnOn = on
	h.vpnSince = time.Time{}
	if on {
		h.vpnSince = time.Now()
	}
	if !on {
		h.testCancel()
		h.testStop, h.testCancel = context.WithCancel(context.Background())
		for _, w := range h.wanted {
			w.options = nil
		}
		h.wanted = nil
		h.waiting = map[string]string{}
		for id, v := range h.views {
			if v.state != api.Failed || v.waiting {
				*h.views[id] = view{state: api.Disconnected}
			}
		}
	}
	h.scheduleLocked()
}

// engineUp is whether the engine is running.
func (h *host) engineUp() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.eng != nil
}

// setDNS chooses the resolver the tunnels use; a change is swapped in the running engine (a restart only when the engine is down).
func (h *host) setDNS(typ, server string, port uint16, path string, fakeIP bool, fakeRange string, more, direct []config.Resolver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dnsType == typ && h.dnsServer == server && h.dnsPort == port && h.dnsPath == path && h.fakeIP == fakeIP && h.fakeRange == fakeRange &&
		slices.Equal(h.dnsMore, more) && slices.Equal(h.dnsDirect, direct) {
		return
	}
	h.dnsType, h.dnsServer, h.dnsPort, h.dnsPath, h.fakeIP, h.fakeRange, h.dnsMore, h.dnsDirect = typ, server, port, path, fakeIP, fakeRange, more, direct
	h.scheduleLocked()
}

// syncSystemDNSLocked points the system's resolver at the tun, or puts it back: only while the engine runs in tun mode and the
// setting is on. A failure is logged and leaves the engine's DNS hijack alone to answer; it never stops the VPN.
func (h *host) syncSystemDNSLocked() {
	if h.sysDNS == nil {
		return
	}
	if in := h.inboundLocked(); h.eng == nil || (in.Mode != "" && in.Mode != "tun") {
		h.sysDNS.Clear()
		return
	}
	if err := h.sysDNS.Set(netip.MustParseAddr(config.TunDNSAddr)); err != nil {
		log.Printf("system dns: %v", err)
	}
}

// setProxy makes the engine listen as a local proxy instead of opening the tun (nil: the tun); a change restarts the engine.
func (h *host) setProxy(p *api.ProxySpec) {
	var in config.Inbound
	if p != nil {
		in = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: p.Port, User: p.User, Pass: p.Pass}
		if p.LAN {
			in.Listen = "0.0.0.0"
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proxy == in {
		return
	}
	h.proxy = in
	h.scheduleLocked()
}

// inboundLocked is how traffic enters: the snapshot's local proxy when it asked for one, else what the host was built with.
func (h *host) inboundLocked() config.Inbound {
	if h.proxy.Mode == "proxy" {
		return h.proxy
	}
	return h.inbound
}

// setTun chooses how the tun carries packets; a change restarts the engine.
func (h *host) setTun(stack string, mtu int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tunStack == stack && h.tunMTU == mtu {
		return
	}
	h.tunStack, h.tunMTU = stack, mtu
	h.scheduleLocked()
}

// setBlockQUIC turns the QUIC rule on or off; a change restarts the engine.
func (h *host) setBlockQUIC(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.blockQUIC == on {
		return
	}
	h.blockQUIC = on
	h.scheduleLocked()
}

// setBlockSTUN turns the STUN rule on or off; a change restarts the engine.
func (h *host) setBlockSTUN(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.blockSTUN == on {
		return
	}
	h.blockSTUN = on
	h.scheduleLocked()
}

// setStats turns the byte counters on or off. On while the engine runs, the engine restarts once; off, it keeps running.
func (h *host) setStats(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stats == on {
		return
	}
	h.stats = on
	h.scheduleLocked()
}

// recording is whether the snapshot asked for the byte counters.
func (h *host) recording() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stats
}

// engineStats is what the running engine has carried, or false when it is stopped or not counting.
func (h *host) engineStats() (status.Stats, bool) {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if eng == nil {
		return status.Stats{}, false
	}
	return eng.Stats()
}

// connectedSince is when the VPN switch was turned on, or the zero time while it is off. It survives engine restarts.
func (h *host) connectedSince() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.vpnSince
}

// listsCopy is the lists the host applies, as the last snapshot set them.
func (h *host) listsCopy() []hostList {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.lists)
}

// setBlockIPv6 turns the IPv6 rules on or off; a change restarts the engine.
func (h *host) setBlockIPv6(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.blockIPv6 == on {
		return
	}
	h.blockIPv6 = on
	h.scheduleLocked()
}

// setTLSFingerprint chooses the default browser handshake for TLS tunnels ("" is each tunnel's own); a change restarts the engine.
func (h *host) setTLSFingerprint(fp string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tlsPrint == fp {
		return
	}
	h.tlsPrint = fp
	h.scheduleLocked()
}

// setTLSFragment turns the TLS handshake's fragmentation on or off for TLS tunnels; a change restarts the engine.
func (h *host) setTLSFragment(fragment, record bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tlsFrag == fragment && h.tlsRecord == record {
		return
	}
	h.tlsFrag, h.tlsRecord = fragment, record
	h.scheduleLocked()
}

// setFinal chooses where traffic no list matches goes; a change restarts the engine.
func (h *host) setFinal(f api.FinalSpec) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.final == f {
		return
	}
	h.final = f
	h.scheduleLocked()
}

// setSelected chooses the default tunnel; "" for none.
// setPool shares the default route over p's tunnels (nil: the one default tunnel). A repeat changes nothing.
// pooled reports whether a pool shares the default route now.
func (h *host) pooled() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.pool != nil
}

func (h *host) setPool(p *config.Pool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if reflect.DeepEqual(h.pool, p) {
		return
	}
	if p != nil {
		cp := *p
		cp.Members = slices.Clone(p.Members)
		p = &cp
	}
	h.pool = p
	h.scheduleLocked()
}

func (h *host) setSelected(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.selected == id {
		return
	}
	h.selected = id
	h.scheduleLocked()
}

func (h *host) isWanted(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.wantedIndex(id) >= 0
}

// markFailed shows a tunnel as failed with msg, outside the wanted set.
func (h *host) markFailed(id, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failLocked(id, msg)
}

// isFailed reports whether a tunnel failed and stays out until the user acts.
func (h *host) isFailed(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	v := h.views[id]
	return v != nil && v.state == api.Failed && !v.waiting // waiting for a hop is not a failure of its own
}

// retry forgets that a tunnel failed, so it may be loaded again: the user asked.
// An empty id forgets every failure.
func (h *host) retry(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for vid, v := range h.views {
		if (id == "" || id == vid) && v.state == api.Failed {
			*h.views[vid] = view{state: api.Disconnected}
		}
	}
}

// connect asks for a tunnel: it joins the wanted set and the change is applied
// after the settle time.
func (h *host) connect(id, name string, options json.RawMessage) {
	h.connectProtocol(id, name, "openvpn", options)
}

// connectProtocol asks for a tunnel of any protocol the core runs.
func (h *host) connectProtocol(id, name, protocol string, options json.RawMessage) {
	h.connectSig(id, name, protocol, options, "")
}

// connectSig is connectProtocol for a tunnel Apply built from a fingerprinted source.
func (h *host) connectSig(id, name, protocol string, options json.RawMessage, sig string) {
	h.connectChain(id, name, protocol, options, sig, "", "", false, nil)
}

// connectChain is connectSig for a tunnel that goes through another (via, by ID, and its name for messages).
func (h *host) connectChain(id, name, protocol string, options json.RawMessage, sig, via, viaName string, noServerDNS bool, bypass []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.waiting, id)
	v := h.viewLocked(id)
	*v = view{state: api.Connecting}
	if i := h.wantedIndex(id); i >= 0 {
		w := h.wanted[i]
		w.options, w.name, w.protocol, w.sig, w.via, w.viaName, w.noServerDNS, w.bypass = options, name, protocol, sig, via, viaName, noServerDNS, bypass
	} else {
		h.wanted = append(h.wanted, &wantedTunnel{id: id, name: name, protocol: protocol, options: options, sig: sig, via: via, viaName: viaName, noServerDNS: noServerDNS, bypass: bypass})
	}
	h.scheduleLocked()
}

// loaded reports whether a tunnel is wanted, with the fingerprint and name it was loaded with.
func (h *host) loaded(id string) (sig, name string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := h.wantedIndex(id); i >= 0 {
		return h.wanted[i].sig, h.wanted[i].name, true
	}
	return "", "", false
}

// known is every tunnel the host holds anything for.
func (h *host) known() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := map[string]bool{}
	for _, w := range h.wanted {
		seen[w.id] = true
	}
	for id := range h.waiting {
		seen[id] = true
	}
	for id := range h.views {
		seen[id] = true
	}
	return slices.Collect(maps.Keys(seen))
}

// tunnelStatuses is every tunnel's state for the API, read from the engine first.
func (h *host) tunnelStatuses() map[string]api.TunnelStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	out := make(map[string]api.TunnelStatus, len(h.views))
	for id, v := range h.views {
		out[id] = api.TunnelStatus{State: v.state, Error: v.err, Need: v.need, LocalIP: v.local, RemoteIP: v.remote, Since: v.since}
	}
	return out
}

// waitForCredentials marks a tunnel as needing credentials from the app.
func (h *host) waitForCredentials(id, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.waiting[id] = name
	*h.viewLocked(id) = view{state: api.NeedsAuth, need: "auth"}
}

func (h *host) isWaiting(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.waiting[id]
	return ok
}

// disconnect stops wanting a tunnel and drops its credentials.
func (h *host) disconnect(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.waiting, id)
	if i := h.wantedIndex(id); i >= 0 {
		h.wanted = slices.Delete(h.wanted, i, i+1)
		h.scheduleLocked()
	}
	*h.viewLocked(id) = view{state: api.Disconnected}
}

// forget drops everything about a tunnel that was removed.
func (h *host) forget(id string) {
	h.disconnect(id)
	h.mu.Lock()
	delete(h.views, id)
	h.mu.Unlock()
}

// rename keeps the name lists use in step with a renamed tunnel.
func (h *host) rename(id, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := h.wantedIndex(id); i >= 0 {
		h.wanted[i].name = name
		h.scheduleLocked()
	}
}

// setLists replaces the lists the engine applies.
func (h *host) setLists(ls []hostList) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lists = slices.Clone(ls)
	h.scheduleLocked()
}

// answer gives a running tunnel the credentials it is waiting for (a challenge).
func (h *host) answer(id string, r status.ChallengeResponse) error {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if eng == nil {
		return fmt.Errorf("the tunnel isn't running")
	}
	return eng.AnswerChallenge(id, r)
}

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
	// Each failed pass drops one tunnel, so this ends.
	for attempt := 0; attempt <= len(h.wanted)+1; attempt++ {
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
		h.discardLocked() // a failed (re)start leaves the engine stopped
		if m := badTunnelRE.FindStringSubmatch(err.Error()); m != nil {
			if i := h.wantedIndex(m[1]); i >= 0 {
				h.failLocked(m[1], err.Error())
				continue
			}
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
		e, err := h.newEngine(cfg)
		if err != nil {
			return err
		}
		if p, ok := e.(interface{ OnPoolFail(func(string)) }); ok && h.poolFail != nil {
			p.OnPoolFail(h.poolFail)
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
	cfg := config.Config{WorkDir: h.workDir, Default: h.selected, BlockQUIC: h.blockQUIC, BlockSTUN: h.blockSTUN, BlockIPv6: h.blockIPv6, Stats: h.stats, TLSFingerprint: h.tlsPrint, TLSFragment: h.tlsFrag, TLSRecordFragment: h.tlsRecord, Inbound: inbound,
		DNS: config.DNS{Type: h.dnsType, Remote: h.dnsServer, Port: h.dnsPort, Path: h.dnsPath, FakeIP: h.fakeIP, FakeIPRange: h.fakeRange, Fallback: h.dnsMore, Direct: h.dnsDirect}, Log: config.Log{Level: "info"}}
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
		cl := config.List{ID: l.ID, Name: l.Name, Action: l.Action, Programs: l.Programs, Binary: l.Binary, Match: l.Match}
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
var secretInLog = regexp.MustCompile(`(?i)(password=|Proxy-Authorization=).*`)

// redactLog hides the credentials in an engine log line.
func redactLog(s string) string { return secretInLog.ReplaceAllString(s, "${1}[hidden]") }

// pump re-reads the engine when it reports something, and keeps its log lines.
func (h *host) pump(e Engine) {
	for ev := range e.Events() {
		switch ev.Kind {
		case status.EventLog:
			h.mu.Lock()
			h.logs = append(h.logs, redactLog(ev.Message))
			if len(h.logs) > logLines {
				h.logs = append(h.logs[:0], h.logs[len(h.logs)-logLines:]...)
			}
			h.mu.Unlock()
		case status.EventTunnel:
			h.sync(e)
		}
	}
}

// sync reads the engine's status into the views. A tunnel the engine reports
// failed is final: it is dropped from the wanted set now, so no later reload
// brings its credentials back.
func (h *host) sync(e Engine) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.eng != e {
		return
	}
	h.syncLocked()
}

func (h *host) syncLocked() {
	if h.eng == nil {
		return
	}
	for _, ts := range h.eng.Status().Tunnels {
		if h.wantedIndex(ts.ID) < 0 {
			continue
		}
		v := h.viewLocked(ts.ID)
		switch ts.State {
		case status.StateReady:
			// No session to prove the server answers: say Ready, not Connected. Only the
			// selected tunnel is shown as in use; the others are loaded but idle.
			v.err, v.need = "", ""
			if ts.ID == h.selected {
				v.state = api.Ready
			} else {
				v.state = api.Disconnected
			}
		case status.StateConnected:
			v.state, v.err, v.need, v.wasConnected = api.Connected, "", "", true
			if ts.Info != nil {
				v.local = ""
				if len(ts.Info.IPv4) > 0 {
					v.local, _, _ = strings.Cut(ts.Info.IPv4[0], "/")
				}
				v.remote, _, _ = net.SplitHostPort(ts.Info.Server)
				if !ts.Info.Since.IsZero() {
					v.since = ts.Info.Since
				}
			}
		case status.StateNeedsAuth:
			v.state, v.need = api.NeedsAuth, "auth"
		case status.StateFailed:
			h.failLocked(ts.ID, ts.Error)
		case status.StateConnecting:
			v.state, v.need = api.Connecting, ""
			if v.wasConnected {
				v.state = api.Reconnecting
			}
		}
	}
}

// snapshot is a tunnel's state for the API, read from the engine first.
func (h *host) snapshot(id string) view {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	if v := h.views[id]; v != nil {
		return *v
	}
	return view{state: api.Disconnected}
}

// engineStatus is what the status page needs.
func (h *host) engineStatus() (running bool, connected int, warnings []string, err string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncLocked()
	// What carries traffic: OpenVPN sessions that are up, and the selected tunnel if it is ready.
	for _, w := range h.wanted {
		if v := h.views[w.id]; v != nil && (v.state == api.Connected || v.state == api.Ready) {
			connected++
		}
	}
	return h.eng != nil, connected, slices.Clone(h.warns), h.err
}

// tunnelsRunning reports whether any tunnel is wanted.
func (h *host) tunnelsRunning() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.wanted) > 0
}

// note adds a line to the log (auto select's decisions).
func (h *host) note(msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, msg)
	if len(h.logs) > logLines {
		h.logs = append(h.logs[:0], h.logs[len(h.logs)-logLines:]...)
	}
}

// carried is the bytes the engine has carried (a total that only grows while it runs), or false while it is stopped or not counting.
func (h *host) carried() (int64, bool) {
	h.mu.Lock()
	eng := h.eng
	h.mu.Unlock()
	if c, ok := eng.(interface{ Carried() (int64, bool) }); ok {
		return c.Carried()
	}
	return 0, false
}

func (h *host) logLines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.logs)
}

// close stops the engine (its tun goes away) and applies nothing afterwards.
func (h *host) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.timer != nil {
		h.timer.Stop()
	}
	h.discardLocked()
}

const (
	testURL = "http://captive.apple.com/hotspot-detect.html"
	// An OpenVPN endpoint resolves a hostname with the engine's own DNS, which goes through the selected tunnel: a test
	// by name would depend on which tunnel is selected. An address needs no lookup.
	testURLOpenVPN = "http://1.1.1.1/generate_204"
	// hostTestTimeout is one try's limit when the caller gives none. Above sing-box's 5s connect timeout, so a name whose first address
	// is blocked can still be reached on the next one.
	hostTestTimeout = 10 * time.Second
	testParallelism = 10
	// testRetryGap is the least time from the start of a failed test to the start of its second try (a timeout has used more
	// already), and testRetryJitter the most added to it at random: tests that failed together (a burst of handshakes to one CDN
	// address reset at once) try again spread out, not as a second burst.
	testRetryGap    = 3 * time.Second
	testRetryJitter = 3 * time.Second
)

// retryable is whether a failed test is worth one more try (see testCtx).
// retryWait is how long a test that failed after took waits before its second try: up to testRetryGap from its start, plus a
// random part of testRetryJitter.
func retryWait(took time.Duration) time.Duration {
	return max(testRetryGap-took, 0) + rand.N(testRetryJitter)
}

func retryable(err error) bool {
	m := strings.ToLower(err.Error())
	for _, no := range []string{"refused by the server", "not loaded", "isn't running", "is not loaded"} {
		if strings.Contains(m, no) {
			return false
		}
	}
	return true
}

// isReset is whether err is a connection reset or an early end of the stream: a failure worth one more try.
func isReset(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "connection reset") || strings.Contains(m, "unexpected eof") || strings.HasSuffix(m, ": eof")
}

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
