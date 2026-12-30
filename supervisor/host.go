package supervisor

import (
	"context"
	"encoding/json"
	"log"
	"net/netip"
	"reflect"
	"slices"
	"sync"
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
	Threat   bool               // what it refuses is reported as a threat (api.ListSpec.Threat)
	IPs      bool               // the list holds addresses (config.List.IPs)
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
//   - Credentials stay in memory while a tunnel is wanted. The snapshot's own copy, which a test of a tunnel that isn't loaded signs in
//     with (host_beside.go), stays while the VPN is on.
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
	dialFail    func(id string) // told when a connection fails through the default tunnel or a member of the auto select pool; set before the engine starts
	workDir     string
	settle      time.Duration
	testTimeout time.Duration
	// testStop ends the tests that run now when the VPN is turned off (a new one is made for the next run): a test holds a dial through the
	// engine, and an engine that is closing must not wait for it.
	testStop   context.Context
	testCancel context.CancelFunc
	inbound    config.Inbound // zero: the tun; a test runs the proxy (a tun needs root)
	proxy      config.Inbound // the snapshot's local proxy: Mode "proxy" in the tun's place, "tun" beside it, zero for none
	proxyErr   string         // why the proxy beside the tun could not listen: the engine runs without it until its settings change or the VPN is turned on again
	sysDNS     SystemDNS      // nil: the system's resolvers are left alone

	mu        sync.Mutex
	vpnOn     bool
	selected  string          // the core ID of the default tunnel; "" for none
	pool      *config.Pool    // auto select's per-connection set sharing the default route; nil for none
	blockQUIC bool            // refuse QUIC no list matched
	blockSTUN bool            // refuse STUN
	blockDNS  bool            // refuse encrypted DNS (config.Config.BlockDNSBypass)
	blockIPv6 bool            // refuse IPv6
	exclude   []string        // Android applications the tun leaves out (config.Config.ExcludeApps)
	ordered   bool            // lists apply in their order and route the LAN (config.Config.Ordered)
	stats     bool            // count the bytes the engine carries (config.Config.Stats); a tracker is only attached as the engine starts
	stopFirst bool            // the VPN went off since the engine was last applied: on again right after is a new connection, not a reload
	vpnSince  time.Time       // when the VPN switch was turned on; zero while it is off
	tlsPrint  string          // config.Config.TLSFingerprint
	tlsFrag   bool            // config.Config.TLSFragment
	tlsRecord bool            // config.Config.TLSRecordFragment
	dns       config.DNS      // the resolvers and how names are answered (config.Config.DNS)
	tunStack  string          // config.Inbound.Stack (tun mode)
	tunMTU    int             // config.Inbound.MTU (tun mode)
	tunExcl   []string        // config.Config.TunExclude
	udpNAT    config.UDPNAT   // config.Config.UDPNAT
	warp      *config.Warp    // config.Config.Warp
	warpID    string          // the tunnel that is WARP itself, if any
	final     api.FinalSpec   // where traffic no list matches goes; the tunnel is named, like a list's
	wanted    []*wantedTunnel // the tunnels the engine loads
	waiting   map[string]string
	views     map[string]*view
	lists     []hostList
	eng       Engine
	specs     map[string]api.TunnelSpec // every tunnel of the snapshot, sign-ins included, for tests beside the engine; nil while the VPN is off
	refused   map[string]refusal        // sign-ins a test beside the engine found refused
	scan      *warpScan                 // a search for a WARP address that runs (warpscan.go)
	timer     *time.Timer
	logs      []api.LogLine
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
	h.vpnOn, h.proxyErr = on, ""
	h.vpnSince = time.Time{}
	if on {
		h.vpnSince = time.Now()
	}
	if !on {
		h.stopFirst = true
		h.testCancel()
		h.testStop, h.testCancel = context.WithCancel(context.Background())
		for _, w := range h.wanted {
			w.options = nil
		}
		h.wanted = nil
		h.specs = nil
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

// setDNS chooses how names are resolved; a change of only the resolvers is swapped in the running engine, any other restarts it.
func (h *host) setDNS(d config.DNS) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if reflect.DeepEqual(h.dns, d) {
		return
	}
	h.dns = d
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

// setProxy makes the engine listen as a local proxy instead of opening the tun, or beside it (nil: the tun alone); a change restarts the
// engine.
func (h *host) setProxy(p *api.ProxySpec) {
	var in config.Inbound
	if p != nil {
		in = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: p.Port, HTTPPort: p.HTTPPort, User: p.User, Pass: p.Pass}
		if p.LAN {
			in.Listen = "0.0.0.0"
		}
		if p.Tun {
			in.Mode = "tun"
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proxy == in {
		return
	}
	h.proxy, h.proxyErr = in, ""
	h.scheduleLocked()
}

// inboundLocked is how traffic enters: the snapshot's local proxy when it asked for one, else what the host was built with.
func (h *host) inboundLocked() config.Inbound {
	if h.proxy.Mode == "proxy" || (h.proxy.Mode == "tun" && h.proxyErr == "") {
		return h.proxy
	}
	return h.inbound
}

// proxyError is why the proxy beside the tun is not running, or "".
func (h *host) proxyError() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.proxyErr
}

// setTun chooses how the tun carries packets; a change restarts the engine.
func (h *host) setTun(stack string, mtu int, exclude []string, nat config.UDPNAT) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tunStack == stack && h.tunMTU == mtu && slices.Equal(h.tunExcl, exclude) && h.udpNAT == nat {
		return
	}
	h.tunStack, h.tunMTU, h.tunExcl, h.udpNAT = stack, mtu, slices.Clone(exclude), nat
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

// setBlockDNSBypass turns the rules that refuse encrypted DNS on or off; a change restarts the engine.
func (h *host) setBlockDNSBypass(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.blockDNS == on {
		return
	}
	h.blockDNS = on
	h.scheduleLocked()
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

// setExcludeApps sets the Android applications the tun leaves out; a change restarts the engine (the VPN is set up anew).
func (h *host) setExcludeApps(apps []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.Equal(h.exclude, apps) {
		return
	}
	h.exclude = slices.Clone(apps)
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

// setWarp puts Cloudflare WARP after or before the servers, or (nil) takes it out, and reports whether that changed anything; a change
// restarts the engine.
func (h *host) setWarp(w *config.Warp) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if reflect.DeepEqual(h.warp, w) {
		return false
	}
	h.warp = w
	h.scheduleLocked()
	return true
}

// setWarpID says which tunnel is WARP itself ("" for none).
func (h *host) setWarpID(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.warpID = id
}

// warpWanted is the WARP the running VPN has, nil for none.
func (h *host) warpWanted() *config.Warp {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.vpnOn {
		return nil
	}
	return h.warp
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
