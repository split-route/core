package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/speedtest"
	"github.com/split-route/core/status"
	"github.com/split-route/core/warp"
)

// State is a tunnel's state as the app shows it.
type State string

const (
	Disconnected State = "disconnected"
	Connecting   State = "connecting"
	NeedsAuth    State = "needs_auth" // waiting for credentials from the app
	Connected    State = "connected"
	// Ready is a tunnel with no session of its own (VLESS, Trojan, ...): the
	// engine runs it and traffic can use it, but nothing has proven the server
	// answers. Shown as "Ready", never as "Connected".
	Ready        State = "ready"
	Reconnecting State = "reconnecting"
	Failed       State = "failed" // stopped for the reason in Error (bad credentials, a start that failed)
)

// ProtocolOpenVPN is the one protocol whose tunnel is a profile, not options.
const ProtocolOpenVPN = "openvpn"

// ProtocolOpenConnect is a login session like OpenVPN whose tunnel is options (the server, the flavor): the sign-in is
// Username and Password in the spec, used and dropped, never part of the options.
const ProtocolOpenConnect = "openconnect"

// ProtocolSSTP, ProtocolIKEv2 and ProtocolIKEv1 take their sign-in the way OpenConnect does.
const (
	ProtocolSSTP  = "sstp"
	ProtocolIKEv2 = "ikev2"
	ProtocolIKEv1 = "ikev1"
)

// SignInBeside is whether the protocol's tunnel is options with the sign-in sent beside them (Username and Password).
func SignInBeside(protocol string) bool {
	return protocol == ProtocolOpenConnect || protocol == ProtocolSSTP || protocol == ProtocolIKEv2 || protocol == ProtocolIKEv1
}

// Credentials are kept in the daemon's memory only, while a tunnel is wanted.
type Credentials struct {
	User, Pass string
	HaveAuth   bool
}

// Snapshot is everything the daemon needs to run the network layer. The app
// owns the settings and sends the whole desired state on every change, and
// again whenever Status.BootID changes (the daemon restarted and remembers
// nothing). Sending the same snapshot twice changes nothing.
type Snapshot struct {
	// VPN is whether the user wants the VPN on. Off stops the engine and drops
	// every tunnel's credentials.
	VPN bool `json:"vpn"`
	// ListsOn is whether the lists are applied (routing). Off, only the default route is left: it still
	// sends everything where Final says.
	ListsOn bool `json:"lists_on"`
	// Selected is the ID of the tunnel that carries all traffic no list names.
	Selected string `json:"selected,omitempty"`
	// Final is where traffic no list matches goes: direct, block, or a tunnel (Tunnel empty: the selected one). The
	// zero value is the selected tunnel. It applies whether or not the lists do.
	Final FinalSpec `json:"final,omitempty"`
	// BlockQUIC refuses QUIC that no list matched, so browsers use TCP, where names can be read. Ignored while ListsOn is false.
	BlockQUIC bool `json:"block_quic,omitempty"`
	// BlockSTUN refuses STUN (WebRTC's way of learning a public address), so a browser can't show the real address
	// while its traffic goes through a tunnel. It applies whether or not the lists do.
	BlockSTUN bool `json:"block_stun,omitempty"`
	// BlockDNSBypass refuses the encrypted DNS that applications ask by themselves (config.Config.BlockDNSBypass), lists on or off. Only
	// with the tun. API rev 55: an older service ignores it.
	BlockDNSBypass bool `json:"block_dns_bypass,omitempty"`
	// Stats makes the engine count the bytes it carries (command stats). Turning it on while connected restarts the engine once.
	Stats bool `json:"stats,omitempty"`
	// Usage records which program, site and server the traffic belonged to (command usage). Off, what was recorded is deleted. API rev 49:
	// an older service ignores it.
	Usage bool `json:"usage,omitempty"`
	// BlockIPv6 refuses IPv6 (the tun carries IPv4 only, so IPv6 would go around it); apps' AAAA lookups are answered empty.
	BlockIPv6 bool `json:"block_ipv6,omitempty"`
	// TLSFingerprint makes vless, vmess and trojan tunnels' TLS handshake look like this browser's (config.TLSFingerprints);
	// a tunnel that chose one keeps it. Empty: each tunnel's own.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// TLSFragment and TLSRecordFragment split the TLS handshake of vless, vmess and trojan tunnels into several TCP packets or TLS
	// records (config.Config). API rev 30: an older service ignores them.
	TLSFragment       bool `json:"tls_fragment,omitempty"`
	TLSRecordFragment bool `json:"tls_record_fragment,omitempty"`
	// Latency says how the default tunnel's latency is measured; nil is the defaults. API rev 32.
	Latency *LatencySpec `json:"latency,omitempty"`
	// Auto, when set, makes the service choose the default tunnel among its members (testing, scheduling, switching). Selected is
	// then only where it starts, and a repeated snapshot never moves a pick the service made. API rev 31: an older service ignores it.
	Auto *AutoSpec `json:"auto,omitempty"`
	// Retry names tunnels that failed and may be tried again because the user
	// asked: IDs, or "*" for all. A failed tunnel is never retried without it
	// (retrying bad credentials locks accounts).
	Retry []string `json:"retry,omitempty"`
	// LoadAll loads every tunnel, OpenVPN ones included, which are otherwise loaded only when selected or named by a
	// list: for the app's connectivity test, which measures them all. A failed tunnel stays failed (see Retry).
	LoadAll bool `json:"load_all,omitempty"`
	// KillSwitch blocks all traffic that isn't the engine's while the VPN is on, so a dropped tunnel
	// can't leak; KillSwitchLAN keeps the local network reachable meanwhile.
	// DNS is how the tunnel's own lookups are made and Tun how the tun carries packets; nil is the default of each (UDP to
	// 1.1.1.1, the system stack). API rev 24: a service older than that ignores both.
	DNS *DNSSpec `json:"dns,omitempty"`
	Tun *TunSpec `json:"tun,omitempty"`
	// Proxy runs a local SOCKS and HTTP proxy in place of the tun. API rev 29: a service older than that ignores it and runs the tun.
	Proxy *ProxySpec `json:"proxy,omitempty"`
	// Warp puts Cloudflare WARP after or before the servers. API rev 48: an older service ignores it.
	Warp          *WarpSpec `json:"warp,omitempty"`
	KillSwitch    bool      `json:"kill_switch,omitempty"`
	KillSwitchLAN bool      `json:"kill_switch_lan,omitempty"`
	// KillSwitchAlways keeps the kill switch's block while the VPN is switched off too. API rev 48: an older service lifts it then.
	KillSwitchAlways bool `json:"kill_switch_always,omitempty"`
	// KillSwitchFrom are this machine's own addresses in other VPNs (config.ValidOtherVPN): the kill switch lets what leaves from them
	// pass. macOS only. API rev 53: an older service blocks that traffic.
	KillSwitchFrom []string     `json:"kill_switch_from,omitempty"`
	Tunnels        []TunnelSpec `json:"tunnels"`
	Lists          []ListSpec   `json:"lists"`
	// Ordered applies Lists in their order, the first that matches deciding, and keeps no rule of its own for the local network: a
	// list sends it where the person wants (config.Config.Ordered). Unset: block lists, then direct, then tunnel ones, after the LAN
	// kept direct. API rev 38.
	Ordered bool `json:"ordered,omitempty"`
	// ExcludeApps are Android applications (package names) the VPN leaves out: their traffic never enters the tun. Other systems
	// ignore it. API rev 39.
	ExcludeApps []string `json:"exclude_apps,omitempty"`
}

// WarpSpec is the WARP connection: how it is used, and an account's keys (warp.Keys).
type WarpSpec struct {
	warp.Settings
	Keys []byte `json:"keys"`
}

// Config is w as the engine takes it; nil for nil.
func (w *WarpSpec) Config() (*config.Warp, error) {
	if w == nil {
		return nil, nil
	}
	return w.Settings.Config(w.Keys)
}

// FinalSpec is the route of everything no list matches. Tunnel is a tunnel's name (case-insensitive), like a list's.
type FinalSpec struct {
	Action rules.Action `json:"action,omitempty"` // direct, block or tunnel; empty means tunnel
	Tunnel string       `json:"tunnel,omitempty"`
}

// DNSResolver is one resolver of a DNSSpec list, in the spelling of DNSSpec's own Type, Server, Port and Path.
type DNSResolver struct {
	Type   string `json:"type,omitempty"`
	Server string `json:"server,omitempty"`
	Port   int    `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Config is r as the engine's resolver.
func (r DNSResolver) Config() config.Resolver {
	return config.Resolver{Type: r.Type, Server: r.Server, Port: uint16(r.Port), Path: r.Path}
}

// validate is what Snapshot.Validate asks of a listed resolver: what the primary one gets, and the system one only in a direct list.
func (r DNSResolver) validate(allowSystem bool) error {
	if r.Port < 0 || r.Port > 65535 {
		return fmt.Errorf("dns port %d must be from 1 to 65535, or 0 for the protocol's own", r.Port)
	}
	if err := r.Config().Validate(allowSystem); err != nil {
		return err
	}
	if r.Server != "" {
		if a, err := netip.ParseAddr(r.Server); err == nil {
			if a.String() != r.Server || !config.ValidResolverIP(r.Server) {
				return fmt.Errorf("dns server %q must be an IP address in its canonical form (no zone, loopback, multicast or link-local address), or a name", r.Server)
			}
		} else if r.Server != strings.ToLower(r.Server) {
			return fmt.Errorf("dns server %q must be an IP address in its canonical form, or a lower-case name", r.Server)
		}
	}
	return nil
}

// DNSSpec is the resolver the tunnels use for what applications ask. Type is "tcp", "tls", "https" or "quic" ("" is UDP, the
// default: "udp" is not a second spelling of it), Server an IP address in its canonical text ("" is 1.1.1.1). The encrypted
// types check the resolver's certificate for its address.
type DNSSpec struct {
	Type   string `json:"type,omitempty"`
	Server string `json:"server,omitempty"`
	// FakeIP answers names that resolve through a tunnel with fake addresses (see config.DNS.FakeIP); off by default. FakeIPRange is the
	// IPv4 range they come from: a canonical CIDR from /8 to /16 that overlaps no private or reserved range; "" is 198.18.0.0/15.
	// API rev 27: an older service has no fake addresses.
	FakeIP      bool   `json:"fake_ip,omitempty"`
	FakeIPRange string `json:"fake_ip_range,omitempty"`
	// Port is the resolver's port (0: the protocol's own) and Path the DoH path ("": /dns-query). Server may also be a lower-case
	// name, which the bootstrap resolver looks up. API rev 28: an older service accepts only an address, on the protocol's own port.
	Port int    `json:"port,omitempty"`
	Path string `json:"path,omitempty"`
	// Fallback are more resolvers for the tunnels, asked after the one above when it fails or is slow, in this order. Direct are the
	// resolvers for names that resolve on the physical network, in order: empty is the system's own (Type "system": the servers set
	// on the physical interface, then the system resolver). At most config.MaxResolvers in a list, none twice.
	// API rev 37: an older service has one resolver for the tunnels and uses the system resolver for direct names.
	Fallback []DNSResolver `json:"fallback,omitempty"`
	Direct   []DNSResolver `json:"direct,omitempty"`
	// Hosts, MDNS, NoCache, CacheSize and Stale are config.DNS's. API rev 47: an older service ignores them.
	Hosts     []config.Host `json:"hosts,omitempty"`
	MDNS      bool          `json:"mdns,omitempty"`
	NoCache   bool          `json:"no_cache,omitempty"`
	CacheSize int           `json:"cache_size,omitempty"`
	Stale     bool          `json:"stale,omitempty"`
}

// Config is d as the engine's settings.
func (d DNSSpec) Config() config.DNS {
	c := config.DNS{Type: d.Type, Remote: d.Server, Port: uint16(d.Port), Path: d.Path, FakeIP: d.FakeIP, FakeIPRange: d.FakeIPRange,
		Hosts: d.Hosts, MDNS: d.MDNS, NoCache: d.NoCache, CacheSize: d.CacheSize, Stale: d.Stale}
	for _, r := range d.Fallback {
		c.Fallback = append(c.Fallback, r.Config())
	}
	for _, r := range d.Direct {
		c.Direct = append(c.Direct, r.Config())
	}
	return c
}

// TunSpec is how the tun carries packets: Stack "gvisor" or "mixed" ("" is the system stack, the default) and an MTU of 0
// (the engine's default) or 1280 to 9000.
type TunSpec struct {
	Stack string `json:"stack,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
	// Exclude are networks the tun leaves out (config.ValidTunExclude): their traffic goes out directly, unseen by the lists, and the
	// kill switch lets it pass.
	Exclude []string `json:"exclude,omitempty"`
	// How UDP flows are kept. API rev 47: an older service keeps them the default way.
	config.UDPNAT
}

// ProxySpec is the local proxy that replaces the tun, or with Tun runs beside it: Port 1024 to 65535; LAN listens on every address instead
// of the loopback one. User and Pass go together, or are both empty: a LAN proxy with no login serves private addresses only. They travel in requests: never log or put them in an error.
type ProxySpec struct {
	Port int `json:"port"` // SOCKS and HTTP
	// HTTPPort serves HTTP alone as well, on a port of its own; 0 is none. API rev 48: an older service ignores it.
	HTTPPort int    `json:"http_port,omitempty"`
	LAN      bool   `json:"lan,omitempty"`
	Tun      bool   `json:"tun,omitempty"`
	User     string `json:"user,omitempty"`
	Pass     string `json:"pass,omitempty"`
}

// MaxProxyCredential is the longest user name or password of the local proxy, in bytes.
const MaxProxyCredential = 128

// TunnelSpec is one tunnel. An OpenVPN tunnel carries its profile text and the
// daemon builds the engine's options from it; any other protocol carries the
// engine's options, which the core refuses if they could read a file or steer
// the engine's own traffic. Username, Password and KeyPassword (the passphrase of an encrypted private key in the
// profile) are used and dropped.
type TunnelSpec struct {
	ID        string          `json:"id"` // "t12": the app's row ID
	Name      string          `json:"name"`
	Protocol  string          `json:"protocol"`
	Profile   string          `json:"profile,omitempty"`
	Options   json.RawMessage `json:"options,omitempty"`
	NeedsAuth bool            `json:"needs_auth,omitempty"`
	Username  string          `json:"username,omitempty"`
	Password  string          `json:"password,omitempty"`
	// Via is the ID of another tunnel of the snapshot this one connects to its own server through (a chain; see core/chain.go).
	// API rev 25: a service older than that ignores it, so the app never sends it to one.
	Via string `json:"via,omitempty"`
	// KeyPassword opens the profile's encrypted client key. The engine is given the plain key, in memory only.
	KeyPassword string `json:"key_password,omitempty"`
	// NoServerDNS makes an OpenVPN tunnel ignore the DNS resolvers its server pushes and use the snapshot's dns setting instead (still
	// inside the tunnel). The default asks the pushed ones while there are any. API rev 26: an older service always uses the dns setting.
	NoServerDNS bool `json:"no_server_dns,omitempty"`
	// Warp: the server is Cloudflare WARP itself, whose Protocol and Options were made from an account's keys. API rev 48.
	Warp bool `json:"warp,omitempty"`
}

// List formats: how a ListSpec carries its entries.
const (
	FormatCustom  = "custom"  // Entries, canonical lines
	FormatImport  = "import"  // Text: a downloaded list (plain entries, hosts file, domain set)
	FormatRelease = "release" // Text: a release list file
	FormatRules   = "rules"   // Rules: a rule built from fields (domain, domain_suffix, port, process_name, ...)
	FormatRuleSet = "ruleset" // Data: a sing-box binary rule-set, an imported .srs or JSON source, used as it is
)

// ListSpec is one list, in config order. Tunnel is a tunnel's name (empty: the
// default tunnel).
type ListSpec struct {
	Name    string           `json:"name"`
	Action  rules.Action     `json:"action"`
	Tunnel  string           `json:"tunnel,omitempty"`
	Format  string           `json:"format,omitempty"` // "" is custom
	Entries []string         `json:"entries,omitempty"`
	Text    string           `json:"text,omitempty"`
	Rules   *config.RuleSpec `json:"rules,omitempty"` // FormatRules
	Data    []byte           `json:"data,omitempty"`  // FormatRuleSet: base64 in the JSON
	// Threat is whether what this block list refuses is a threat, which the status then reports (Status.Threats).
	Threat bool `json:"threat,omitempty"`
}

// RuleSetInfo is the answer to "check_ruleset": the rule-set as the engine will read it (binary), and how many rules it has.
type RuleSetInfo struct {
	Data  []byte `json:"data"`
	Rules int    `json:"rules"`
}

const (
	MaxTunnels = 2000
	MaxLists   = 500
	maxName    = 64
)

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate refuses what the engine must never be asked: odd IDs (they become
// tags and file names), duplicates, and shapes that don't belong together.
func (s Snapshot) Validate() error {
	if !config.ValidTLSFingerprint(s.TLSFingerprint) {
		return fmt.Errorf("tls fingerprint %q is not one of %s", s.TLSFingerprint, strings.Join(config.TLSFingerprints, ", "))
	}
	if d := s.DNS; d != nil {
		if !slices.Contains([]string{"", "tcp", "tls", "https", "quic", "h3"}, d.Type) {
			return fmt.Errorf("dns type %q is not one of tcp, tls, https, quic, h3 (UDP is the empty type)", d.Type)
		}
		// The canonical text of a resolver address the core accepts (no zone, not loopback, unspecified, multicast, link-local or
		// IPv4-mapped): what the app stores, so the app and the service accept the same values.
		if err := config.ValidFakeIPRange(d.FakeIPRange); err != nil {
			return err
		}
		if d.Server != "" {
			if a, err := netip.ParseAddr(d.Server); err == nil {
				if a.String() != d.Server || !config.ValidResolverIP(d.Server) {
					return fmt.Errorf("dns server %q must be an IP address in its canonical form (no zone, loopback, multicast or link-local address), or a name", d.Server)
				}
			} else if !config.ValidResolverHost(d.Server) {
				return fmt.Errorf("dns server %q must be an IP address in its canonical form, or a lower-case name (no port or path: they are separate fields)", d.Server)
			}
		}
		if d.Port < 0 || d.Port > 65535 {
			return fmt.Errorf("dns port %d must be from 1 to 65535, or 0 for the protocol's own", d.Port)
		}
		if !config.ValidResolverPath(d.Path) || (d.Path != "" && !config.HasDNSPath(d.Type)) {
			return fmt.Errorf("dns path %q must be empty, or an absolute path with no query, for an https or h3 resolver", d.Path)
		}
		for _, l := range []struct {
			list        []DNSResolver
			allowSystem bool
		}{{d.Fallback, false}, {d.Direct, true}} {
			rs := make([]config.Resolver, len(l.list))
			for i, r := range l.list {
				if err := r.validate(l.allowSystem); err != nil {
					return err
				}
				rs[i] = r.Config()
			}
			if err := config.ValidateResolvers(rs, l.allowSystem); err != nil {
				return err
			}
		}
	}
	if _, err := s.Warp.Config(); err != nil {
		return err
	}
	if d := s.DNS; d != nil {
		if err := config.ValidateHosts(d.Hosts); err != nil {
			return err
		}
		if err := config.ValidateDNSCache(d.NoCache, d.Stale, d.CacheSize); err != nil {
			return err
		}
	}
	fakeRange := ""
	if s.DNS != nil {
		fakeRange = s.DNS.FakeIPRange
	}
	if err := config.ValidOtherVPN(s.KillSwitchFrom, fakeRange); err != nil {
		return err
	}
	if t := s.Tun; t != nil {
		if err := t.UDPNAT.Validate(); err != nil {
			return err
		}
		if !slices.Contains([]string{"", "gvisor", "mixed"}, t.Stack) {
			return fmt.Errorf("tun stack %q is not gvisor or mixed (the system stack is the empty one)", t.Stack)
		}
		if t.MTU != 0 && (t.MTU < 1280 || t.MTU > config.MaxTunMTU) {
			return fmt.Errorf("tun mtu %d must be 0 or from 1280 to %d", t.MTU, config.MaxTunMTU)
		}
		if err := config.ValidTunExclude(t.Exclude, fakeRange); err != nil {
			return err
		}
	}
	if p := s.Proxy; p != nil {
		if p.Port < 1024 || p.Port > 65535 {
			return fmt.Errorf("proxy port %d must be from 1024 to 65535", p.Port)
		}
		if h := p.HTTPPort; h != 0 && (h < 1024 || h > 65535 || h == p.Port) {
			return fmt.Errorf("proxy http port %d must be from 1024 to 65535 and not the other one", h)
		}
		if (p.User == "") != (p.Pass == "") {
			return errors.New("proxy user and password go together")
		}
		if strings.Contains(p.User, ":") {
			return errors.New("the proxy user name has no colon: HTTP logins split at the first one")
		}
		for _, c := range []string{p.User, p.Pass} {
			if len(c) > MaxProxyCredential || strings.ContainsFunc(c, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				return fmt.Errorf("proxy user and password are at most %d bytes with no control characters", MaxProxyCredential)
			}
		}
		if s.KillSwitch && !p.Tun {
			return errors.New("the kill switch guards the tun: it is not available with the local proxy")
		}
	}
	if len(s.Tunnels) > MaxTunnels {
		return fmt.Errorf("%d tunnels; the limit is %d", len(s.Tunnels), MaxTunnels)
	}
	if len(s.Lists) > MaxLists {
		return fmt.Errorf("%d lists; the limit is %d", len(s.Lists), MaxLists)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, t := range s.Tunnels {
		key := strings.ToLower(t.Name)
		switch {
		case !idRE.MatchString(t.ID):
			return fmt.Errorf("tunnel id %q: lowercase letters, digits, - and _ (1-32 characters)", t.ID)
		case t.Name == "" || len(t.Name) > maxName:
			return fmt.Errorf("tunnel %s: name must be 1-%d characters", t.ID, maxName)
		case ids[t.ID]:
			return fmt.Errorf("tunnel id %q sent twice", t.ID)
		case names[key]:
			return fmt.Errorf("tunnel name %q sent twice", t.Name)
		case t.Protocol == "":
			return fmt.Errorf("tunnel %q has no protocol", t.Name)
		case t.Protocol == ProtocolOpenVPN && t.Profile == "":
			return fmt.Errorf("tunnel %q: an OpenVPN tunnel needs its profile", t.Name)
		case t.Protocol != ProtocolOpenVPN && len(t.Options) == 0:
			return fmt.Errorf("tunnel %q: a %s tunnel needs its options", t.Name, t.Protocol)
		}
		ids[t.ID], names[key] = true, true
	}
	chain := make([]config.ChainNode, len(s.Tunnels))
	for i, t := range s.Tunnels {
		chain[i] = config.ChainNode{ID: t.ID, Protocol: t.Protocol, Via: t.Via}
	}
	if err := config.CheckChains(chain); err != nil {
		return err
	}
	if s.Selected != "" && !ids[s.Selected] {
		return fmt.Errorf("the selected tunnel %q is not in the snapshot", s.Selected)
	}
	switch f := s.Final; {
	case f.Action != "" && f.Action != rules.Direct && f.Action != rules.Block && f.Action != rules.Tunnel:
		return fmt.Errorf("final route: action must be direct, block or tunnel, not %q", f.Action)
	case f.Tunnel != "" && f.Action != rules.Tunnel:
		return fmt.Errorf("final route: only the tunnel action can name a tunnel")
	case len(f.Tunnel) > maxName:
		return fmt.Errorf("final route: tunnel name longer than %d characters", maxName)
	}
	lists := map[string]bool{}
	for _, l := range s.Lists {
		switch {
		case l.Name == "" || len(l.Name) > maxName:
			return fmt.Errorf("list name %q: 1-%d characters", l.Name, maxName)
		case lists[l.Name]:
			return fmt.Errorf("list %q sent twice", l.Name)
		case l.Action != rules.Direct && l.Action != rules.Block && l.Action != rules.Tunnel:
			return fmt.Errorf("list %q: action must be direct, block or tunnel, not %q", l.Name, l.Action)
		case l.Tunnel != "" && l.Action != rules.Tunnel:
			return fmt.Errorf("list %q: only a tunnel list can name a tunnel", l.Name)
		case l.Format != "" && l.Format != FormatCustom && l.Format != FormatImport && l.Format != FormatRelease && l.Format != FormatRules && l.Format != FormatRuleSet:
			return fmt.Errorf("list %q: unknown format %q", l.Name, l.Format)
		case l.Format == FormatRules && l.Rules == nil:
			return fmt.Errorf("list %q: a rules list needs its rules", l.Name)
		case l.Format == FormatRuleSet && len(l.Data) == 0:
			return fmt.Errorf("list %q: a rule-set list needs its rule-set", l.Name)
		case len(l.Data) > config.MaxRuleSetBytes:
			return fmt.Errorf("list %q: the rule-set is larger than %d MB", l.Name, config.MaxRuleSetBytes>>20)
		}
		lists[l.Name] = true
	}
	if s.Latency != nil {
		if err := s.Latency.validate(); err != nil {
			return err
		}
	}
	if s.Auto != nil {
		if s.Proxy != nil && !s.Proxy.Tun {
			return errors.New("auto select moves the tun's default route: it is not available with the local proxy")
		}
		if err := s.Auto.validate(s.Tunnels); err != nil {
			return err
		}
	}
	return nil
}

// TunnelStatus is a tunnel's live state. The daemon never returns credentials.
type TunnelStatus struct {
	State    State     `json:"state"`
	Error    string    `json:"error,omitempty"`
	Need     string    `json:"need,omitempty"` // "auth" while State is needs_auth
	LocalIP  string    `json:"local_ip,omitempty"`
	RemoteIP string    `json:"remote_ip,omitempty"`
	Since    time.Time `json:"since,omitzero"`
}

// ListCount is how many entries a list holds.
type ListCount struct {
	Name    string       `json:"name"`
	Action  rules.Action `json:"action"`
	Entries int          `json:"entries"`
}

// LogLine is a line of the engine's log, or a note of the supervisor's, and when it was logged.
type LogLine struct {
	At   time.Time
	Text string
}

// APIRevision is bumped when the app needs something of the service that an older one would silently ignore (a new
// snapshot field, say). The app compares it with the one it needs and says the service must be restarted.
const APIRevision = 55 // 55: block_dns_bypass (an older service ignores it, so encrypted DNS goes on around the lists); 54: IKEv1 tunnels (refused), and ParseLinks on a file's bytes with a certificate password, its sign-ins, OpenVPN profiles and "signed" (an older service reads only text); 53: kill_switch_from (an older service blocks that traffic); 51: TryServers (an older service answers Unimplemented) and CheckNetwork's portal and clock (it never says so); 50: lists[].threat and the status's threats (an older service blocks the same and reports none); 49: usage and Usage (an older service records nothing and answers Unimplemented); 48: warp (an older service ignores it and connects without WARP, so the app says so), a WARP tunnel (tunnels[].warp; refused) with its state in the status, and WarpAccount, WarpInfo, WarpRemove, WarpScan and CheckNetwork (Unimplemented), and proxy.http_port (ignored); 47: rules by network (network_type, wifi_ssid, wifi_bssid, gateway_mac_address; an older service drops the condition, so the app never sends it such a rule), the dhcp resolver (refused), and dns.hosts, mdns, no_cache, cache_size and stale, and the tun's udp_* (ignored); 46: MASQUE and NaiveProxy tunnels, Hysteria2 through a realm, and DNS over HTTP/3 (an older service refuses the snapshot); 45: latency.down (the default server stopped answering while the network works; an older service never says so); 44: SpeedTest and DirectIp (an older service answers Unimplemented); 43: proxy.tun (the proxy beside the tun; an older service runs it in the tun's place) and a LAN proxy with no login (an older service refuses the snapshot); 42: tun.exclude (networks the tun leaves out; an older service keeps them in the VPN), the speed strategy (an older service refuses the snapshot) and SSTP and IKEv2 tunnels; 41: Connections also has the requests that rules refused (blocked; an older service leaves it empty); 40: Connections and CloseConnections (the connections the engine carries; an older service answers Unimplemented); 39: exclude_apps (Android applications the VPN leaves out; an older service puts them in the VPN); 38: ordered (lists apply in the order sent and the LAN is theirs to route; an older service applies block, direct, then tunnel lists and keeps the LAN direct); 37: dns.fallback and dns.direct (lists of resolvers asked in turn: more for the tunnels, and the ones for direct names, whose default is the system's own, asked from the physical interface so the kill switch lets them pass; an older service has one resolver for the tunnels and asks mDNSResponder for direct names); 36: proxy servers' names are asked of public resolvers in turn (UDP, TCP, then DoH and DoT with a fragmented handshake), skipping block-page answers, and bootstrap is gone; 35: Watch also carries auto select's own test results (auto_test), each as it is ready; 34: Watch (status, speeds and a heartbeat pushed to the app) and TestStream (a test's results as they are ready; an older service leaves the app to poll and to wait for Test); 33: auto select's per-connection strategies (round_robin, sticky) and AutoStatus.pooled; 32: latency (the service measures the default tunnel every ten minutes and on a change; an older service leaves the app to measure); 31: auto (the service tests the members and moves the default route; an older service keeps the selected tunnel); 30: tls_fragment and tls_record_fragment (an older service ignores them and sends the handshake whole); 29: proxy (a local SOCKS and HTTP proxy in place of the tun; an older service ignores it and runs the tun); 28: dns.port and dns.path, and dns.server may be a name (an older service accepts only an address on the protocol's own port); 27: dns.fake_ip and dns.fake_ip_range (fake addresses for names that resolve through a tunnel, off by default; an older service has none); 26: an OpenVPN tunnel asks the DNS resolvers its server pushes unless tunnels[].no_server_dns (an older service always uses the dns setting); 25: a tunnel can go through another (tunnels[].via) and a server's options can hold a shadowtls object (an older service would connect directly or refuse the key: the app sends neither to one); 24: dns (type and server of the tunnels' resolver) and tun (stack and MTU) in the snapshot (an older service ignores them); 23: rules can match the sniffed protocol, client and IP version (rules.protocol, client, ip_version: an older service would drop them and match everything else); 22: OpenConnect tunnels (options plus a sign-in in the spec, sent beside them and kept in memory); 21: more protocols (hysteria, socks, http, ssh, snell, WireGuard, and WireGuard files in parse_links), tcp_multi_path allowed; 20: stats has the current connection's totals (session); 19: stats can return the per-second speeds (since_speed); 18: stats is the traffic log by 5-minute bucket (since_bucket), not running counters; 17: stats and connected_since; 16: server_country (the country of each server, offline); 15: route_test and exit_ip, block IPv6; 14: block STUN and a default TLS fingerprint; 13: test methods (tcp, icmp, connect with a URL and a timeout); 12: rules and rule-set lists (check_rules, check_ruleset); 11: keyword, regexp, port, app and process list entries; 10: automatic bootstrap resolver; 9: block QUIC; 8: .srs lists (parse_entries data); 7: key password for an encrypted OpenVPN key; 6: final route; 5: bootstrap resolver; 4: kill switch (3: OpenVPN tunnels are tested by address)

// Status is what the control socket returns for `status`.
type Status struct {
	Version string `json:"version"`
	// APIRev is APIRevision of this service.
	APIRev int `json:"api_rev"`
	// BootID is new for every run of the daemon. When it differs from the last
	// one the app saw, the daemon restarted with no state: send the snapshot.
	BootID string `json:"boot_id"`
	// Running is whether the engine is up; Connected is how many tunnels carry
	// traffic right now.
	Running   bool                    `json:"running"`
	Connected int                     `json:"connected"`
	Tunnels   map[string]TunnelStatus `json:"tunnels"` // by tunnel ID
	Lists     []ListCount             `json:"lists"`
	AppliedAt time.Time               `json:"applied_at,omitzero"`
	// ConnectedSince is when the VPN switch was turned on, in milliseconds since 1970 (absent while it is off); a restart of the
	// engine, for a change of rules, doesn't reset it.
	ConnectedSince int64    `json:"connected_since,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	Error          string   `json:"error,omitempty"` // the last engine start failed
	// ProxyError is why the proxy beside the tun could not listen (the VPN runs without it), or "".
	ProxyError string `json:"proxy_error,omitempty"`
	// Unavailable is why tunnels can't run in this build, or "".
	Unavailable string `json:"unavailable,omitempty"`
	// KillSwitch is the kill switch's state: armed means traffic that isn't the engine's is blocked.
	KillSwitch KillSwitchStatus `json:"kill_switch"`
	// Auto is the state of auto select; nil while the snapshot has none.
	Auto *AutoStatus `json:"auto,omitempty"`
	// Tested is the last test of each tunnel (the app's and auto select's), by ID; what the app shows when it opens.
	Tested map[string]TestRecord `json:"tested,omitempty"`
	// Latency is the last measurement of the default tunnel; nil before the first one.
	Latency *LatencyStatus `json:"latency,omitempty"`
	// Warp is whether Cloudflare WARP works; nil while the VPN is off or runs without it.
	Warp *WarpStatus `json:"warp,omitempty"`
	// Exit is the address the internet sees through the default tunnel, looked up by the service; nil while unknown, and for a pool.
	Exit *ExitStatus `json:"exit,omitempty"`
	// Exits is where each server's own traffic leaves, by tunnel ID, as the service found out through that server after a successful test;
	// what the app draws the server's flag and network mark from. Absent for a server not looked up yet.
	Exits map[string]ExitInfo `json:"exits,omitempty"`
	// Threats are the requests the lists marked as threats refused, oldest first (see core's Instance.Threats).
	Threats []status.Blocked `json:"threats,omitempty"`
}

// ExitInfo is the exit of one server.
type ExitInfo struct {
	IP       string `json:"ip"`
	Country  string `json:"country,omitempty"`
	Provider string `json:"provider,omitempty"` // see ExitIP
	AtMS     int64  `json:"at_ms"`
}

// ExitStatus is the service's last lookup of the exit address, for the tunnel it went through.
type ExitStatus struct {
	IP       string `json:"ip"`
	Country  string `json:"country,omitempty"`
	Provider string `json:"provider,omitempty"` // see ExitIP
	Tunnel   string `json:"tunnel"`
	AtMS     int64  `json:"at_ms"`
}

// TestRecord is the last test of a tunnel: its answer, when it ended, and the way it was measured (so the app shows only the ones
// made the way its settings say).
type TestRecord struct {
	MS     int    `json:"ms,omitempty"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
	AtMS   int64  `json:"at_ms"`
	Method string `json:"method,omitempty"` // "" or connect, tcp, icmp
	URL    string `json:"url,omitempty"`
}

// LatencySpec is how the default tunnel is measured; zero values are the service's defaults.
type LatencySpec struct {
	Method      string `json:"method,omitempty"` // "" or connect, tcp, icmp
	URL         string `json:"url,omitempty"`
	TimeoutMS   int    `json:"timeout_ms,omitempty"`
	IntervalSec int    `json:"interval_sec,omitempty"` // 0 is 300 (60 for gaming)
}

func (l LatencySpec) validate() error {
	switch l.Method {
	case "", TestConnect, TestTCP, TestICMP:
	default:
		return fmt.Errorf("latency: unknown method %q", l.Method)
	}
	if l.IntervalSec != 0 && (l.IntervalSec < 60 || l.IntervalSec > 86400) {
		return errors.New("latency: interval_sec must be 0 or from 60 to 86400")
	}
	return TestOptions{Method: l.Method, URL: l.URL, TimeoutMS: l.TimeoutMS}.Validate()
}

// WarpStatus is connecting, up, down (nothing gets through it, and Error says why) or unknown (the server or the network fails, not WARP).
type WarpStatus struct {
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// LatencyStatus is the measurement of the default tunnel: three requests, summed up as the app's card shows them.
type LatencyStatus struct {
	Tunnel   string `json:"tunnel"`
	AtMS     int64  `json:"at_ms"`
	PingMS   int    `json:"ping_ms"` // the median of the answers; 0 when none answered
	JitterMS int    `json:"jitter_ms"`
	LossPct  int    `json:"loss_pct"`
	Sent     int    `json:"sent"`
	Running  bool   `json:"running,omitempty"`
	Down     bool   `json:"down,omitempty"` // no answer while the network itself works: the server is the one to blame
}

// AutoStatus is what auto select did and knows.
type AutoStatus struct {
	Current  string         `json:"current"`
	Active   []string       `json:"active"`
	Results  map[string]int `json:"results"` // ms of each member that answered; 0 when it failed
	PassAtMS int64          `json:"pass_at_ms,omitempty"`
	Checking bool           `json:"checking,omitempty"`
	Note     string         `json:"note,omitempty"` // "none_answered" while no member answers
	// Pooled is true while the active set shares the default route (a per-connection strategy): Current is then the anchor, the best of
	// them, and not the only server in use.
	Pooled bool `json:"pooled,omitempty"`
	// Speeds is the last measured download speed, in kbit/s, of each member that has one (the speed strategy).
	Speeds map[string]int `json:"speeds,omitempty"`
	// The last move: from this tunnel (empty for the first pick), why (first, faster, failed) and when.
	SwitchFrom   string `json:"switch_from,omitempty"`
	SwitchReason string `json:"switch_reason,omitempty"`
	SwitchAtMS   int64  `json:"switch_at_ms,omitempty"`
}

// KillSwitchStatus is whether the pf rules are loaded, and why the last change failed.
type KillSwitchStatus struct {
	Armed bool   `json:"armed"`
	Error string `json:"error,omitempty"`
}

// TunnelCheck is what a profile asks for, shown before it is imported.
// Refused is why the engine can't run it ("" when it can).
type TunnelCheck struct {
	Remotes        []string `json:"remotes"`
	NeedsAuth      bool     `json:"needs_auth"`
	KeyEncrypted   bool     `json:"key_encrypted"`
	Scripts        []string `json:"scripts,omitempty"`
	ScriptSecurity int      `json:"script_security"`
	Refused        string   `json:"refused,omitempty"`
}

// Node is a tunnel found in share links or a subscription body.
type Node struct {
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Options  json.RawMessage `json:"options"`
	Server   string          `json:"server"` // host:port, for display
	Warning  string          `json:"warning,omitempty"`
	Username string          `json:"-"` // the sign-in the file came with
	Password string          `json:"-"`
}

// Skipped is a link that was not imported. Label never holds credentials.
type Skipped struct {
	Label  string `json:"label"`
	Reason string `json:"reason"`
}

// Nodes is the answer to "parse_links".
type Nodes struct {
	Nodes   []Node    `json:"nodes"`
	Skipped []Skipped `json:"skipped,omitempty"`

	NeedsPassword bool `json:"needs_password,omitempty"` // a certificate in the file opens with a password; nothing was read
	Signed        bool `json:"signed,omitempty"`         // the file has a signature, which nobody checked
}

// Entries is the answer to "parse_entries".
type Entries struct {
	Count   int      `json:"count"`
	Skipped int      `json:"skipped,omitempty"` // lines that aren't entries
	Lines   []string `json:"lines,omitempty"`   // canonical lines, only when asked for
}

// Canon is one line of "canon_entries": its canonical form, or why it isn't an entry.
type Canon struct {
	Line  string `json:"line"`
	Entry string `json:"entry,omitempty"`
	Error string `json:"error,omitempty"`
}

// Test methods: connect times one request through the tunnel; tcp and icmp time the tunnel's own server, outside it.
const (
	TestConnect = "connect"
	TestTCP     = "tcp"
	TestICMP    = "icmp"
)

// The auto strategies.
const (
	AutoFastest    = "fastest"     // the lowest delay, left only for one clearly faster
	AutoStable     = "stable"      // kept while it answers, left only when it fails
	AutoFirstAlive = "first_alive" // the first member, in the person's order, that answers
	AutoGaming     = "gaming"      // the lowest delay plus jitter, tested often
	AutoSpeed      = "speed"       // the highest download speed among the few with the lowest delay (API rev 42)

	// Per connection: the active set shares the default route, one connection at a time (API rev 33).
	AutoRoundRobin = "round_robin" // each connection takes the next server
	AutoSticky     = "sticky"      // a site is hashed onto a server and keeps the one it was given for a while
)

// MaxAutoActive is the largest active set.
const MaxAutoActive = 16

// AutoSpec is what auto select does; zero numbers mean the service's defaults.
type AutoSpec struct {
	Strategy     string   `json:"strategy"`
	Members      []string `json:"members"`
	ActiveCount  int      `json:"active_count,omitempty"`
	ToleranceMS  int      `json:"tolerance_ms,omitempty"`
	TolerancePct int      `json:"tolerance_pct,omitempty"`
	MinStaySec   int      `json:"min_stay_sec,omitempty"`
	IntervalSec  int      `json:"interval_sec,omitempty"`
	JitterWeight int      `json:"jitter_weight,omitempty"`
	MaxSwitches  int      `json:"max_switches,omitempty"`
	URL          string   `json:"url,omitempty"`
	TimeoutSec   int      `json:"timeout_sec,omitempty"`
	// StickyTTLSec is how long the sticky strategy keeps a site on its server without it being used again; 0 is ten minutes.
	StickyTTLSec int `json:"sticky_ttl_sec,omitempty"`
}

// validate checks the spec against the snapshot's tunnels: members exist, are proxy servers (a session tunnel would open a login),
// and are not listed twice.
func (a AutoSpec) validate(tunnels []TunnelSpec) error {
	switch a.Strategy {
	case AutoFastest, AutoStable, AutoFirstAlive, AutoGaming, AutoSpeed, AutoRoundRobin, AutoSticky:
	default:
		return fmt.Errorf("auto: unknown strategy %q", a.Strategy)
	}
	if len(a.Members) < 2 || len(a.Members) > MaxTunnels {
		return fmt.Errorf("auto: %d members; it needs 2 to %d", len(a.Members), MaxTunnels)
	}
	proto := map[string]string{}
	for _, t := range tunnels {
		proto[t.ID] = t.Protocol
	}
	seen := map[string]bool{}
	for _, m := range a.Members {
		p, ok := proto[m]
		switch {
		case !ok:
			return fmt.Errorf("auto: member %q is not a tunnel of the snapshot", m)
		case config.HasSession(p):
			return fmt.Errorf("auto: member %q has a session of its own (%s); auto select works with proxy servers", m, p)
		case seen[m]:
			return fmt.Errorf("auto: member %q listed twice", m)
		}
		seen[m] = true
	}
	for name, v := range map[string][3]int{
		"active_count": {a.ActiveCount, 0, MaxAutoActive}, "tolerance_ms": {a.ToleranceMS, 0, 5000}, "tolerance_pct": {a.TolerancePct, 0, 100},
		"min_stay_sec": {a.MinStaySec, 0, 3600}, "jitter_weight": {a.JitterWeight, 0, 5}, "max_switches": {a.MaxSwitches, 0, 30},
		"timeout_sec": {a.TimeoutSec, 0, int(MaxTestTimeout / time.Second)}, "sticky_ttl_sec": {a.StickyTTLSec, 0, 86400},
	} {
		if v[0] < v[1] || v[0] > v[2] {
			return fmt.Errorf("auto: %s must be from %d to %d", name, v[1], v[2])
		}
	}
	if a.IntervalSec != 0 && (a.IntervalSec < 30 || a.IntervalSec > 86400) {
		return errors.New("auto: interval_sec must be 0 or from 30 to 86400")
	}
	return TestOptions{URL: a.URL}.Validate()
}

// TestOptions is how the app wants a test done. The zero value is a connect test to the service's own address.
type TestOptions struct {
	Method string // "" is connect
	// URL is the address a connect test requests; empty is the service's own (an IP address for OpenVPN tunnels, whose
	// name would be looked up through the selected tunnel). https only: anything else is refused.
	URL       string
	TimeoutMS int // 0 is the default; clamped to MinTestTimeout..MaxTestTimeout
}

const (
	MinTestTimeout = time.Second
	MaxTestTimeout = 30 * time.Second
	maxTestURLLen  = 2048
)

// Validate refuses a method it doesn't know and an address that isn't plain https.
func (o TestOptions) Validate() error {
	switch o.Method {
	case "", TestConnect, TestTCP, TestICMP:
	default:
		return fmt.Errorf("unknown test method %q", o.Method)
	}
	if o.URL == "" {
		return nil
	}
	u, err := url.Parse(o.URL)
	if err != nil || len(o.URL) > maxTestURLLen || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return errors.New("the test address must be an http or https address")
	}
	return nil
}

// Timeout is the time one test may take: def when none was asked, else the request clamped to the allowed range.
func (o TestOptions) Timeout(def time.Duration) time.Duration {
	if o.TimeoutMS <= 0 {
		return def
	}
	return min(max(time.Duration(o.TimeoutMS)*time.Millisecond, MinTestTimeout), MaxTestTimeout)
}

// RouteResult is where a connection to a name or address would go (command route_test).
type RouteResult struct {
	// Kind is "list", "local", "ipv6" or "default".
	Kind string `json:"kind"`
	List string `json:"list,omitempty"`
	// Action is direct, block or tunnel; Tunnel names the server (empty: the selected one).
	Action rules.Action `json:"action"`
	Tunnel string       `json:"tunnel,omitempty"`
	Notes  []string     `json:"notes,omitempty"`
	// Address is what a name was looked up as to check the lists' addresses; Unresolved is why it could
	// not be (off, no_address or failed), so only names were matched.
	Address    string `json:"address,omitempty"`
	Unresolved string `json:"unresolved,omitempty"`
}

// TrafficBucket is what the engine carried in one 5-minute slot (command stats): bytes in each direction, split into what went
// straight out and what a server carried, and the fastest second in the slot. Bucket is seconds since 1970 divided by 300.
type TrafficBucket struct {
	Bucket     int64 `json:"bucket"`
	DirectDown int64 `json:"direct_down"`
	DirectUp   int64 `json:"direct_up"`
	ProxyDown  int64 `json:"proxy_down"`
	ProxyUp    int64 `json:"proxy_up"`
	PeakDown   int64 `json:"peak_down"`
	PeakUp     int64 `json:"peak_up"`
}

// Traffic answers stats: the buckets from the one asked for on, oldest first. The last is still filling, so the app asks again
// from the last one it has. Nothing about where the traffic went is kept.
type Traffic struct {
	Buckets []TrafficBucket `json:"buckets"`
	// Speeds are the engine's own per-second rates after `since_speed` (milliseconds since 1970), oldest first; only when asked.
	// The Home chart draws them: the tun's byte counters count a proxied byte twice (the engine's stack passes it through the tun
	// again), so they read about double.
	Speeds []SpeedSample `json:"speeds,omitempty"`
	// Session is the current connection's totals (API rev 20); absent while disconnected or before its first sample.
	Session *TrafficSession `json:"session,omitempty"`
}

// UsageSlotSeconds is how long a slot of [UsageEntry] is: half an hour, so that a day starts with a slot in nearly every time zone.
const UsageSlotSeconds = 1800

// UsageOtherSites stands for the sites of a slot so old that they were folded together.
const UsageOtherSites = "*"

// UsageKey is whose traffic an entry counts. Slot is seconds since 1970 divided by [UsageSlotSeconds]. App is as in status.Connection, or
// status.SpeedTests; Site
// is a main domain, or the address when there was no name; empty for the addresses over the limit of one program (and, in an older service,
// for all of them). Exactly one of Direct, Pooled and Tunnel is set.
type UsageKey struct {
	Slot   int64  `json:"slot"`
	App    string `json:"app,omitempty"`
	Site   string `json:"site,omitempty"`
	Direct bool   `json:"direct,omitempty"`
	Pooled bool   `json:"pooled,omitempty"`
	Tunnel string `json:"tunnel,omitempty"`
}

// UsageEntry is the bytes one program exchanged with one site through one server in a slot.
type UsageEntry struct {
	UsageKey
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// TrafficSession is what the engine carried since the VPN switch went on (`since`, milliseconds since 1970, the same as
// Status.connected_since): bytes in each direction (both classes) and the fastest second.
type TrafficSession struct {
	Since    int64 `json:"since"`
	Down     int64 `json:"down"`
	Up       int64 `json:"up"`
	PeakDown int64 `json:"peak_down"`
	PeakUp   int64 `json:"peak_up"`
}

// SpeedSample is the rate over one second: bytes a second in each direction (both classes), at a time in milliseconds since 1970.
type SpeedSample struct {
	T    int64 `json:"t"`
	Down int64 `json:"down"`
	Up   int64 `json:"up"`
}

// MaxLocateIDs bounds one server_country request: each name is looked up, a few at a time, within the socket's timeout.
const MaxLocateIDs = 64

// ExitIP is the address the internet sees through the selected server (command exit_ip): the address and its country's
// two-letter code, both checked by the service before they are returned.
type ExitIP struct {
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	// Provider is a known network's key (cloudflare, hetzner, ...), from the name of the network that owns the address; "" when it is
	// none of those. The name itself never leaves the service: it is text from a third party.
	Provider string `json:"provider,omitempty"`
	ASN      uint32 // the number of the network that owns the address, when known
}

// SpeedResult is what a speed test knows so far (SpeedTestEvent).
type SpeedResult struct {
	speedtest.Result
	Tunnel string
	Direct bool
}

// TestResult is one tunnel's connectivity test: the time of one request through it in
// milliseconds, or why it failed ("Timeout" when it didn't answer in time).
type TestResult struct {
	MS    int    `json:"ms,omitempty"`
	Error string `json:"error,omitempty"`
	// Detail is the engine's own message behind a "Failed", for a tooltip.
	Detail string `json:"detail,omitempty"`
}

// Usage is the provider's Subscription-Userinfo.
type Usage struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total,omitempty"`
	Expire   int64 `json:"expire,omitempty"` // unix seconds
}
