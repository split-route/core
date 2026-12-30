// Package core is the engine of the Split Route apps: it runs sing-box
// in-process and routes traffic through tunnels by lists. It stores nothing
// and has no UI; apps own their storage and hand the engine a Config.
//
// The engine's behavior is in three layers: Config (this file) is what an app
// provides and is validated before anything starts; Build turns it into a
// sing-box config; Engine runs it and reports state.
//
// Build tags: sing-box registers its protocols by build tag. An app must build
// with RequiredTags (more tags add more protocols); Start explains a missing one.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/split-route/core/rules"
)

// RequiredTags are the sing-box build tags an app must pass to `go build` (or
// gomobile) for the protocols the engine supports.
const RequiredTags = "with_gvisor,with_quic,with_utls,with_wireguard,with_openvpn,with_openconnect,with_sstp,with_ikev2,with_naive_outbound,with_dhcp"

// TLSFingerprints are the browser handshakes Config.TLSFingerprint accepts (sing-box's uTLS names).
var TLSFingerprints = []string{"chrome", "firefox", "safari", "edge", "ios", "android", "random"}

// ValidTLSFingerprint reports whether f is empty (each tunnel's own) or one of TLSFingerprints.
func ValidTLSFingerprint(f string) bool { return f == "" || slices.Contains(TLSFingerprints, f) }

// Config is everything the engine needs to run. Apps build it from their own
// storage; the engine never writes to it.
type Config struct {
	Tunnels []Tunnel `json:"tunnels"`
	Lists   []List   `json:"lists"`
	// Default is the tunnel's ID that carries unmatched traffic and lists that
	// name no tunnel. Empty: the first tunnel.
	Default string `json:"default,omitempty"`
	// Pool, when set, spreads the connections that go to the default tunnel over these tunnels, one connection at a time (auto select's
	// round robin and sticky kinds). Default stays a real tunnel: it is the one status and tests refer to. Not part
	// of Build's output: it is applied while the engine runs.
	Pool *Pool `json:"pool,omitempty"`
	// Warp, when set, puts Cloudflare WARP after or before the servers (warp.go). Changing it restarts the engine.
	Warp *Warp `json:"warp,omitempty"`
	// Final is where traffic that no list matches goes. The zero value is the
	// default tunnel.
	Final Final `json:"final,omitempty"`
	// BlockQUIC refuses QUIC (UDP to port 443) that no list matched, so a browser retries over TCP, where a name
	// can be read from the TLS handshake. A QUIC handshake the engine can't read hides the name, and a list
	// that matches by name then lets it through.
	BlockQUIC bool `json:"block_quic,omitempty"`
	// BlockSTUN refuses STUN, the probe WebRTC uses to learn a public IP address: with split routing a browser's
	// probe can go direct and show the real address while the page's traffic goes through a tunnel.
	BlockSTUN bool `json:"block_stun,omitempty"`
	// BlockDNSBypass refuses the encrypted DNS that applications and the system ask by themselves (DNS over TLS and QUIC, and the well-known
	// resolvers over HTTPS), so that names are asked where DNS says and the lists that match by name see them. The engine's own resolvers
	// are not touched. Tun mode only.
	BlockDNSBypass bool `json:"block_dns_bypass,omitempty"`
	// BlockIPv6 refuses IPv6 (the tun carries IPv4 only, so on a network with IPv6 a browser can reach a site around the
	// tunnel and show the real address): the tun gets an IPv6 address so the system sends IPv6 into it, where it is
	// rejected, and apps' AAAA lookups are answered empty so they use IPv4 at once. The engine's own lookups of servers'
	// names are not touched. Tun mode only.
	BlockIPv6 bool `json:"block_ipv6,omitempty"`
	// Ordered applies Lists in their order, the first that matches deciding, and keeps no rule of its own for the local network
	// (a list of its addresses sends it where the person wants). Unset: block lists, then direct, then tunnel ones, after a rule
	// that keeps the local network direct (tun mode).
	Ordered bool `json:"ordered,omitempty"`
	// ExcludeApps are Android applications (package names) the tun leaves out: the system never sends their traffic into it.
	// Android's tun only; ignored elsewhere and in proxy mode.
	ExcludeApps []string `json:"exclude_apps,omitempty"`
	// TunExclude are networks the tun leaves out (canonical CIDRs, see ValidTunExclude): the system never sends their traffic into it, so
	// no list sees it either. Tun mode only.
	TunExclude []string `json:"tun_exclude,omitempty"`
	// UDPNAT is how the tun keeps UDP flows (tun mode; the proxy has none). Changing it restarts the engine.
	UDPNAT UDPNAT `json:"udp_nat,omitzero"`
	// Stats makes the engine count the bytes it carries, direct and through a server, and the fastest second (Engine.Stats).
	// It attaches a tracker as the engine starts, so turning it on while the engine runs restarts it; off, nothing is attached.
	// Nothing about where the traffic went is kept.
	Stats bool `json:"stats,omitempty"`
	// TLSFingerprint makes the TLS handshake of vless, vmess and trojan tunnels look like this browser's (one of
	// TLSFingerprints). A tunnel whose options already choose a fingerprint keeps it. Empty: each tunnel's own.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// TLSFragment splits the TLS handshake of vless, vmess and trojan tunnels into several TCP packets and TLSRecordFragment into
	// several TLS records, so a filter that reads the server name from the first packet misses it. A tunnel whose options already set
	// the key keeps its own. Both off: each tunnel's own.
	TLSFragment       bool    `json:"tls_fragment,omitempty"`
	TLSRecordFragment bool    `json:"tls_record_fragment,omitempty"`
	DNS               DNS     `json:"dns,omitempty"`
	Inbound           Inbound `json:"inbound,omitempty"`
	// WorkDir is a directory the engine may write to (rule-set files, cache).
	// It must be absolute and private to the app.
	WorkDir string `json:"work_dir"`
	Log     Log    `json:"log,omitempty"`
}

// Tunnel is one way out: a protocol and its options. Options are what an
// importer returned (importers/...), credentials included, by value.
type Tunnel struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Options  json.RawMessage `json:"options"`
	// Via is the ID of another tunnel this one connects to its own server through (a chain; see chain.go). Empty: directly.
	// The engine writes the sing-box detour from it; options can never carry one.
	Via string `json:"via,omitempty"`
	// NoServerDNS makes an OpenVPN tunnel ignore the DNS resolvers its server pushes and use DNS.Remote (still inside the tunnel).
	// The zero value is the default: ask the pushed resolvers while there are any, DNS.Remote while there are none. Ignored by other
	// protocols. Changing it restarts the engine.
	NoServerDNS bool `json:"no_server_dns,omitempty"`
	// Bypass is the IPv4 networks (CIDRs, at most a /8 each) an OpenVPN profile's `route ... net_gateway` lines send around the
	// tunnel. They go direct while this tunnel alone carries the final route (named in Final, or the default with no Pool): traffic a
	// list sends to the tunnel by name still enters it.
	Bypass []string `json:"bypass,omitempty"`
}

// Final is the route of everything no list matches: direct, blocked, or through
// a tunnel (Tunnel empty: the default tunnel, which can be switched without a
// restart; a named one is fixed in the config).
type Final struct {
	// Action is direct, block or tunnel. Empty means tunnel.
	Action rules.Action `json:"action,omitempty"`
	// Tunnel is the tunnel's ID for the tunnel action; empty means the default.
	Tunnel string `json:"tunnel,omitempty"`
}

// List says where the traffic that matches a list goes. Its entries live in
// rule-set files (package ruleset): the engine's config does not depend on
// them, so editing a list never restarts the engine.
type List struct {
	ID     string       `json:"id"`
	Name   string       `json:"name"`
	Action rules.Action `json:"action"`
	// Tunnel is the tunnel's ID for the tunnel action; empty means the default.
	Tunnel string `json:"tunnel,omitempty"`
	// Binary is whether the list is a sing-box binary rule-set (an imported .srs, or one built from rules) and not entries.
	Binary bool `json:"binary,omitempty"`
	// IPs is whether the list holds addresses. Where connections arrive by name (a proxy, or a tun with FakeIP) such a list makes the
	// engine look up the names no list matched and check the lists' addresses against the answer. Changing it restarts the engine.
	IPs bool `json:"ips,omitempty"`
	// Match is what the list's route rule adds to its rule-set (sniffed protocol, client, IP version), nil for most lists. A
	// list of only these has no rule-set file, so Binary is off and nothing is read for it. Changing it restarts the engine.
	Match *RouteMatch `json:"match,omitempty"`
}

// DNS is how names are resolved. Names in direct lists resolve on the physical
// network; every other name resolves through the tunnel that carries it.
type DNS struct {
	// Remote is the resolver reached through a tunnel. Default 1.1.1.1.
	Remote string `json:"remote,omitempty"`
	// Type is how Remote is asked: "" or "udp" (the default), "tcp", "tls", "https" (path /dns-query), "h3" (the same over HTTP/3) or "quic". The
	// encrypted types check the resolver's certificate for its IP address, so it must have one (1.1.1.1, 8.8.8.8 and
	// 9.9.9.9 do). Remote and Type are swapped in the running engine: changing them restarts nothing.
	Type string `json:"type,omitempty"`
	// Port is the resolver's port, 0 for the protocol's own (53, 853 or 443). Path is the DoH path, "" for /dns-query; only
	// Type "https" has one. Remote may also be a name (a DoH or DoT provider's), which is looked up by the bootstrap resolver,
	// outside every tunnel.
	Port uint16 `json:"port,omitempty"`
	Path string `json:"path,omitempty"`
	// FakeIP turns FakeIP on (tun mode only; off by default). A name that
	// resolves through a tunnel is answered with a fake address from it at once; the engine maps the address back to the name when
	// the app connects, and the tunnel's side resolves it (the engine's own lookups skip FakeIP and use the real resolvers, so an
	// OpenVPN endpoint dialing a name never gets a fake address). Changing it restarts the engine.
	FakeIP bool `json:"fakeip,omitempty"`
	// FakeIPRange is the IPv4 range the fake addresses come from, as a canonical CIDR ("" is DefaultFakeIPRange).
	FakeIPRange string `json:"fakeip_range,omitempty"`
	// Fallback are more resolvers the tunnels use, asked after Remote when it fails or is slow, in this order. Like Remote they are
	// swapped in the running engine.
	Fallback []Resolver `json:"fallback,omitempty"`
	// Direct are the resolvers for names that resolve on the physical network (direct lists, and the final route when it is
	// direct), asked in this order: each answers from the physical interface, outside every tunnel. Empty is the system's own
	// (ResolverSystem). Swapped in the running engine.
	Direct []Resolver `json:"direct,omitempty"`
	// Hosts are names answered here with fixed addresses, before anything else; MDNS asks the local network (multicast DNS) for .local
	// names. Changing them, or the cache's settings below, restarts the engine.
	Hosts []Host `json:"hosts,omitempty"`
	MDNS  bool   `json:"mdns,omitempty"`
	// NoCache keeps no answer. CacheSize is how many are kept (0: MinDNSCache). Stale answers from an expired entry at once and
	// refreshes it behind.
	NoCache   bool `json:"no_cache,omitempty"`
	CacheSize int  `json:"cache_size,omitempty"`
	Stale     bool `json:"stale,omitempty"`
}

// ResolverSystem is the Type of the resolver that is the system's: the servers set on the physical interface, then the system
// resolver. Only Direct can hold it.
const ResolverSystem = "system"

// ResolverDHCP is the Type of the resolver that is whatever the network's DHCP server names, asked for by the engine itself. Only Direct
// can hold it. It needs the DHCP client's port, which Android gives to no application.
const ResolverDHCP = "dhcp"

// noServer is whether a resolver of this type is the network's own, with no server, port or path.
func noServer(typ string) bool { return typ == ResolverSystem || typ == ResolverDHCP }

// MaxResolvers is the most resolvers in one list (Fallback with Remote, or Direct).
const MaxResolvers = 8

// Resolver is one DNS server: Type is one of DNSTypes ("" is udp), Server an IP address or a name, Port 0 for the protocol's own,
// Path for https. Type ResolverSystem has none of the rest.
type Resolver struct {
	Type   string `json:"type,omitempty"`
	Server string `json:"server,omitempty"`
	Port   uint16 `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Tunnel is the list of resolvers the tunnels use, in the order they are asked: Remote (with Type, Port and Path), then Fallback.
func (d DNS) Tunnel() []Resolver {
	out := []Resolver{Resolver{Type: d.Type, Server: d.Remote, Port: d.Port, Path: d.Path}.normalized("1.1.1.1")}
	for _, r := range normalizedAll(d.Fallback) {
		if !slices.Contains(out, r) { // the same as Remote is no fallback
			out = append(out, r)
		}
	}
	return out
}

// DirectList is Direct, or the system's resolver when none was chosen.
func (d DNS) DirectList() []Resolver {
	if len(d.Direct) == 0 {
		return []Resolver{{Type: ResolverSystem}}
	}
	return normalizedAll(d.Direct)
}

// normalized spells the defaults out: udp for "", def for no server.
func (r Resolver) normalized(def string) Resolver {
	if r.Type == "" {
		r.Type = "udp"
	}
	if r.Server == "" && !noServer(r.Type) {
		r.Server = def
	}
	return r
}

func normalizedAll(rs []Resolver) []Resolver {
	out := make([]Resolver, len(rs))
	for i, r := range rs {
		out[i] = r.normalized("1.1.1.1")
	}
	return out
}

// Validate checks one resolver of a list: system is allowed only where allowSystem says so.
func (r Resolver) Validate(allowSystem bool) error {
	if noServer(r.Type) {
		if !allowSystem {
			return fmt.Errorf("dns: the %s resolver can only be a direct resolver", r.Type)
		}
		if r.Server != "" || r.Port != 0 || r.Path != "" {
			return fmt.Errorf("dns: the %s resolver has no server, port or path", r.Type)
		}
		return nil
	}
	if !slices.Contains(DNSTypes, r.Type) {
		return fmt.Errorf("dns type %q is not one of udp, tcp, tls, https, quic, h3", r.Type)
	}
	if r.Server != "" && !ValidResolverHost(r.Server) {
		return fmt.Errorf("dns server %q must be an IP address without a zone, or a name", r.Server)
	}
	if !ValidResolverPath(r.Path) || (r.Path != "" && !HasDNSPath(r.Type)) {
		return fmt.Errorf("dns path %q must be empty, or an absolute path with no query, for an https or h3 resolver", r.Path)
	}
	return nil
}

// ValidateResolvers checks a list: at most MaxResolvers, each valid, none twice.
func ValidateResolvers(rs []Resolver, allowSystem bool) error {
	if len(rs) > MaxResolvers {
		return fmt.Errorf("dns: at most %d resolvers in a list", MaxResolvers)
	}
	for i, r := range rs {
		if err := r.Validate(allowSystem); err != nil {
			return err
		}
		if slices.Contains(rs[:i], r) {
			return fmt.Errorf("dns: resolver %s %s twice", r.Type, r.Server)
		}
	}
	return nil
}

// DefaultFakeIPRange is DNS.FakeIPRange when none was chosen: the benchmarking block, which no network routes.
const DefaultFakeIPRange = "198.18.0.0/15"

// fakeIPForbidden are the ranges a FakeIP range may not overlap: addresses that mean something on a real network, and the tun's own.
var fakeIPForbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// ValidFakeIPRange checks DNS.FakeIPRange: "" or a canonical IPv4 CIDR with a prefix from /8 to /16 (at least 65534 addresses; the
// engine reserves a few at the start), that overlaps no private, loopback, link-local, multicast or reserved range and not the tun's.
// The app, the service's snapshot and the engine's config all use it.
func ValidFakeIPRange(s string) error {
	if s == "" {
		return nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.String() != s || p.Masked() != p || !p.Addr().Is4() {
		return fmt.Errorf("fake ip range %q must be an IPv4 range in its canonical form, like %s", s, DefaultFakeIPRange)
	}
	if p.Bits() < 8 || p.Bits() > 16 {
		return fmt.Errorf("fake ip range %q must have a prefix from /8 to /16", s)
	}
	tun := netip.MustParsePrefix(TunAddress).Masked()
	for _, f := range append([]netip.Prefix{tun}, fakeIPForbidden...) {
		if p.Overlaps(f) {
			return fmt.Errorf("fake ip range %q overlaps %s, which means something on a real network or on the tun", s, f)
		}
	}
	return nil
}

// MaxTunExclude is the most networks the tun may leave out: each one splits the tun's routes further.
const MaxTunExclude = 64

// ValidTunExclude checks Config.TunExclude: canonical CIDRs, none wide enough to take the VPN apart (from /8, or /16 for IPv6), and none
// that holds the tun's own addresses or the fake ones (the engine answers on them, so they must reach it).
func ValidTunExclude(cidrs []string, fakeRange string) error {
	if len(cidrs) > MaxTunExclude {
		return fmt.Errorf("tun exclude: at most %d networks", MaxTunExclude)
	}
	if fakeRange == "" {
		fakeRange = DefaultFakeIPRange
	}
	own := []string{TunAddress, tunAddress6, fakeRange}
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.String() != s || p.Masked() != p || p.Addr().Is4In6() {
			return fmt.Errorf("tun exclude: %q must be a network in its canonical form, like 203.0.113.0/24", s)
		}
		if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
			return fmt.Errorf("tun exclude: %q is too wide (from /8, or /16 for IPv6)", s)
		}
		for _, o := range own {
			if q, err := netip.ParsePrefix(o); err == nil && p.Overlaps(q.Masked()) {
				return fmt.Errorf("tun exclude: %q holds addresses the VPN itself uses (%s)", s, q.Masked())
			}
		}
	}
	return nil
}

// MaxOtherVPN is the most addresses ValidOtherVPN takes: one for each other VPN.
const MaxOtherVPN = 4

// ValidOtherVPN checks this machine's addresses in other VPNs, which the kill switch lets traffic leave from: single IPv4 addresses in
// their canonical form. Never a network: an internet provider may give out addresses of the same range. None of this VPN's own either.
func ValidOtherVPN(addrs []string, fakeRange string) error {
	if len(addrs) > MaxOtherVPN {
		return fmt.Errorf("other vpn: at most %d addresses", MaxOtherVPN)
	}
	if fakeRange == "" {
		fakeRange = DefaultFakeIPRange
	}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || a.String() != s || !a.IsGlobalUnicast() {
			return fmt.Errorf("other vpn: %q must be one IPv4 address, like 100.92.0.7", s)
		}
		for _, o := range []string{TunAddress, fakeRange} {
			if q, err := netip.ParsePrefix(o); err == nil && q.Masked().Contains(a) {
				return fmt.Errorf("other vpn: %q is an address this VPN itself uses (%s)", s, q.Masked())
			}
		}
	}
	return nil
}

// DNSTypes are the values of DNS.Type.
var DNSTypes = []string{"", "udp", "tcp", "tls", "https", "quic", "h3"}

// HasDNSPath reports whether a resolver of this type is asked at a path: DNS over HTTPS and over HTTP/3.
func HasDNSPath(typ string) bool { return typ == "https" || typ == "h3" }

// TunStacks are the values of Inbound.Stack: "" is the default, the system stack (gVisor on Android 17 and later, see platform/mobile).
var TunStacks = []string{"", "system", "gvisor", "mixed"}

// ValidResolverIP reports whether s is an IP address a resolver can be reached at: parsed, with no zone ("fe80::1%en0" names an
// interface of this machine, which no setting should smuggle in), and not loopback, unspecified, multicast or link-local
// (the queries go through a tunnel, so such an address would be the server's own, or nothing). Private addresses are fine: a
// corporate tunnel's resolver is one. Callers that store the address (the apps) also keep only its canonical text, so what
// is stored is what validates.
func ValidResolverIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return false
	}
	if a.Is4() { // "this network" (0.x.x.x) and the reserved and broadcast range (240.0.0.0 and up) are nobody's resolver either
		if b := a.As4(); b[0] == 0 || b[0] >= 240 {
			return false
		}
	}
	return !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

var resolverNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidResolverHost reports whether s can be the address of a resolver: an IP address (see ValidResolverIP) or a lower-case name of
// at least two labels whose last label is not all digits (so a mistyped address such as 1.1.1.256 is not taken for a name).
func ValidResolverHost(s string) bool {
	if ValidResolverIP(s) {
		return true
	}
	if len(s) > 253 || !resolverNameRE.MatchString(s) || strings.HasSuffix(s, ".localhost") {
		return false
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}

var resolverPathRE = regexp.MustCompile(`^/[A-Za-z0-9/_.~%-]{0,127}$`)

// ValidResolverPath reports whether s can be the path of a DoH resolver: "" (the default, /dns-query) or an absolute path of
// up to 128 characters with no query, fragment or space.
func ValidResolverPath(s string) bool { return s == "" || resolverPathRE.MatchString(s) }

// MaxTunMTU is the largest tun MTU a setting may ask for: a larger one was never tried on a real tun device, and a tun that
// can't be created stops the engine (with the kill switch on, the network stays blocked).
const MaxTunMTU = 9000

// Inbound is how traffic enters the engine.
type Inbound struct {
	// Mode is "tun" (default: a virtual interface takes the system's traffic;
	// needs privileges or, on mobile, the platform's VPN service) or "proxy" (a
	// local SOCKS/HTTP proxy, for testing and for apps that want one) or "none"
	// (takes nothing: only what the engine's own methods open goes through it, beside another engine's tun).
	Mode string `json:"mode,omitempty"`
	// Proxy mode: the address and port to listen on, optional credentials. In tun mode a port runs the same proxy beside the tun, for
	// other devices (none by default). Off the loopback, whoever has no login must be on a private network, and other devices never
	// reach this one's loopback (Build).
	Listen string `json:"listen,omitempty"`
	Port   int    `json:"port,omitempty"` // SOCKS and HTTP
	// HTTPPort, when not 0, serves HTTP alone on another port as well, with the same address and credentials.
	HTTPPort int    `json:"http_port,omitempty"`
	User     string `json:"user,omitempty"`
	Pass     string `json:"pass,omitempty"`
	// Tun mode: the stack that carries packets ("" or "system" is the default; "gvisor" and "mixed" use sing-box's own, which
	// costs more CPU) and the MTU (0: the engine's default, else 1280 to 9000). Changing either restarts the engine.
	Stack string `json:"stack,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
}

// Log is the engine's log level: trace, debug, info (default), warn, error.
type Log struct {
	Level string `json:"level,omitempty"`
}

var (
	validID    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	logLevels  = map[string]bool{"": true, "trace": true, "debug": true, "info": true, "warn": true, "error": true}
	maxName    = 64
	maxTunnels = 5000
	maxLists   = 1024
	maxBypass  = 1024
)

// ValidID reports whether s is usable as a tunnel or list ID: it becomes part
// of file names and sing-box tags, so it is lowercase letters, digits, "-" and "_".
func ValidID(s string) bool { return validID.MatchString(s) }

// Validate checks everything an app hands the engine; Build and Start call it.
func (c Config) Validate() error {
	if !filepath.IsAbs(c.WorkDir) {
		return fmt.Errorf("work_dir %q must be an absolute path", c.WorkDir)
	}
	if len(c.Tunnels) == 0 {
		return fmt.Errorf("at least one tunnel is required")
	}
	if len(c.Tunnels) > maxTunnels || len(c.Lists) > maxLists {
		return fmt.Errorf("at most %d tunnels and %d lists", maxTunnels, maxLists)
	}
	tunnels := map[string]bool{}
	for _, t := range c.Tunnels {
		if err := t.validate(); err != nil {
			return fmt.Errorf("tunnel %q: %w", t.ID, err)
		}
		if tunnels[t.ID] {
			return fmt.Errorf("tunnel %q listed twice", t.ID)
		}
		tunnels[t.ID] = true
	}
	if err := c.Warp.validate(); err != nil {
		return err
	}
	if p := c.Pool; p != nil {
		switch p.Strategy {
		case "round_robin", "sticky":
		default:
			return fmt.Errorf("pool: unknown strategy %q", p.Strategy)
		}
		if len(p.Members) == 0 {
			return fmt.Errorf("pool: no members")
		}
		seen := map[string]bool{}
		for _, m := range p.Members {
			if !tunnels[m] || seen[m] {
				return fmt.Errorf("pool: tunnel %q does not exist or is listed twice", m)
			}
			seen[m] = true
		}
		if p.TTLSec < 0 || p.TTLSec > 86400 {
			return fmt.Errorf("pool: ttl_sec must be 0 to 86400")
		}
	}
	if c.Default != "" && !tunnels[c.Default] {
		return fmt.Errorf("default tunnel %q does not exist", c.Default)
	}
	switch f := c.Final; {
	case f.Action != "" && !f.Action.Valid():
		return fmt.Errorf("final route: action must be direct, block or tunnel, not %q", f.Action)
	case f.Tunnel != "" && f.Action != rules.Tunnel:
		return fmt.Errorf("final route: only the tunnel action can name a tunnel")
	case f.Tunnel != "" && !tunnels[f.Tunnel]:
		return fmt.Errorf("final route: tunnel %q does not exist", f.Tunnel)
	}
	nodes := make([]ChainNode, len(c.Tunnels))
	for i, t := range c.Tunnels {
		nodes[i] = ChainNode{ID: t.ID, Protocol: t.Protocol, Via: t.Via}
	}
	if err := CheckChains(nodes); err != nil {
		return err
	}
	lists := map[string]bool{}
	for _, l := range c.Lists {
		switch {
		case !ValidID(l.ID):
			return fmt.Errorf("list id %q: use lowercase letters, digits, - and _ (1-32 characters)", l.ID)
		case lists[l.ID]:
			return fmt.Errorf("list %q listed twice", l.ID)
		case len(l.Name) > maxName:
			return fmt.Errorf("list %q: name longer than %d characters", l.ID, maxName)
		case !l.Action.Valid():
			return fmt.Errorf("list %q: action must be direct, block or tunnel, not %q", l.ID, l.Action)
		case l.Tunnel != "" && l.Action != rules.Tunnel:
			return fmt.Errorf("list %q: only a tunnel list can name a tunnel", l.ID)
		case l.Tunnel != "" && !tunnels[l.Tunnel]:
			return fmt.Errorf("list %q: tunnel %q does not exist", l.ID, l.Tunnel)
		}
		if err := l.Match.validate(); err != nil {
			return fmt.Errorf("list %q: %w", l.ID, err)
		}
		lists[l.ID] = true
	}
	if c.DNS.Remote != "" && !ValidResolverHost(c.DNS.Remote) {
		return fmt.Errorf("dns remote %q must be an IP address without a zone, or a name", c.DNS.Remote)
	}
	if !slices.Contains(DNSTypes, c.DNS.Type) {
		return fmt.Errorf("dns type %q is not one of udp, tcp, tls, https, quic, h3", c.DNS.Type)
	}
	if !ValidResolverPath(c.DNS.Path) || (c.DNS.Path != "" && !HasDNSPath(c.DNS.Type)) {
		return fmt.Errorf("dns path %q must be empty, or an absolute path with no query, for an https or h3 resolver", c.DNS.Path)
	}
	if err := ValidFakeIPRange(c.DNS.FakeIPRange); err != nil {
		return err
	}
	if err := ValidateResolvers(c.DNS.Fallback, false); err != nil {
		return err
	}
	if err := ValidateResolvers(c.DNS.Direct, true); err != nil {
		return err
	}
	if err := ValidateHosts(c.DNS.Hosts); err != nil {
		return err
	}
	if err := ValidateDNSCache(c.DNS.NoCache, c.DNS.Stale, c.DNS.CacheSize); err != nil {
		return err
	}
	if err := c.UDPNAT.Validate(); err != nil {
		return err
	}
	if !ValidTLSFingerprint(c.TLSFingerprint) {
		return fmt.Errorf("tls fingerprint %q is not one of %s", c.TLSFingerprint, strings.Join(TLSFingerprints, ", "))
	}
	if !logLevels[c.Log.Level] {
		return fmt.Errorf("log level %q is not one of trace, debug, info, warn, error", c.Log.Level)
	}
	if err := ValidTunExclude(c.TunExclude, c.DNS.FakeIPRange); err != nil {
		return err
	}
	return c.Inbound.validate()
}

func (i Inbound) validate() error {
	switch i.Mode {
	case "", "tun":
		if !slices.Contains(TunStacks, i.Stack) {
			return fmt.Errorf("tun stack %q is not one of system, gvisor, mixed", i.Stack)
		}
		if i.MTU != 0 && (i.MTU < 1280 || i.MTU > MaxTunMTU) {
			return fmt.Errorf("tun mtu %d must be 0 (the default) or from 1280 to %d", i.MTU, MaxTunMTU)
		}
		if i.Listen == "" && i.Port == 0 && i.HTTPPort == 0 && i.User == "" && i.Pass == "" {
			return nil
		}
		return i.validateProxy()
	case "proxy":
		if i.Stack != "" || i.MTU != 0 {
			return errors.New("the tun stack and MTU belong to tun mode")
		}
		return i.validateProxy()
	case "none":
		if i != (Inbound{Mode: "none"}) {
			return errors.New("an engine that takes no traffic has no inbound settings")
		}
		return nil
	}
	return fmt.Errorf("inbound mode %q is not tun, proxy or none", i.Mode)
}

func (i Inbound) validateProxy() error {
	if net.ParseIP(i.Listen) == nil {
		return fmt.Errorf("proxy listen %q is not an IP address", i.Listen)
	}
	if i.Port < 1 || i.Port > 65535 {
		return fmt.Errorf("proxy port %d is out of range", i.Port)
	}
	if i.HTTPPort < 0 || i.HTTPPort > 65535 || i.HTTPPort == i.Port {
		return fmt.Errorf("proxy http port %d is out of range or the other one's", i.HTTPPort)
	}
	if (i.User == "") != (i.Pass == "") {
		return errors.New("proxy user and pass go together")
	}
	return nil
}

// protocol is what the engine knows about a tunnel protocol: the sing-box type
// of its options and whether sing-box models it as an endpoint (it has its own
// tun-like session) or an outbound.
type protocol struct {
	typ      string
	endpoint bool
	// session is set when the tunnel is a login of its own (OpenVPN, OpenConnect): the engine reports connecting, needs_auth
	// and connected for it, and a wrong password must never be tried again by itself. A session tunnel is not loaded just
	// because it exists (see HasSession).
	session bool
	// deny are top-level option keys the engine never accepts on top of deniedKeys: they name programs, log in some other
	// way or weaken TLS.
	deny map[string]bool
	// denyStored are top-level keys an app may not store in a tunnel's options (CheckTunnel refuses them): the sign-in comes
	// from the user when the tunnel starts and the daemon puts it into the engine's options in memory, so the engine itself
	// accepts them, but a saved tunnel never holds them.
	denyStored map[string]bool
}

// HasSession reports whether the protocol is a login session (OpenVPN, OpenConnect, SSTP, IKEv1, IKEv2) and not a stateless proxy: such a
// tunnel is loaded only when it is selected or a list names it, Auto Select never picks it, and a wrong password is never
// retried by itself.
func HasSession(name string) bool { return protocols[name].session }

var protocols = map[string]protocol{
	"openvpn": {typ: "openvpn-client", endpoint: true, session: true},
	// OpenConnect (AnyConnect, GlobalProtect, Fortinet, F5, Pulse, NetScaler): a login session over HTTPS. The sign-in
	// (username, password, one-time code) comes from the app when the tunnel starts, never from the options; the host
	// checks that run a program (csd, hip, tncc, fortinet_host_check) and the browser sign-in (oidc) are refused.
	"openconnect": {typ: "openconnect", endpoint: true, session: true, deny: openConnectDenied, denyStored: signInNotStored},
	// SSTP (PPP inside HTTPS) and IKEv2: login sessions whose user name and password come from the app like OpenConnect's. IKEv2 may
	// sign in with a pre-shared key or a client certificate instead; those are the server's settings and stay in the options.
	"sstp":  {typ: "sstp-client", endpoint: true, session: true, deny: onDemandDenied, denyStored: signInNotStored},
	"ikev2": {typ: "ikev2-client", endpoint: true, session: true, deny: onDemandDenied, denyStored: signInNotStored},
	// IKEv1 (Cisco's IPsec) is the engine's own: sing-box has none. Its user name and password (XAUTH) come from the app like IKEv2's.
	"ikev1": {typ: IKEv1Type, endpoint: true, session: true, denyStored: signInNotStored},
	// Proxy protocols: sing-box outbounds with no session of their own, so the
	// engine reports them as ready (usable once it runs), not connected. Their
	// options come from importers/links.
	"vless":       {typ: "vless"},
	"vmess":       {typ: "vmess"},
	"trojan":      {typ: "trojan"},
	"shadowsocks": {typ: "shadowsocks"},
	"hysteria2":   {typ: "hysteria2"},
	"tuic":        {typ: "tuic"},
	"anytls":      {typ: "anytls"},
	"hysteria":    {typ: "hysteria"},
	"socks":       {typ: "socks"},
	"http":        {typ: "http"},
	"ssh":         {typ: "ssh"},
	"snell":       {typ: "snell"},
	// WireGuard is an endpoint in sing-box (it has addresses of its own), but a session-less one: the engine reports it
	// ready, like the outbounds. With `system` off it runs in the engine's userspace stack and creates no device.
	"wireguard": {typ: "wireguard", endpoint: true},
	// MASQUE (CONNECT-IP: IP packets inside HTTP/3 or HTTP/2) is an endpoint of the same kind: it connects when it is used and reports
	// no state.
	"masque": {typ: "masque-client", endpoint: true, deny: masqueDenied},
	// NaiveProxy is Chrome's own network stack (Cronet).
	"naive": {typ: "naive"},
}

// CheckTunnel reports why options can't run as the protocol's tunnel, or nil.
// Importers' output goes through it before an app stores anything.
func CheckTunnel(protocol string, options []byte) error {
	t := Tunnel{ID: "check", Name: "check", Protocol: protocol, Options: options}
	if err := t.validate(); err != nil {
		return err
	}
	var o map[string]any
	if err := json.Unmarshal(options, &o); err != nil {
		return err
	}
	stored := foldedSet(protocols[protocol].denyStored)
	for k := range o {
		if stored[canonicalKey(k)] {
			return fmt.Errorf("option %q is not stored with a %s tunnel: it is asked for when the tunnel starts", k, protocol)
		}
	}
	return nil
}

// Protocols lists the protocol names the engine accepts.
func Protocols() []string {
	out := make([]string, 0, len(protocols))
	for n := range protocols {
		out = append(out, n)
	}
	return out
}

func (t Tunnel) validate() error {
	if !ValidID(t.ID) {
		return fmt.Errorf("id: use lowercase letters, digits, - and _ (1-32 characters)")
	}
	if t.Name == "" || len(t.Name) > maxName {
		return fmt.Errorf("name: 1 to %d characters", maxName)
	}
	p, ok := protocols[t.Protocol]
	if !ok {
		return fmt.Errorf("protocol %q is not supported", t.Protocol)
	}
	if len(t.Bypass) > maxBypass {
		return fmt.Errorf("bypass: at most %d networks", maxBypass)
	}
	for _, b := range t.Bypass {
		p, err := netip.ParsePrefix(b)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
			return fmt.Errorf("bypass: %q is not an IPv4 network of at most a /8", b)
		}
	}
	_, err := t.options(p)
	return err
}

// deniedKeys can reach the disk or steer the engine's own traffic out of its
// routing; they never come from a tunnel's options. Keys ending in _path read
// files. The engine sets tag, system and domain_resolver itself.
var deniedKeys = map[string]bool{
	"detour": true, "bind_interface": true, "inet4_bind_address": true, "inet6_bind_address": true,
	"routing_mark": true, "protect_path": true, "netns": true, "domain_resolver": true,
	"network_strategy": true, "network_type": true, "fallback_network_type": true, "fallback_delay": true,
}

// openConnectDenied are OpenConnect options the engine never takes from a tunnel: cookies, forms answered ahead of time,
// helpers that run a program, and the keys that weaken TLS.
var openConnectDenied = map[string]bool{
	"cookie": true, "form_entries": true,
	"csd": true, "hip": true, "tncc": true, "fortinet_host_check": true,
	"allow_insecure_crypto": true,
}

// onDemandDenied: with on_demand the session starts with the first packet and ends by itself, so its state would say nothing.
var onDemandDenied = map[string]bool{"on_demand": true}

// signInNotStored are the sign-in keys: the daemon adds them to the options in memory when the tunnel starts.
var signInNotStored = map[string]bool{"username": true, "password": true}

// options checks the tunnel's options and returns them as an object. Options
// come from links and files and run in a privileged process: whatever could
// read a file or change where the engine's own traffic goes is refused, at any depth.
func (t Tunnel) options(p protocol) (map[string]any, error) {
	var o map[string]any
	if err := json.Unmarshal(t.Options, &o); err != nil || o == nil {
		return nil, fmt.Errorf("options must be a JSON object")
	}
	if o["type"] != p.typ {
		return nil, fmt.Errorf("options type %v does not match protocol %s (%s)", o["type"], t.Protocol, p.typ)
	}
	if bad := deniedKey(o); bad != "" {
		return nil, fmt.Errorf("option %q is not allowed", bad)
	}
	denied := foldedSet(p.deny)
	for k := range o {
		// The engine sets tag and system itself (Build); another spelling of them would be read by sing-box after the engine's.
		if c := canonicalKey(k); (c == canonicalKey("tag") && k != "tag") || (c == canonicalKey("system") && k != "system") {
			return nil, fmt.Errorf("option %q is not allowed", k)
		}
		if denied[canonicalKey(k)] {
			return nil, fmt.Errorf("option %q is not allowed for %s", k, t.Protocol)
		}
	}
	var err error
	switch t.Protocol {
	case "openconnect":
		err = checkOpenConnect(o)
	case "sstp":
		err = checkSSTP(o)
	case "ikev2":
		err = checkIKEv2(o)
	case "ikev1":
		err = checkIKEv1(o)
	case "masque":
		err = checkMASQUE(o)
	case "naive":
		err = checkNaive(o)
	case "hysteria2":
		err = checkHysteria2(o)
	}
	if err != nil {
		return nil, err
	}
	if _, err := checkShadowTLS(t.Protocol, o); err != nil {
		return nil, err
	}
	return o, nil
}

// harmlessPathKeys end in _path but name no file: tcp_multi_path is Multipath TCP.
var harmlessPathKeys = map[string]bool{"tcp_multi_path": true}

// canonicalKey is a JSON key as sing-box's decoder compares it: sing-box matches a field's name exactly, then without regard
// to case (Unicode simple folding, so "ſ" is an "s" and the Kelvin sign a "k"). A check that compared keys exactly would
// pass "CSD" or "Wrapper_Path" and sing-box would still read them as csd and wrapper_path. Every deny check goes through this.
func canonicalKey(k string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		return min
	}, k)
}

// foldedSet is set with its keys canonical, for lookups by canonicalKey.
func foldedSet(set map[string]bool) map[string]bool {
	out := make(map[string]bool, len(set))
	for k, v := range set {
		out[canonicalKey(k)] = v
	}
	return out
}

var (
	pathSuffix             = canonicalKey("_path")
	deniedKeysFolded       = foldedSet(deniedKeys)
	harmlessPathKeysFolded = foldedSet(harmlessPathKeys)
)

// getFold reads a key of a decoded object the way sing-box would: exact name first, then any name that folds to it.
func getFold(o map[string]any, name string) (any, bool) {
	if v, ok := o[name]; ok {
		return v, true
	}
	want := canonicalKey(name)
	for k, v := range o {
		if canonicalKey(k) == want {
			return v, true
		}
	}
	return nil, false
}

func deniedKey(v any) string {
	switch x := v.(type) {
	case map[string]any:
		// Two keys that sing-box reads as one name (it takes the last it decodes, and Go sorts keys by byte, so a folded
		// spelling like "ſystem" decodes after "system") would let a value that was checked be overridden by one that wasn't.
		seen := make(map[string]string, len(x))
		for k := range x {
			c := canonicalKey(k)
			if other, dup := seen[c]; dup {
				return fmt.Sprintf("%s (the same name as %s)", k, other)
			}
			seen[c] = k
		}
		for k, child := range x {
			c := canonicalKey(k)
			if deniedKeysFolded[c] || (strings.HasSuffix(c, pathSuffix) && !harmlessPathKeysFolded[c]) {
				return k
			}
			if bad := deniedKey(child); bad != "" {
				return bad
			}
		}
	case []any:
		for _, child := range x {
			if bad := deniedKey(child); bad != "" {
				return bad
			}
		}
	}
	return ""
}

// HasEndpoint is whether the protocol is a sing-box endpoint (WireGuard, OpenVPN, OpenConnect) and not an outbound.
func HasEndpoint(name string) bool { return protocols[name].endpoint }

// Pool is a set of tunnels that share the default route, one connection at a time.
type Pool struct {
	Strategy string   `json:"strategy"`          // round_robin or sticky
	Members  []string `json:"members"`           // tunnel IDs
	TTLSec   int      `json:"ttl_sec,omitempty"` // sticky: how long a site keeps its server; 0 is ten minutes
}
