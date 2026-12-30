package api

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/status"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
	"github.com/split-route/core/warp"
)

// Requests come in as proto and become the domain types, which Validate; responses go out the other way. Nothing here
// decides anything: a value that is wrong is refused by Validate, never fixed up.

func ts(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func snapshotFromPB(p *pb.Snapshot) (Snapshot, error) {
	s := Snapshot{
		VPN: p.GetVpn(), ListsOn: p.GetListsOn(), Selected: p.GetSelected(),
		Final:     FinalSpec{Action: rules.Action(p.GetFinal().GetAction()), Tunnel: p.GetFinal().GetTunnel()},
		BlockQUIC: p.GetBlockQuic(), BlockSTUN: p.GetBlockStun(), BlockDNSBypass: p.GetBlockDnsBypass(), Stats: p.GetStats(), Usage: p.GetUsage(), BlockIPv6: p.GetBlockIpv6(),
		TLSFingerprint: p.GetTlsFingerprint(), TLSFragment: p.GetTlsFragment(), TLSRecordFragment: p.GetTlsRecordFragment(), Retry: p.GetRetry(), LoadAll: p.GetLoadAll(),
		KillSwitch: p.GetKillSwitch(), KillSwitchLAN: p.GetKillSwitchLan(), KillSwitchAlways: p.GetKillSwitchAlways(), KillSwitchFrom: p.GetKillSwitchFrom(), Ordered: p.GetOrdered(), ExcludeApps: p.GetExcludeApps(),
		Tunnels: make([]TunnelSpec, 0, len(p.GetTunnels())), Lists: make([]ListSpec, 0, len(p.GetLists())),
	}
	if d := p.GetDns(); d != nil {
		s.DNS = &DNSSpec{Type: d.GetType(), Server: d.GetServer(), FakeIP: d.GetFakeIp(), FakeIPRange: d.GetFakeIpRange(), Port: int(d.GetPort()), Path: d.GetPath(), Fallback: dnsResolvers(d.GetFallback()), Direct: dnsResolvers(d.GetDirect()),
			MDNS: d.GetMdns(), NoCache: d.GetNoCache(), CacheSize: int(d.GetCacheSize()), Stale: d.GetStale()}
		for _, x := range d.GetHosts() {
			s.DNS.Hosts = append(s.DNS.Hosts, config.Host{Name: x.GetName(), Addresses: x.GetAddresses()})
		}
	}
	if t := p.GetTun(); t != nil {
		s.Tun = &TunSpec{Stack: t.GetStack(), MTU: int(t.GetMtu()), Exclude: t.GetExclude(),
			UDPNAT: config.UDPNAT{Timeout: int(t.GetUdpTimeout()), Mapping: t.GetUdpMapping(), Filtering: t.GetUdpFiltering(), Max: int(t.GetUdpNatMax())}}
	}
	if w := p.GetWarp(); w != nil {
		s.Warp = warpFromPB(w)
	}
	if x := p.GetLatency(); x != nil {
		s.Latency = &LatencySpec{Method: x.GetMethod(), URL: x.GetUrl(), TimeoutMS: int(x.GetTimeoutMs()), IntervalSec: int(x.GetIntervalSec())}
	}
	if x := p.GetAuto(); x != nil {
		s.Auto = &AutoSpec{
			Strategy: x.GetStrategy(), Members: x.GetMembers(), ActiveCount: int(x.GetActiveCount()), ToleranceMS: int(x.GetToleranceMs()),
			TolerancePct: int(x.GetTolerancePct()), MinStaySec: int(x.GetMinStaySec()), IntervalSec: int(x.GetIntervalSec()),
			JitterWeight: int(x.GetJitterWeight()), MaxSwitches: int(x.GetMaxSwitches()), URL: x.GetUrl(), TimeoutSec: int(x.GetTimeoutSec()), StickyTTLSec: int(x.GetStickyTtlSec()),
		}
	}
	if x := p.GetProxy(); x != nil {
		s.Proxy = &ProxySpec{Port: int(x.GetPort()), HTTPPort: int(x.GetHttpPort()), LAN: x.GetLan(), Tun: x.GetTun(), User: x.GetUser(), Pass: x.GetPass()}
	}
	for _, t := range p.GetTunnels() {
		ts := TunnelSpec{
			ID: t.GetId(), Name: t.GetName(), Protocol: t.GetProtocol(), Profile: t.GetProfile(), Options: t.GetOptions(),
			NeedsAuth: t.GetNeedsAuth(), Username: t.GetUsername(), Password: t.GetPassword(), Via: t.GetVia(), KeyPassword: t.GetKeyPassword(), NoServerDNS: t.GetNoServerDns(),
		}
		if t.GetWarp() != nil {
			w, err := warpFromPB(t.GetWarp()).Config()
			if err != nil {
				return Snapshot{}, fmt.Errorf("tunnel %q: %w", t.GetName(), err)
			}
			ts.Protocol, ts.Options, ts.Warp = w.Protocol, w.Options, true
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	for _, l := range p.GetLists() {
		ls := ListSpec{
			Name: l.GetName(), Action: rules.Action(l.GetAction()), Tunnel: l.GetTunnel(), Format: l.GetFormat(),
			Entries: l.GetEntries(), Text: l.GetText(), Data: l.GetData(), Threat: l.GetThreat(),
		}
		if r := l.GetRules(); r != nil {
			rs, err := ruleSpecFromPB(r)
			if err != nil {
				return Snapshot{}, fmt.Errorf("list %q: %w", l.GetName(), err)
			}
			ls.Rules = &rs
		}
		s.Lists = append(s.Lists, ls)
	}
	return s, nil
}

func warpFromPB(w *pb.WarpSpec) *WarpSpec {
	return &WarpSpec{Settings: warp.Settings{After: w.GetAfter(), Protocol: w.GetProtocol(), MTU: int(w.GetMtu()), Server: w.GetServer(), Port: int(w.GetPort()), ServerName: w.GetServerName()}, Keys: w.GetKeys()}
}

func ruleSpecFromPB(r *pb.RuleSpec) (config.RuleSpec, error) {
	ports := make([]uint16, 0, len(r.GetPort()))
	for _, p := range r.GetPort() {
		if p > 65535 { // never let a value wrap into a valid port
			return config.RuleSpec{}, fmt.Errorf("port %d is out of range", p)
		}
		ports = append(ports, uint16(p))
	}
	return config.RuleSpec{
		Mode: r.GetMode(), Invert: r.GetInvert(),
		Domain: r.GetDomain(), DomainSuffix: r.GetDomainSuffix(), DomainKeyword: r.GetDomainKeyword(), DomainRegex: r.GetDomainRegex(),
		IPCIDR: r.GetIpCidr(), Port: ports, PortRange: r.GetPortRange(),
		ProcessName: r.GetProcessName(), ProcessPath: r.GetProcessPath(), ProcessPathRegex: r.GetProcessPathRegex(),
		Applications: r.GetApplications(), Network: r.GetNetwork(),
		Protocol: r.GetProtocol(), Client: r.GetClient(), IPVersion: int(r.GetIpVersion()), RuleSets: r.GetRuleSets(),
		NetworkMatch: config.NetworkMatch{NetworkType: r.GetNetworkType(), WiFiSSID: r.GetWifiSsid(), WiFiBSSID: r.GetWifiBssid(), GatewayMAC: r.GetGatewayMacAddress()},
	}, nil
}

func blockedToPB(b status.Blocked) *pb.BlockedRequest {
	return &pb.BlockedRequest{Id: b.ID, Network: b.Network, Host: b.Host, Address: b.Address, Port: uint32(b.Port), App: b.App, Protocol: b.Protocol,
		Rule: b.Rule, List: b.List, Count: b.Count, FirstMs: b.First.UnixMilli(), LastMs: b.Last.UnixMilli()}
}

func statusToPB(s Status) *pb.StatusResponse {
	r := &pb.StatusResponse{
		Version: s.Version, ApiRev: int32(s.APIRev), BootId: s.BootID, Running: s.Running, Connected: int32(s.Connected),
		Tunnels: make(map[string]*pb.TunnelStatus, len(s.Tunnels)), AppliedAt: ts(s.AppliedAt), ConnectedSinceMs: s.ConnectedSince,
		Warnings: s.Warnings, Error: s.Error, Unavailable: s.Unavailable, ProxyError: s.ProxyError,
		KillSwitch: &pb.KillSwitchStatus{Armed: s.KillSwitch.Armed, Error: s.KillSwitch.Error},
	}
	if len(s.Tested) > 0 {
		r.Tested = make(map[string]*pb.TestRecord, len(s.Tested))
		for id, t := range s.Tested {
			r.Tested[id] = &pb.TestRecord{Ms: int32(t.MS), Error: t.Error, Detail: t.Detail, AtMs: t.AtMS, Method: t.Method, Url: t.URL}
		}
	}
	if l := s.Latency; l != nil {
		r.Latency = &pb.LatencyStatus{Tunnel: l.Tunnel, AtMs: l.AtMS, PingMs: int32(l.PingMS), JitterMs: int32(l.JitterMS), LossPct: int32(l.LossPct), Sent: int32(l.Sent), Running: l.Running, Down: l.Down}
	}
	if w := s.Warp; w != nil {
		r.Warp = &pb.WarpStatus{State: w.State, Error: w.Error}
	}
	if len(s.Exits) > 0 {
		r.Exits = make(map[string]*pb.ExitInfo, len(s.Exits))
		for id, x := range s.Exits {
			r.Exits[id] = &pb.ExitInfo{Ip: x.IP, Country: x.Country, Provider: x.Provider, AtMs: x.AtMS}
		}
	}
	if x := s.Exit; x != nil {
		r.Exit = &pb.ExitStatus{Ip: x.IP, Country: x.Country, Provider: x.Provider, Tunnel: x.Tunnel, AtMs: x.AtMS}
	}
	if a := s.Auto; a != nil {
		r.Auto = &pb.AutoStatus{Current: a.Current, Active: a.Active, Results: make(map[string]int32, len(a.Results)), PassAtMs: a.PassAtMS, Checking: a.Checking, Note: a.Note, SwitchFrom: a.SwitchFrom, SwitchReason: a.SwitchReason, SwitchAtMs: a.SwitchAtMS, Pooled: a.Pooled}
		for id, ms := range a.Results {
			r.Auto.Results[id] = int32(ms)
		}
		if len(a.Speeds) > 0 {
			r.Auto.Speeds = make(map[string]int32, len(a.Speeds))
			for id, kbps := range a.Speeds {
				r.Auto.Speeds[id] = int32(kbps)
			}
		}
	}
	for id, t := range s.Tunnels {
		r.Tunnels[id] = &pb.TunnelStatus{State: string(t.State), Error: t.Error, Need: t.Need, LocalIp: t.LocalIP, RemoteIp: t.RemoteIP, Since: ts(t.Since)}
	}
	for _, b := range s.Threats {
		r.Threats = append(r.Threats, blockedToPB(b))
	}
	for _, l := range s.Lists {
		r.Lists = append(r.Lists, &pb.ListCount{Name: l.Name, Action: string(l.Action), Entries: int32(l.Entries)})
	}
	return r
}

func trafficToPB(t Traffic) *pb.TrafficResponse {
	r := &pb.TrafficResponse{Recording: true}
	for _, b := range t.Buckets {
		r.Buckets = append(r.Buckets, &pb.TrafficBucket{
			Bucket: b.Bucket, DirectDown: b.DirectDown, DirectUp: b.DirectUp, ProxyDown: b.ProxyDown, ProxyUp: b.ProxyUp,
			PeakDown: b.PeakDown, PeakUp: b.PeakUp,
		})
	}
	for _, s := range t.Speeds {
		r.Speeds = append(r.Speeds, &pb.SpeedSample{TMs: s.T, Down: s.Down, Up: s.Up})
	}
	if s := t.Session; s != nil {
		r.Session = &pb.TrafficSession{SinceMs: s.Since, Down: s.Down, Up: s.Up, PeakDown: s.PeakDown, PeakUp: s.PeakUp}
	}
	return r
}

func dnsResolvers(in []*pb.DnsResolver) []DNSResolver {
	var out []DNSResolver
	for _, r := range in {
		out = append(out, DNSResolver{Type: r.GetType(), Server: r.GetServer(), Port: int(r.GetPort()), Path: r.GetPath()})
	}
	return out
}
