package core

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/split-route/core/config"
	"github.com/split-route/core/internal/pool"
)

// The resolvers the tunnels use (config.DNS.Tunnel) and the ones for direct names (config.DNS.DirectList) are transports of our own,
// so changing them is a swap inside the running engine, never a restart: sing-box has no way to replace a DNS server once it is
// built. The transport holds the real ones (udp, tcp, tls, https or quic, with the tunnel as their detour for the tunnels', none
// for the direct ones) and builds new ones when the settings change. With more than one, they are asked in turn (exchangeChainWith):
// the next when one fails or is slow.

// liveDNSOptions is the whole of what the built config says about a live resolver: which outbound carries it. The address and the
// protocol are the engine's settings (dnsSettings), not part of the config.
type liveDNSOptions struct {
	Detour string `json:"detour,omitempty"`
	// Direct makes it the direct resolvers' (physical network, no detour) and not the tunnels'.
	Direct bool `json:"direct,omitempty"`
	// Resolver is the DNS server that looks up the resolver's own name, when it is a name: the tunnels' one, outside every tunnel.
	Resolver string `json:"resolver,omitempty"`
}

// dnsSettings is the resolvers in force now, and every live transport that has to follow them.
type dnsSettings struct {
	mu         sync.Mutex
	tun        []config.Resolver // the tunnels' (config.DNS.Tunnel)
	direct     []config.Resolver // the physical network's (config.DNS.DirectList)
	live       []*liveDNS        // the tunnels' transports
	liveDirect []*liveDNS
}

func (s *dnsSettings) get(direct bool) []config.Resolver {
	s.mu.Lock()
	defer s.mu.Unlock()
	if direct {
		return slices.Clone(s.direct)
	}
	return slices.Clone(s.tun)
}

// apply makes the resolvers tun and direct (config.DNS.Tunnel and DirectList) and reports whether that changed anything. A transport
// that can't be built leaves the old one in place and the error says why.
func (s *dnsSettings) apply(tun, direct []config.Resolver) (bool, error) {
	s.mu.Lock()
	if slices.Equal(s.tun, tun) && slices.Equal(s.direct, direct) {
		s.mu.Unlock()
		return false, nil
	}
	changedTun, changedDirect := !slices.Equal(s.tun, tun), !slices.Equal(s.direct, direct)
	s.tun, s.direct = slices.Clone(tun), slices.Clone(direct)
	var live []*liveDNS
	if changedTun {
		live = append(live, s.live...)
	}
	if changedDirect {
		live = append(live, s.liveDirect...)
	}
	s.mu.Unlock()
	var errs []error
	for _, l := range live {
		if err := l.reconfigure(); err != nil {
			errs = append(errs, err)
		}
	}
	return true, errors.Join(errs...)
}

func (s *dnsSettings) construct(ctx context.Context, logger log.ContextLogger, tag string, o liveDNSOptions) (adapter.DNSTransport, error) {
	reg := service.FromContext[adapter.DNSTransportRegistry](ctx)
	dial := option.DialerOptions{Detour: o.Detour}
	if o.Resolver != "" {
		dial.DomainResolver = &option.DomainResolveOptions{Server: o.Resolver} // started first: the resolver's name may need it
	}
	l := &liveDNS{
		TransportAdapter: boxDNS.NewTransportAdapterWithRemoteOptions("splitroute-live", tag, option.RemoteDNSServerOptions{RawLocalDNSServerOptions: option.RawLocalDNSServerOptions{DialerOptions: dial}}),
		ctx:              ctx, logger: logger, registry: reg, set: s, detour: o.Detour, resolver: o.Resolver, direct: o.Direct,
	}
	// The real transport is built at Initialize, not here: sing-box calls this constructor with its registry locked, and building a
	// transport asks that registry.
	s.mu.Lock()
	if o.Direct {
		s.liveDirect = append(s.liveDirect, l)
	} else {
		s.live = append(s.live, l)
	}
	s.mu.Unlock()
	return l, nil
}

type liveInner struct {
	ts    []adapter.DNSTransport // the real transports, in the order they are asked
	scope *adapter.Scope         // what the real transports registered to be closed with
	mem   chainMemory            // new settings build a new inner, so a remembered index always names one of ts
}

func (in *liveInner) start(stage adapter.StartStage) error {
	for _, t := range in.ts {
		if err := t.Start(stage, in.scope); err != nil {
			return err
		}
	}
	return nil
}

func (in *liveInner) reset() {
	in.mem.forget()
	for _, t := range in.ts {
		t.Reset()
	}
}

func (in *liveInner) exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	if len(in.ts) == 1 {
		return in.ts[0].Exchange(ctx, m)
	}
	ex := make([]func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), len(in.ts))
	for i, t := range in.ts {
		ex[i] = t.Exchange
	}
	return exchangeChainWith(ctx, m, ex, chainStagger, &in.mem, answered)
}

// liveDNS is a DNS transport that forwards to the current real one.
type liveDNS struct {
	boxDNS.TransportAdapter
	ctx      context.Context
	logger   log.ContextLogger
	registry adapter.DNSTransportRegistry
	set      *dnsSettings
	detour   string
	resolver string
	direct   bool // the physical network's resolvers, not the tunnels'

	cur    atomic.Pointer[liveInner]
	mu     sync.Mutex // serializes Start and reconfigure
	stage  int        // the stages the real transport has been through; -1 before the first
	closed bool
}

// build makes the real transports for the settings now in force. They are not started.
func (l *liveDNS) build() (*liveInner, error) {
	in := &liveInner{scope: adapter.NewScope(l.ctx, l.logger)}
	for _, r := range l.set.get(l.direct) {
		t, err := l.buildOne(r)
		if err != nil {
			in.scope.Close()
			return nil, err
		}
		in.ts = append(in.ts, t)
	}
	if len(in.ts) == 0 {
		in.scope.Close()
		return nil, errors.New("dns: no resolver")
	}
	return in, nil
}

func (l *liveDNS) buildOne(r config.Resolver) (adapter.DNSTransport, error) {
	typ, server := r.Type, r.Server
	if typ == config.ResolverSystem {
		opts, _ := l.registry.CreateOptions(config.SystemDNSType)
		return l.registry.CreateDNSTransport(l.ctx, l.logger, l.Tag(), config.SystemDNSType, opts)
	}
	opts, ok := l.registry.CreateOptions(typ)
	if !ok {
		return nil, fmt.Errorf("dns: no resolver type %q", typ)
	}
	if typ == config.ResolverDHCP {
		return l.registry.CreateDNSTransport(l.ctx, l.logger, l.Tag(), typ, opts)
	}
	body := map[string]any{"server": server}
	if l.detour != "" {
		body["detour"] = l.detour
	}
	if r.Port != 0 {
		body["server_port"] = r.Port
	}
	if config.HasDNSPath(typ) {
		path := r.Path
		if path == "" {
			path = "/dns-query"
		}
		body["path"] = path
	}
	if l.resolver != "" && !config.ValidResolverIP(server) {
		body["domain_resolver"] = l.resolver
	}
	raw, _ := stdjson.Marshal(body)
	if err := json.UnmarshalContext(l.ctx, raw, opts); err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	return l.registry.CreateDNSTransport(l.ctx, l.logger, l.Tag(), typ, opts)
}

// Start forwards each stage to the real transport and closes it with the engine.
func (l *liveDNS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	in := l.cur.Load()
	if in == nil {
		var err error
		if in, err = l.build(); err != nil {
			return err
		}
		l.cur.Store(in)
	}
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.closed = true
			if in := l.cur.Load(); in != nil {
				return in.scope.Close()
			}
			return nil
		})
	}
	if err := in.start(stage); err != nil {
		return err
	}
	l.stage = int(stage)
	return nil
}

// reconfigure builds the real transport for the new settings, takes it through the stages the engine has done, swaps it in, and
// closes the old one. Exchanges already sent to the old one finish or fail; new ones go to the new one.
func (l *liveDNS) reconfigure() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.cur.Load() == nil { // not started: Start builds from the settings now in force
		return nil
	}
	next, err := l.build()
	if err != nil {
		return err
	}
	for st := adapter.StartStateInitialize; int(st) <= l.stage; st++ {
		if err := next.start(st); err != nil {
			next.scope.Close()
			return err
		}
	}
	old := l.cur.Swap(next)
	if old != nil {
		return old.scope.Close()
	}
	return nil
}

func (l *liveDNS) Reset() {
	if in := l.cur.Load(); in != nil {
		in.reset()
	}
}

var errLiveDNSNotStarted = errors.New("dns: the resolver is not started")

func (l *liveDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	in := l.cur.Load()
	if in == nil {
		return nil, errLiveDNSNotStarted
	}
	return in.exchange(ctx, m)
}

func (l *liveDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, cb func(*mDNS.Msg, error)) {
	in := l.cur.Load()
	if in == nil {
		cb(nil, errLiveDNSNotStarted)
		return
	}
	if len(in.ts) == 1 {
		in.ts[0].ExchangeAsync(ctx, m, cb)
		return
	}
	go func() { cb(in.exchange(ctx, m)) }()
}

// newContext is include.Context plus the live resolver and the bootstrap chain, with settings from d. Everything that parses a Build result with sing-box
// needs this one: the built config names a transport type only this engine has.
func newContext(d config.DNS) (context.Context, *dnsSettings) {
	set := &dnsSettings{tun: d.Tunnel(), direct: d.DirectList()}
	reg := include.DNSTransportRegistry()
	boxDNS.RegisterTransport[liveDNSOptions](reg, "splitroute-live", set.construct)
	boxDNS.RegisterTransport[chainOptions](reg, config.ChainDNSType, newChainDNS)
	boxDNS.RegisterTransport[systemOptions](reg, config.SystemDNSType, newSystemDNS)
	obs := include.OutboundRegistry()
	registerPool(obs)
	registerSelector(obs)
	registerPlain(obs)
	eps := include.EndpointRegistry()
	registerIKEv1(eps)
	ctx := box.Context(context.Background(), include.InboundRegistry(), obs, eps, reg,
		include.ServiceRegistry(), include.CertificateProviderRegistry())
	service.MustRegisterPtr(ctx, &poolState{picker: pool.New()})
	return ctx, set
}
