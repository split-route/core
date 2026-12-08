package core

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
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

// The resolver the tunnels use (config.DNS.Remote and Type) is a transport of our own, so changing it is a swap inside the running
// engine, never a restart: sing-box has no way to replace a DNS server once it is built. The transport holds the real one (udp, tcp,
// tls, https or quic, with the tunnel as its detour) and builds a new one when the settings change.

// liveDNSOptions is the whole of what the built config says about a live resolver: which outbound carries it. The address and the
// protocol are the engine's settings (dnsSettings), not part of the config.
type liveDNSOptions struct {
	Detour string `json:"detour,omitempty"`
	// Resolver is the DNS server that looks up the resolver's own name, when it is a name: the tunnels' one, outside every tunnel.
	Resolver string `json:"resolver,omitempty"`
}

// dnsSettings is the resolver the tunnels use now, and every live transport that has to follow it.
type dnsSettings struct {
	mu     sync.Mutex
	typ    string // "" is udp
	server string // "" is 1.1.1.1
	port   uint16 // 0 is the protocol's own
	path   string // https only; "" is /dns-query
	live   []*liveDNS
}

func (s *dnsSettings) get() (typ, server string, port uint16, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	typ, server, path = s.typ, s.server, s.path
	if typ == "" {
		typ = "udp"
	}
	if server == "" {
		server = "1.1.1.1"
	}
	return typ, server, s.port, path
}

// apply makes the resolver typ at server and reports whether that changed anything. A transport that can't be built leaves the old one
// in place and the error says why.
func (s *dnsSettings) apply(typ, server string, port uint16, path string) (bool, error) {
	s.mu.Lock()
	if s.typ == typ && s.server == server && s.port == port && s.path == path {
		s.mu.Unlock()
		return false, nil
	}
	s.typ, s.server, s.port, s.path = typ, server, port, path
	live := append([]*liveDNS(nil), s.live...)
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
		ctx:              ctx, logger: logger, registry: reg, set: s, detour: o.Detour, resolver: o.Resolver,
	}
	// The real transport is built at Initialize, not here: sing-box calls this constructor with its registry locked, and building a
	// transport asks that registry.
	s.mu.Lock()
	s.live = append(s.live, l)
	s.mu.Unlock()
	return l, nil
}

type liveInner struct {
	t     adapter.DNSTransport
	scope *adapter.Scope // what the real transport registered to be closed with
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

	cur    atomic.Pointer[liveInner]
	mu     sync.Mutex // serializes Start and reconfigure
	stage  int        // the stages the real transport has been through; -1 before the first
	closed bool
}

// build makes the real transport for the settings now in force. It is not started.
func (l *liveDNS) build() (*liveInner, error) {
	typ, server, port, path := l.set.get()
	opts, ok := l.registry.CreateOptions(typ)
	if !ok {
		return nil, fmt.Errorf("dns: no resolver type %q", typ)
	}
	body := map[string]any{"server": server, "detour": l.detour}
	if port != 0 {
		body["server_port"] = port
	}
	if typ == "https" {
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
	t, err := l.registry.CreateDNSTransport(l.ctx, l.logger, l.Tag(), typ, opts)
	if err != nil {
		return nil, err
	}
	return &liveInner{t: t, scope: adapter.NewScope(l.ctx, l.logger)}, nil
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
	if err := in.t.Start(stage, in.scope); err != nil {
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
		if err := next.t.Start(st, next.scope); err != nil {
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
		in.t.Reset()
	}
}

var errLiveDNSNotStarted = errors.New("dns: the resolver is not started")

func (l *liveDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	in := l.cur.Load()
	if in == nil {
		return nil, errLiveDNSNotStarted
	}
	return in.t.Exchange(ctx, m)
}

func (l *liveDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, cb func(*mDNS.Msg, error)) {
	in := l.cur.Load()
	if in == nil {
		cb(nil, errLiveDNSNotStarted)
		return
	}
	in.t.ExchangeAsync(ctx, m, cb)
}

// newContext is include.Context plus the live resolver and the bootstrap chain, with settings from d. Everything that parses a Build result with sing-box
// needs this one: the built config names a transport type only this engine has.
func newContext(d config.DNS) (context.Context, *dnsSettings) {
	set := &dnsSettings{typ: d.Type, server: d.Remote, port: d.Port, path: d.Path}
	reg := include.DNSTransportRegistry()
	boxDNS.RegisterTransport[liveDNSOptions](reg, "splitroute-live", set.construct)
	boxDNS.RegisterTransport[chainOptions](reg, config.ChainDNSType, newChainDNS)
	obs := include.OutboundRegistry()
	registerPool(obs)
	ctx := box.Context(context.Background(), include.InboundRegistry(), obs, include.EndpointRegistry(), reg,
		include.ServiceRegistry(), include.CertificateProviderRegistry())
	service.MustRegisterPtr(ctx, &poolState{picker: pool.New()})
	return ctx, set
}
