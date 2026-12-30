package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
	"github.com/split-route/core/ikev1"
)

// protocolIKEv1 is the endpoint's name in its status, as sing-box names its own.
const protocolIKEv1 = "IKEv1"

type ikev1Options struct {
	option.DialerOptions
	config.IKEv1
	System bool `json:"system,omitempty"` // Build sets it to false for every endpoint
}

// ikev1Endpoint puts the engine's IKEv1 client (package ikev1) behind sing-box's userspace network stack. It follows sing-box's own IKEv2
// endpoint (protocol/ikev2, GPL-3.0, Copyright (C) 2022 by nekohasekai).
type ikev1Endpoint struct {
	endpoint.Adapter
	ctx       context.Context
	router    adapter.Router
	dnsRouter adapter.DNSRouter
	network   adapter.NetworkManager
	logger    log.ContextLogger
	server    string
	client    *ikev1.Client
	options   *device.Options
	device    device.Device

	mu      sync.Mutex
	started bool
	state   atomic.Pointer[ikev1.Config] // nil until the server gave one
}

var (
	_ adapter.VPNEndpoint                 = (*ikev1Endpoint)(nil)
	_ adapter.OutboundWithPreferredRoutes = (*ikev1Endpoint)(nil)
	_ adapter.FlowOutbound                = (*ikev1Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ikev1Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ikev1Endpoint)(nil)
	_ tun.Port                            = (*ikev1Endpoint)(nil)
)

var errIKEv1NotReady = E.New("endpoint is not ready yet")

const ikev1MTU = 1400

func registerIKEv1(reg *endpoint.Registry) {
	endpoint.Register[ikev1Options](reg, config.IKEv1Type, newIKEv1)
}

func newIKEv1(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o ikev1Options) (adapter.Endpoint, error) {
	e := &ikev1Endpoint{
		Adapter: endpoint.NewAdapterWithDialerOptions(config.IKEv1Type, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, o.DialerOptions),
		ctx:     ctx, router: router, logger: logger, server: o.Server,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx), network: service.FromContext[adapter.NetworkManager](ctx),
	}
	server := M.ParseSocksaddrHostPort(o.Server, 500)
	out, err := dialer.NewWithOptions(dialer.Options{Context: ctx, Options: o.DialerOptions, RemoteIsDomain: server.IsDomain(), ResolverOnDetour: true, NewDialer: true})
	if err != nil {
		return nil, err
	}
	var query adapter.DNSQueryOptions
	if r, ok := out.(dialer.ResolveDialer); ok {
		query = r.QueryOptions()
	}
	co := o.Client()
	co.RootCAs = adapter.RootPoolFromContext(ctx)
	co.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		return out.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(a))
	}
	co.Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return e.dnsRouter.Lookup(ctx, name, query)
	}
	co.OnConfig = e.configure
	co.Deliver = e.deliver
	if e.client, err = ikev1.New(co); err != nil {
		return nil, err
	}
	mtu := uint32(ikev1MTU)
	if o.MTU != 0 {
		mtu = uint32(o.MTU)
	}
	e.options = &device.Options{
		Context: ctx, Logger: logger, Handler: e, UDPTimeout: C.UDPTimeout, ICMPTimeout: C.ICMPTimeout,
		InterfaceFinder: e.network.InterfaceFinder(), NamePrefix: "ikev1", MTU: mtu, Configuration: device.Configuration{MTU: mtu},
	}
	return e, nil
}

func (e *ikev1Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		e.options.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		d, err := device.New(*e.options)
		if err != nil {
			return err
		}
		scope.Add(d.Close)
		d.SetPacketWriter(e.writeBuffers)
		e.device, e.options = d, nil
	case adapter.StartStatePostStart:
		if err := e.client.Start(); err != nil {
			return err
		}
		scope.Add(e.client.Close)
	}
	return nil
}

// configure gives the network stack the address the server chose.
func (e *ikev1Endpoint) configure(c ikev1.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.state.Load()
	if old == nil || old.Address != c.Address || old.MTU != c.MTU {
		if err := e.device.UpdateConfiguration(device.Configuration{MTU: uint32(c.MTU), Address: []netip.Prefix{netip.PrefixFrom(c.Address, 32)}}); err != nil {
			return E.Cause(err, "update device configuration")
		}
	}
	if !e.started {
		if err := e.device.Start(); err != nil {
			return E.Cause(err, "start device")
		}
		e.started = true
	}
	e.state.Store(&c)
	return nil
}

func (e *ikev1Endpoint) deliver(packet []byte) {
	if e.state.Load() == nil {
		return
	}
	b := buf.NewSize(e.device.FrontHeadroom() + len(packet))
	b.Resize(e.device.FrontHeadroom(), 0)
	_, _ = b.Write(packet)
	if err := e.device.WriteInboundBuffers([]*buf.Buffer{b}); err != nil {
		e.logger.Debug(E.Cause(err, "write packet to device"))
	}
	b.Release()
}

func (e *ikev1Endpoint) ready() error {
	st := e.client.Status()
	switch {
	case st.Ready && e.state.Load() != nil:
		return nil
	case st.Terminal != nil:
		return st.Terminal
	case st.LastError != nil:
		return E.Cause(st.LastError, "endpoint is not ready yet")
	}
	return errIKEv1NotReady
}

func (e *ikev1Endpoint) writeBuffers(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	packets := make([][]byte, len(buffers))
	for i, b := range buffers {
		packets[i] = b.Bytes()
	}
	if err := e.WritePackets(packets); !errors.Is(err, errIKEv1NotReady) {
		return err
	}
	return nil
}

// WritePackets sends packets through the tunnel. One it can't carry (too big, or IPv6) is answered the way a router would.
func (e *ikev1Endpoint) WritePackets(packets [][]byte) error {
	c := e.state.Load()
	if c == nil {
		return errIKEv1NotReady
	}
	var last error
	for _, p := range packets {
		switch {
		case len(p) == 0:
		case p[0]>>4 != 4:
			e.reject(p, tun.ICMPErrorNoRoute, 0)
		case len(p) > c.MTU:
			e.reject(p, tun.ICMPErrorPacketTooBig, uint32(c.MTU))
		default:
			if err := e.client.Write(p); errors.Is(err, ikev1.ErrNotReady) {
				return errIKEv1NotReady
			} else if err != nil {
				last = err
			}
		}
	}
	return last
}

func (e *ikev1Endpoint) reject(packet []byte, kind tun.ICMPError, mtu uint32) {
	from, from6 := e.device.PortAddresses()
	if packet[0]>>4 == 6 {
		from = from6
	}
	head := e.device.FrontHeadroom()
	reply, ok := tun.BuildICMPError(packet, kind, from, mtu, head)
	if !ok {
		return
	}
	b := buf.As(reply)
	b.Advance(head)
	if err := e.device.WriteInboundBuffers([]*buf.Buffer{b}); err != nil {
		e.logger.Debug(E.Cause(err, "write ICMP error"))
	}
}

func (e *ikev1Endpoint) VPNStatus() adapter.VPNStatus {
	st := adapter.VPNStatus{ProtocolName: protocolIKEv1}
	s := e.client.Status()
	if s.Terminal != nil {
		st.Error = s.Terminal.Error()
	}
	if s.LastError != nil {
		st.LastError = s.LastError.Error()
	}
	if s.Ready {
		st.TunnelInfo = &adapter.VPNTunnelInfo{Server: e.server, Transport: "udp", Cipher: s.Cipher, DNS: s.Config.DNS, MTU: uint32(s.Config.MTU), ConnectedSince: s.Established}
		st.TunnelInfo.SetAddresses([]netip.Prefix{netip.PrefixFrom(s.Config.Address, 32)})
	}
	return st
}

func (e *ikev1Endpoint) StatusUpdated() <-chan struct{} { return e.client.Updated() }

func (e *ikev1Endpoint) InterfaceUpdated(context.Context) { e.client.UpdateNetwork() }

// ipv4Only: nothing else goes through this tunnel.
var ipv4Only = adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}

var errIPv4Only = E.New("only IPv4 goes through an IKEv1 tunnel")

func (e *ikev1Endpoint) DialContext(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	e.logger.InfoContext(ctx, "outbound ", network, " connection to ", to)
	if err := e.ready(); err != nil {
		return nil, err
	}
	if to.IsDomain() {
		addrs, err := e.dnsRouter.Lookup(ctx, to.Fqdn, ipv4Only)
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.device, network, to, addrs)
	}
	if !to.Unwrap().Addr.Is4() {
		return nil, errIPv4Only
	}
	return e.device.DialContext(ctx, network, to)
}

func (e *ikev1Endpoint) ListenPacketWithDestination(ctx context.Context, to M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", to)
	if err := e.ready(); err != nil {
		return nil, netip.Addr{}, err
	}
	if to.IsDomain() {
		addrs, err := e.dnsRouter.Lookup(ctx, to.Fqdn, ipv4Only)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		c, addr, err := N.ListenSerial(ctx, e.device, to, addrs)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(e.logger, c), addr, nil
	}
	if to.IsIP() && !to.Unwrap().Addr.Is4() {
		return nil, netip.Addr{}, errIPv4Only
	}
	c, err := e.device.ListenPacket(ctx, to)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return iponly.NewPacketConn(e.logger, c), to.Addr, nil
}

func (e *ikev1Endpoint) ListenPacket(ctx context.Context, to M.Socksaddr) (net.PacketConn, error) {
	c, addr, err := e.ListenPacketWithDestination(ctx, to)
	if err != nil {
		return nil, err
	}
	if addr.IsValid() && to != M.SocksaddrFrom(addr, to.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(c), M.SocksaddrFrom(addr, to.Port), to), nil
	}
	return c, nil
}

// ---- packets that come from the tunnel on their own: the server's side opening connections to this device

func (e *ikev1Endpoint) metadata(from, to M.Socksaddr) adapter.InboundContext {
	return adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type(), Source: from, Destination: to}
}

func (e *ikev1Endpoint) local(a netip.Addr) bool {
	c := e.state.Load()
	return c != nil && c.Address == a
}

var loopback4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

func (e *ikev1Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, from, to M.Socksaddr, onClose N.CloseHandlerFunc) {
	m := e.metadata(from, to)
	if e.local(to.Addr) {
		m.OriginDestination = to
		m.Destination.Addr = loopback4
	}
	e.logger.InfoContext(ctx, "inbound connection from ", from, " to ", m.Destination)
	e.router.RouteConnectionEx(ctx, conn, m, onClose)
}

func (e *ikev1Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, from, to M.Socksaddr, onClose N.CloseHandlerFunc) {
	m := e.metadata(from, to)
	if e.local(to.Addr) {
		m.OriginDestination = to
		m.Destination.Addr = loopback4
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), to, m.Destination)
	}
	e.logger.InfoContext(ctx, "inbound packet connection from ", from, " to ", m.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, m, onClose)
}

func (e *ikev1Endpoint) NewDNSPacket(payload []byte, from, to M.Socksaddr, w N.PacketWriter) {
	m := e.metadata(from, to)
	m.Network, m.Protocol = N.NetworkUDP, C.ProtocolDNS
	e.router.HijackDNSPacket(log.ContextWithNewID(e.ctx), payload, w, m)
}

func (e *ikev1Endpoint) JudgeFlow(network uint8, from, to netip.AddrPort, first []byte) tun.FlowVerdict {
	if e.local(to.Addr()) {
		return adapter.JudgeHostFlow(e.ctx, e.network, e.logger, network, from, to)
	}
	return adapter.JudgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}, network, from, to, first)
}

// ---- the port sing-tun hands whole flows to

func (e *ikev1Endpoint) PreMatchFlow(string, netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}
func (e *ikev1Endpoint) PortAddresses() (netip.Addr, netip.Addr) { return e.device.PortAddresses() }
func (e *ikev1Endpoint) PortMTU() uint32                         { return e.device.PortMTU() }
func (e *ikev1Endpoint) UpstreamPort() any                       { return e.device }
func (e *ikev1Endpoint) AttachReturn(r tun.Return) error         { return e.device.AttachReturn(r) }
func (e *ikev1Endpoint) DetachReturn(r tun.Return) error         { return e.device.DetachReturn(r) }

func (e *ikev1Endpoint) PreferredDomain(_ *adapter.InboundContext, domain string) bool {
	c := e.state.Load()
	return c != nil && e.client.Status().Ready && slices.ContainsFunc(c.Domains, func(d string) bool {
		return dns.IsSubDomain(dns.CanonicalName(d), dns.CanonicalName(domain))
	})
}

func (e *ikev1Endpoint) PreferredAddress(_ *adapter.InboundContext, a netip.Addr) bool {
	c := e.state.Load()
	if c == nil || !a.Is4() {
		return false
	}
	st := e.client.Status()
	return st.Ready && st.Remote.Addr() != a && (len(c.Routes) == 0 || slices.ContainsFunc(c.Routes, func(p netip.Prefix) bool { return p.Contains(a) }))
}
