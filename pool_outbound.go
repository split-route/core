package core

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"weak"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
	"github.com/split-route/core/internal/pool"
)

// poolType is the outbound type that spreads connections over a set of servers (auto select's per-connection kinds). It is built
// with every tunnel as a candidate and never changes with the settings, so turning it on or off is a switch of the selector, never a
// restart; which servers it uses, and how, is set while it runs (poolState).
const poolType = "splitroute-pool"

// poolState is what the running engine's pool outbound reads: the picker, and the outbounds it picks from.
type poolState struct {
	picker *pool.Picker
	used   sync.Map     // connKey → the ID of the tunnel that carries the connection
	warp   atomic.Value // the ID of the tunnel that carries WARP's own connection, and so everything inside it
}

// connKey tells a connection from the others: sing-box makes a chain of outbounds for each, and both what it tracks of the connection and
// the context it dials with have that same one. Weak, so that an entry lives as long as the connection is listed.
type connKey = weak.Pointer[adapter.Outbound]

func (s *poolState) note(ctx context.Context, id string) {
	md := adapter.ContextFrom(ctx)
	if md == nil {
		return
	}
	if md.Outbound == config.WarpTag { // sing-box names the one that dials for itself
		s.warp.Store(id)
		return
	}
	if len(md.OutboundChain) == 0 {
		return
	}
	first := &md.OutboundChain[0]
	k := weak.Make(first)
	if _, had := s.used.Swap(k, id); !had {
		runtime.AddCleanup(first, func(k connKey) { s.used.Delete(k) }, k)
	}
}

// warpTunnel is the one that carries WARP when that comes after the pool; empty while WARP has not connected.
func (s *poolState) warpTunnel() string {
	if s == nil {
		return ""
	}
	t, _ := s.warp.Load().(string)
	return t
}

// tunnel is the one that carries the connection with this chain; empty while it is not dialed.
func (s *poolState) tunnel(chain []adapter.Outbound) string {
	if s == nil || len(chain) == 0 {
		return ""
	}
	id, _ := s.used.Load(weak.Make(&chain[0]))
	t, _ := id.(string)
	return t
}

type poolOptions struct {
	Outbounds []string `json:"outbounds"`
}

type poolOutbound struct {
	outbound.Adapter
	ctx      context.Context
	manager  adapter.OutboundManager
	logger   logger.ContextLogger
	state    *poolState
	tags     map[string]string // tunnel ID → outbound tag
	outbound map[string]adapter.Outbound
}

func registerPool(reg *outbound.Registry) {
	outbound.Register[poolOptions](reg, poolType, func(ctx context.Context, _ adapter.Router, l log.ContextLogger, tag string, o poolOptions) (adapter.Outbound, error) {
		st := service.PtrFromContext[poolState](ctx)
		if st == nil {
			return nil, errors.New("pool: no state in the context")
		}
		if len(o.Outbounds) == 0 {
			return nil, errors.New("pool: no outbounds")
		}
		tags := map[string]string{}
		for _, t := range o.Outbounds {
			tags[config.TunnelID(t)] = t
		}
		return &poolOutbound{
			Adapter: outbound.NewAdapter(poolType, tag, []string{N.NetworkTCP, N.NetworkUDP}, o.Outbounds),
			ctx:     ctx, manager: service.FromContext[adapter.OutboundManager](ctx), logger: l, state: st, tags: tags,
			outbound: map[string]adapter.Outbound{},
		}, nil
	})
}

func (p *poolOutbound) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	for id, tag := range p.tags {
		ob, ok := p.manager.Outbound(tag)
		if !ok {
			return errors.New("pool: outbound not found: " + tag)
		}
		p.outbound[id] = ob
	}
	return nil
}

// key is what a connection is grouped by.
func key(ctx context.Context, d M.Socksaddr) string {
	domain := ""
	if md := adapter.ContextFrom(ctx); md != nil {
		domain = md.Domain
	}
	if domain == "" && d.IsDomain() {
		domain = d.Fqdn
	}
	return pool.KeyOf(domain, d.Addr.String())
}

var errNoMembers = errors.New("auto select has no server ready")

func (p *poolOutbound) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	k := key(ctx, d)
	var last error = errNoMembers
	for _, id := range p.state.picker.Order(k) {
		ob := p.outbound[id]
		if ob == nil {
			continue
		}
		c, err := ob.DialContext(ctx, network, d)
		if err == nil {
			p.state.picker.Used(k, id)
			p.state.note(ctx, id)
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		p.state.picker.Failed(id)
		last = err
	}
	return nil, last
}

func (p *poolOutbound) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	k := key(ctx, d)
	var last error = errNoMembers
	for _, id := range p.state.picker.Order(k) {
		ob := p.outbound[id]
		if ob == nil {
			continue
		}
		c, err := ob.ListenPacket(ctx, d)
		if err == nil {
			p.state.picker.Used(k, id)
			p.state.note(ctx, id)
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		p.state.picker.Failed(id)
		last = err
	}
	return nil, last
}
