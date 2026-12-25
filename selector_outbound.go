package core

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
)

// selectorOutbound is sing-box's selector that also tells when a connection through the selected tunnel fails (OnDialFail), so the
// tunnel is tested at once. A failure is only a hint: the site may be the one that is down.
type selectorOutbound struct {
	*group.Selector
	state *poolState
}

// registerSelector takes the place of sing-box's own "selector".
func registerSelector(reg *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](reg, C.TypeSelector, func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.SelectorOutboundOptions) (adapter.Outbound, error) {
		st := service.PtrFromContext[poolState](ctx)
		if st == nil {
			return nil, errors.New("selector: no state in the context")
		}
		ob, err := group.NewSelector(ctx, r, l, tag, o)
		if err != nil {
			return nil, err
		}
		return &selectorOutbound{Selector: ob.(*group.Selector), state: st}, nil
	})
}

func (s *selectorOutbound) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	via := s.Selected(network)
	c, err := s.Selector.DialContext(ctx, network, d)
	s.report(ctx, via, err)
	return c, err
}

func (s *selectorOutbound) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	via := s.Selected("udp")
	c, err := s.Selector.ListenPacket(ctx, d)
	s.report(ctx, via, err)
	return c, err
}

// report passes a failure on, unless the application gave up or the pool carried it (which reports its own members), or it was WARP under a server (whose own failure is reported).
func (s *selectorOutbound) report(ctx context.Context, via adapter.Outbound, err error) {
	if err == nil || via == nil || via.Tag() == config.PoolTag || via.Tag() == config.WarpTag || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s.state.picker.Failed(config.TunnelID(via.Tag()))
}
