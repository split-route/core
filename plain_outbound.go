package core

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/split-route/core/config"
)

// singbox-workaround: fragment-wait (see CLAUDE.md)
//
// plainOutbound is sing-box's direct outbound whose connections don't show that they are TCP sockets. sing-box splits a TLS handshake
// (`fragment`) by waiting, on a socket, until the first piece is acknowledged, with no limit but the engine's life: a piece that is lost for
// good (a filter, a network that changed) stops WARP for minutes, its own timeout included. On anything else it pauses for half a second.
type plainOutbound struct{ adapter.Outbound }

type plainConn struct{ net.Conn }

func registerPlain(reg *outbound.Registry) {
	outbound.Register[option.DirectOutboundOptions](reg, config.PlainType, func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.DirectOutboundOptions) (adapter.Outbound, error) {
		ob, err := direct.NewOutbound(ctx, r, l, tag, o)
		if err != nil {
			return nil, err
		}
		return plainOutbound{ob}, nil
	})
}

func (p plainOutbound) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	c, err := p.Outbound.DialContext(ctx, network, d)
	if err != nil {
		return nil, err
	}
	return plainConn{c}, nil
}

// closeGrace is how long an engine that closes may take to end its sessions properly (a VPN's logout).
const closeGrace = 2 * time.Second

// singbox-workaround: fragment-wait (see CLAUDE.md)
//
// closeEngine closes inst, and after closeGrace cancels the context it runs in: sing-box has waits that nothing else ends (the one above, on
// any server with a split handshake), and a close that never returns leaves the service answering nobody.
func closeEngine(inst interface{ Close() error }, cancel context.CancelFunc) error {
	t := time.AfterFunc(closeGrace, cancel)
	defer t.Stop()
	defer cancel()
	return inst.Close()
}
