package core

import (
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// connections reads a running engine's connections. sing-box tracks them anyway (the open ones and the last 1000 closed), each with the
// program it came from; what is added is which list decided.
type connections struct {
	flows   *trafficcontrol.Manager
	origins map[adapter.Rule]config.RuleOrigin
	pool    *poolState
}

// programOf is what names a program: its path, or on Android its package.
func programOf(o *adapter.ConnectionOwner) string {
	if len(o.ProcessPaths) > 0 {
		return o.ProcessPaths[0]
	}
	if len(o.PackageNames) > 0 {
		return o.PackageNames[0]
	}
	return ""
}

func newConnections(flows *trafficcontrol.Manager, rules []adapter.Rule, origins []config.RuleOrigin, p *poolState) *connections {
	c := &connections{flows: flows, pool: p, origins: map[adapter.Rule]config.RuleOrigin{}}
	for i, r := range rules {
		if i < len(origins) {
			c.origins[r] = origins[i]
		}
	}
	return c
}

// list is every open connection, and those that closed at closedSince or later.
func (c *connections) list(closedSince time.Time, listName func(id string) string) []status.Connection {
	// The open ones first: one that closes in between is then in both, never in neither.
	open, closed := c.flows.Connections(), c.flows.ClosedConnections()
	out := make([]status.Connection, 0, len(open))
	seen := map[uuid.UUID]bool{}
	for _, m := range closed {
		seen[m.ID] = true
		if !m.ClosedAt.Before(closedSince) {
			s := c.describe(m, listName)
			s.Closed = m.ClosedAt
			out = append(out, s)
		}
	}
	for _, m := range open {
		if !seen[m.ID] {
			out = append(out, c.describe(m, listName))
		}
	}
	return out
}

// describe never reads m.ClosedAt, which sing-box writes without a lock while the connection is still listed as open.
func (c *connections) describe(m *trafficcontrol.TrackerMetadata, listName func(id string) string) status.Connection {
	md := &m.Metadata
	s := status.Connection{ID: m.ID.String(), Network: md.Network, Host: md.Domain, Port: md.Destination.Port, Protocol: md.Protocol,
		Rule: "default", Up: m.Upload.Load(), Down: m.Download.Load(), Started: m.CreatedAt}
	if s.Host == "" {
		s.Host = md.Destination.Fqdn
	}
	switch {
	case md.Destination.IsIP():
		s.Address = md.Destination.Addr.Unmap().String()
	case len(md.DestinationAddresses) > 0:
		s.Address = md.DestinationAddresses[0].Unmap().String()
	}
	if md.Source.Addr.IsValid() {
		s.Source = md.Source.Addr.Unmap().String()
	}
	if o, ok := c.origins[m.Rule]; ok && m.Rule != nil {
		s.Rule = o.Kind
		if o.List != "" {
			s.List = listName(o.List)
		}
	}
	switch m.Outbound {
	case directTag:
		s.Direct = true
	case config.PoolTag:
		s.Tunnel = c.pool.tunnel(md.OutboundChain)
		s.Pooled = s.Tunnel == ""
	default:
		s.Tunnel = config.TunnelID(m.Outbound)
	}
	if md.ProcessInfo != nil {
		s.App = programOf(md.ProcessInfo)
	}
	return s
}

// Connections are the connections the engine carries now, and those that closed at closedSince or later (of the last 1000). It
// reports false while the engine is stopped; a restart forgets the ones before it.
func (e *Instance) Connections(closedSince time.Time) ([]status.Connection, bool) {
	e.life.Lock()
	c, cfg, p := e.conns, e.cfg, e.pool
	e.life.Unlock()
	if c == nil {
		return nil, false
	}
	names := make(map[string]string, len(cfg.Lists))
	for _, l := range cfg.Lists {
		names[l.ID] = l.Name
	}
	out := c.list(closedSince, func(id string) string { return names[id] })
	for i := range out {
		if out[i].Tunnel == config.WarpTag { // in WARP, which goes through whatever carries the default route now
			out[i].Tunnel = cfg.DefaultID()
			if cfg.Pool != nil {
				out[i].Tunnel = p.warpTunnel()
				out[i].Pooled = out[i].Tunnel == ""
			}
		}
	}
	return out, true
}

// CloseConnections ends the open connections with these IDs; an ID that is not open is skipped.
func (e *Instance) CloseConnections(ids []string) {
	e.life.Lock()
	flows := e.flows
	e.life.Unlock()
	if flows == nil {
		return
	}
	for _, s := range ids {
		if id, err := uuid.FromString(s); err == nil {
			if t := flows.Connection(id); t != nil {
				_ = t.Close()
			}
		}
	}
}
