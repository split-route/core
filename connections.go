package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// ownerBudget is how long one call may look for the programs behind connections; the rest are found by the next calls.
const ownerBudget = 100 * time.Millisecond

// connections reads a running engine's connections. sing-box tracks them anyway (the open ones and the last 1000 closed); what is
// added is which list decided, and the program each came from, which is only looked for when someone asks.
type connections struct {
	flows   *trafficcontrol.Manager
	origins map[adapter.Rule]config.RuleOrigin

	mu       sync.Mutex
	searcher process.Searcher     // nil where programs can't be found
	owners   map[uuid.UUID]string // the program of every connection looked for, "" when not found
}

// programOf is what names a program: its path, or on Android its package.
func programOf(o *adapter.ConnectionOwner) string {
	if o.ProcessPath == "" && len(o.AndroidPackageNames) > 0 {
		return o.AndroidPackageNames[0]
	}
	return o.ProcessPath
}

func newConnections(flows *trafficcontrol.Manager, rules []adapter.Rule, origins []config.RuleOrigin, programs bool) *connections {
	c := &connections{flows: flows, origins: map[adapter.Rule]config.RuleOrigin{}, owners: map[uuid.UUID]string{}}
	for i, r := range rules {
		if i < len(origins) {
			c.origins[r] = origins[i]
		}
	}
	if programs {
		if s, err := process.NewSearcher(process.Config{Logger: log.NewNOPFactory().Logger()}); err == nil {
			c.searcher = s
		}
	}
	return c
}

func (c *connections) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.searcher != nil {
		_ = c.searcher.Close()
		c.searcher = nil
	}
}

// list is every open connection, and those that closed at closedSince or later.
func (c *connections) list(closedSince time.Time, listName func(id string) string) []status.Connection {
	// The open ones first: one that closes in between is then in both, never in neither.
	open, closed := c.flows.Connections(), c.flows.ClosedConnections()
	c.findOwners(open, closed)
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
		s.Pooled = true
	default:
		s.Tunnel = config.TunnelID(m.Outbound)
	}
	if md.ProcessInfo != nil {
		s.App = programOf(md.ProcessInfo)
	} else {
		c.mu.Lock()
		s.App = c.owners[m.ID]
		c.mu.Unlock()
	}
	return s
}

// findOwners looks for the program of each open connection once, while its socket still exists, and forgets the ones no longer listed.
func (c *connections) findOwners(open, closed []*trafficcontrol.TrackerMetadata) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.searcher == nil {
		return
	}
	kept := make(map[uuid.UUID]string, len(open))
	for _, ms := range [][]*trafficcontrol.TrackerMetadata{open, closed} {
		for _, m := range ms {
			if app, ok := c.owners[m.ID]; ok {
				kept[m.ID] = app
			}
		}
	}
	c.owners = kept
	local := localAddrs()
	end := time.Now().Add(ownerBudget)
	for _, m := range open {
		md := &m.Metadata
		if _, done := kept[m.ID]; done || md.ProcessInfo != nil {
			continue
		}
		kept[m.ID] = ""
		// Another device's connection (the shared proxy) must not be matched to a program here that happens to use the same port.
		if src := md.Source.Addr.Unmap(); !src.IsLoopback() && !local[src] {
			continue
		}
		dst := md.OriginDestination
		if !dst.IsValid() {
			dst = md.Destination
		}
		var to netip.AddrPort
		if dst.IsIP() {
			to = dst.AddrPort()
		}
		if o, err := c.searcher.FindProcessInfo(context.Background(), md.Network, md.Source.AddrPort(), to); err == nil {
			kept[m.ID] = programOf(o)
		}
		if time.Now().After(end) {
			return
		}
	}
}

// localAddrs are the addresses of this device, the engine's tun included.
func localAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

// Connections are the connections the engine carries now, and those that closed at closedSince or later (of the last 1000). It
// reports false while the engine is stopped; a restart forgets the ones before it.
func (e *Instance) Connections(closedSince time.Time) ([]status.Connection, bool) {
	e.life.Lock()
	c, lists := e.conns, e.cfg.Lists
	e.life.Unlock()
	if c == nil {
		return nil, false
	}
	names := make(map[string]string, len(lists))
	for _, l := range lists {
		names[l.ID] = l.Name
	}
	return c.list(closedSince, func(id string) string { return names[id] }), true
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
