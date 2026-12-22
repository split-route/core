package core

import (
	"container/list"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

const (
	// maxBlocked is how many different blocked requests are remembered; the one not seen for longest makes room.
	maxBlocked = 500
	// blockedRetry is how long the same socket's packets count as one attempt: a refused one is sent again by the system, and
	// sing-box may check it twice.
	blockedRetry = 5 * time.Second
)

// blockedKey is what makes two blocked requests the same one, repeated.
type blockedKey struct {
	network, host, app string
	addr               netip.Addr
	port               uint16
	rule               config.RuleOrigin
}

type blockedEntry struct {
	id          uint64
	key         blockedKey
	first, last time.Time
	count       int64
	source      netip.AddrPort // the socket counted last
	counted     time.Time      // when it was
}

// blocked remembers the requests that a rule refused, in memory only. sing-box doesn't: it tracks a connection once it has a route.
type blocked struct {
	born    int64 // tells its IDs from those of another engine
	mu      sync.Mutex
	last    uint64                       // the last ID given
	entries map[blockedKey]*list.Element // of *blockedEntry
	order   *list.List                   // the one seen last is first
}

func newBlocked() *blocked {
	return &blocked{born: time.Now().UnixNano(), entries: map[blockedKey]*list.Element{}, order: list.New()}
}

// blockingRule is a rule that refuses what it matches, and has that remembered. Everything else is the rule's own.
type blockingRule struct {
	adapter.Rule
	origin config.RuleOrigin
	seen   *blocked
}

func (r *blockingRule) Match(m *adapter.InboundContext) bool {
	if !r.Rule.Match(m) {
		return false
	}
	r.seen.add(m, r.origin, time.Now())
	return true
}

// watch puts a blockingRule in the place of every rule that refuses. rules is the router's own slice (Router.Rules returns it, not a
// copy: TestBlockedRequests fails if that changes), so this must run before the router starts.
func (b *blocked) watch(rules []adapter.Rule, origins []config.RuleOrigin) {
	for i, r := range rules {
		if i < len(origins) && r.Action().Type() == C.RuleActionTypeReject {
			rules[i] = &blockingRule{Rule: r, origin: origins[i], seen: b}
		}
	}
}

// add runs while a connection is being refused: it must stay cheap, so it looks nothing up.
func (b *blocked) add(m *adapter.InboundContext, origin config.RuleOrigin, now time.Time) {
	k := blockedKey{network: m.Network, host: m.Domain, addr: m.Destination.Addr.Unmap(), port: m.Destination.Port, rule: origin}
	if k.host == "" {
		k.host = m.Destination.Fqdn
	}
	if !k.addr.IsValid() && len(m.DestinationAddresses) > 0 {
		k.addr = m.DestinationAddresses[0].Unmap()
	}
	if m.ProcessInfo != nil {
		k.app = programOf(m.ProcessInfo)
	}
	source := m.Source.AddrPort()

	b.mu.Lock()
	defer b.mu.Unlock()
	if el, ok := b.entries[k]; ok {
		e := el.Value.(*blockedEntry)
		e.last = now
		if e.source != source || now.Sub(e.counted) >= blockedRetry {
			e.count, e.source, e.counted = e.count+1, source, now
		}
		b.order.MoveToFront(el)
		return
	}
	if b.order.Len() >= maxBlocked {
		oldest := b.order.Back()
		delete(b.entries, oldest.Value.(*blockedEntry).key)
		b.order.Remove(oldest)
	}
	b.last++
	b.entries[k] = b.order.PushFront(&blockedEntry{id: b.last, key: k, first: now, last: now, count: 1, source: source, counted: now})
}

// list is what was blocked at since or later, the latest first.
func (b *blocked) list(since time.Time, listName func(id string) string) []status.Blocked {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []status.Blocked
	for el := b.order.Front(); el != nil; el = el.Next() {
		e := el.Value.(*blockedEntry)
		if e.last.Before(since) {
			break
		}
		s := status.Blocked{ID: fmt.Sprintf("%x-%d", b.born, e.id), Network: e.key.network, Host: e.key.host, Port: e.key.port, App: e.key.app, Rule: e.key.rule.Kind,
			Count: e.count, First: e.first, Last: e.last}
		if e.key.addr.IsValid() {
			s.Address = e.key.addr.String()
		}
		if e.key.rule.List != "" {
			s.List = listName(e.key.rule.List)
		}
		out = append(out, s)
	}
	return out
}

// Blocked is the requests that rules refused at since or later, the latest first. A restart of the engine keeps them.
func (e *Instance) Blocked(since time.Time) []status.Blocked {
	e.life.Lock()
	names := make(map[string]string, len(e.cfg.Lists))
	for _, l := range e.cfg.Lists {
		names[l.ID] = l.Name
	}
	e.life.Unlock()
	return e.blocked.list(since, func(id string) string { return names[id] })
}
