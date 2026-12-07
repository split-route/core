// Package pool decides which tunnel carries each new connection, for the per-connection kinds of auto select: round robin (each
// connection takes the next server) and sticky (a site is hashed onto a server, and keeps the one it was given for a while, so a
// failover or a change of the set does not move it). It has no engine in it: the engine's outbound (core/pool_outbound.go) asks it
// for an order of servers to try and tells it how each try ended.
package pool

import (
	"container/list"
	"hash/fnv"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	RoundRobin = "round_robin"
	Sticky     = "sticky"

	// DefaultTTL is how long a sticky site keeps its server without being used again.
	DefaultTTL = 10 * time.Minute
	// StickyMax bounds the sticky table; the least recently used site goes first.
	StickyMax = 1000
	// badFor is how long a server that failed a dial is tried last.
	badFor = 30 * time.Second
)

// Known says whether s is a per-connection strategy.
func Known(s string) bool { return s == RoundRobin || s == Sticky }

type entry struct {
	key    string
	member string
	at     time.Time
}

// Picker is safe for concurrent use.
type Picker struct {
	Now func() time.Time

	mu       sync.Mutex
	strategy string
	members  []string // sorted: the hash must not depend on the order the person listed them in
	ttl      time.Duration
	rr       uint64
	bad      map[string]time.Time
	lru      *list.List // of *entry, front is the most recent
	index    map[string]*list.Element
	onFailed func(member string)
}

// SetOnFailed sets what is told, after the picker's lock is let go, whenever dialing through a member fails.
func (p *Picker) SetOnFailed(fn func(member string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onFailed = fn
}

func New() *Picker {
	return &Picker{Now: time.Now, bad: map[string]time.Time{}, lru: list.New(), index: map[string]*list.Element{}}
}

// Set replaces the servers and the strategy. The sticky table keeps the sites whose server is still in the set.
func (p *Picker) Set(strategy string, members []string, ttl time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.strategy = strategy
	p.members = slices.Sorted(slices.Values(slices.Compact(slices.Sorted(slices.Values(members)))))
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	p.ttl = ttl
	for e := p.lru.Front(); e != nil; {
		next := e.Next()
		if !slices.Contains(p.members, e.Value.(*entry).member) {
			p.drop(e)
		}
		e = next
	}
}

func (p *Picker) drop(e *list.Element) {
	delete(p.index, e.Value.(*entry).key)
	p.lru.Remove(e)
}

// Members is the current set.
func (p *Picker) Members() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.members)
}

// Order is the servers to try for a connection to key, the first choice first. A server that failed lately is moved to the end
// (never dropped: when every one failed, they are all tried again).
func (p *Picker) Order(key string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.members)
	if n == 0 {
		return nil
	}
	now := p.Now()
	start := 0
	var first string
	switch p.strategy {
	case RoundRobin:
		start = int(p.rr % uint64(n))
		p.rr++
	case Sticky:
		if e, ok := p.index[key]; ok {
			en := e.Value.(*entry)
			if now.Sub(en.at) <= p.ttl {
				first = en.member
			} else {
				p.drop(e)
			}
		}
		start = jump(hashOf(key), n)
	default:
		start = jump(hashOf(key), n)
	}
	out := make([]string, 0, n)
	if first != "" {
		out = append(out, first)
	}
	for i := 0; i < n; i++ {
		m := p.members[(start+i)%n]
		if m != first {
			out = append(out, m)
		}
	}
	// Failed lately: after the others, in the order they were.
	good := out[:0:0]
	var late []string
	for _, m := range out {
		if t, ok := p.bad[m]; ok && now.Sub(t) < badFor {
			late = append(late, m)
		} else {
			good = append(good, m)
		}
	}
	return append(good, late...)
}

// Used notes that a connection to key went through member (sticky remembers it).
func (p *Picker) Used(key, member string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.bad, member)
	if p.strategy != Sticky || key == "" {
		return
	}
	now := p.Now()
	if e, ok := p.index[key]; ok {
		en := e.Value.(*entry)
		en.member, en.at = member, now
		p.lru.MoveToFront(e)
		return
	}
	p.index[key] = p.lru.PushFront(&entry{key: key, member: member, at: now})
	for p.lru.Len() > StickyMax {
		p.drop(p.lru.Back())
	}
}

// Failed notes that dialing through member failed.
func (p *Picker) Failed(member string) {
	p.mu.Lock()
	p.bad[member] = p.Now()
	fn := p.onFailed
	p.mu.Unlock()
	if fn != nil {
		fn(member)
	}
}

func hashOf(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// jump is the jump consistent hash (Lamping and Veach): a key moves only when the number of buckets changes, and then to the new one.
func jump(key uint64, buckets int) int {
	var b, j int64 = -1, 0
	for j < int64(buckets) {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}
	return int(b)
}

// KeyOf is what a connection is grouped by: the site (the last two labels of its name, three for a two-letter country code under a
// short second-level label, like example.co.uk), else the destination address. A name this reads wrongly only groups two sites
// together or apart; it never breaks a connection. No public suffix list is used.
func KeyOf(domain, addr string) string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return addr
	}
	labels := strings.Split(d, ".")
	n := len(labels)
	if n <= 2 {
		return d
	}
	take := 2
	if len(labels[n-1]) == 2 && len(labels[n-2]) <= 3 {
		take = 3
	}
	return strings.Join(labels[n-take:], ".")
}
