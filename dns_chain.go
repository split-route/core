package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/split-route/core/config"
)

// The bootstrap resolver (proxy servers' own names, outside every tunnel) is a chain of public resolvers asked in turn, the way
// Hiddify's direct DNS group works: networks block different resolvers and protocols, and one that worked when the connection came up
// can be reset later. sing-box has no failover between DNS servers, so this transport adds it.

// chainOptions is what the built config says about a chain: its members, in the order they are asked (config.bootstrapMembers).
type chainOptions struct {
	Servers []string `json:"servers"`
}

// chainStagger is how long a member has to answer before the next one is asked too. A member that fails hands over at once.
const chainStagger = 500 * time.Millisecond

// chainMemoryTTL is how long a chain keeps asking the member that last won first. After it, and after a network change, the
// chain's own order (the system's resolvers before public ones, say) gets its chance again.
const chainMemoryTTL = 10 * time.Minute

// chainMemory is the member of a chain that last gave the winning answer: the next exchange asks it first, then the rest in their
// order, so a network where the first members are silent pays the stagger once, not on every name. The zero value is ready.
type chainMemory struct {
	mu    sync.Mutex
	index int
	since time.Time // when index became the member asked first; a win by the same member doesn't extend it
}

// first is the member to ask first: the remembered one, or 0 when there is none, it has expired, or it is out of range.
func (c *chainMemory) first(n int) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.index <= 0 || c.index >= n || time.Since(c.since) >= chainMemoryTTL {
		return 0
	}
	return c.index
}

func (c *chainMemory) remember(i int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if i != c.index || time.Since(c.since) >= chainMemoryTTL {
		c.index, c.since = i, time.Now()
	}
}

func (c *chainMemory) forget() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.index = 0
	c.mu.Unlock()
}

// poisonRanges are answers a resolver gives for a name it was told to block, never a proxy server's address: Iran's block-page range
// (Hiddify ignores the same), and the unspecified and loopback addresses other networks use.
var poisonRanges = []netip.Prefix{
	netip.MustParsePrefix("10.10.34.0/24"),
	netip.MustParsePrefix("2001:4188:2:600:10:10:34:0/120"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
}

func newChainDNS(ctx context.Context, _ log.ContextLogger, tag string, o chainOptions) (adapter.DNSTransport, error) {
	if len(o.Servers) == 0 {
		return nil, errors.New("dns: a chain needs at least one server")
	}
	return &chainDNS{TransportAdapter: boxDNS.NewTransportAdapter(config.ChainDNSType, tag, o.Servers), ctx: ctx, tags: o.Servers}, nil
}

// chainDNS asks its members one after another (see exchangeChain) and returns the first usable answer.
type chainDNS struct {
	boxDNS.TransportAdapter
	ctx  context.Context
	tags []string

	once    sync.Once
	members []adapter.DNSTransport
	err     error
	mem     chainMemory
}

// resolve finds the members once they exist: they are Dependencies, so the engine has built and started them before this one is used.
func (c *chainDNS) resolve() ([]adapter.DNSTransport, error) {
	c.once.Do(func() {
		m := service.FromContext[adapter.DNSTransportManager](c.ctx)
		if m == nil {
			c.err = errors.New("dns: no transport manager")
			return
		}
		for _, tag := range c.tags {
			t, ok := m.Transport(tag)
			if !ok {
				c.err = fmt.Errorf("dns: chain member %q not found", tag)
				return
			}
			c.members = append(c.members, t)
		}
	})
	return c.members, c.err
}

func (c *chainDNS) Start(adapter.StartStage, *adapter.Scope) error { return nil }

// Reset is passed on: a network change makes every member's connections stale.
func (c *chainDNS) Reset() {
	c.mem.forget()
	if ms, err := c.resolve(); err == nil {
		for _, t := range ms {
			t.Reset()
		}
	}
}

func (c *chainDNS) Exchange(ctx context.Context, m *mDNS.Msg) (*mDNS.Msg, error) {
	ms, err := c.resolve()
	if err != nil {
		return nil, err
	}
	ex := make([]func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), len(ms))
	for i, t := range ms {
		ex[i] = t.Exchange
	}
	return exchangeChain(ctx, m, ex, chainStagger, &c.mem)
}

func (c *chainDNS) ExchangeAsync(ctx context.Context, m *mDNS.Msg, cb func(*mDNS.Msg, error)) {
	go func() { cb(c.Exchange(ctx, m)) }()
}

// exchangeChain asks members in order: member i+1 starts when member i fails or after stagger, whichever comes first, and the first
// usable answer wins (the rest are cancelled). Without one, the last error is returned. With mem, the member that last won is asked
// first (then the rest in order) and the winner is remembered; nil keeps the order fixed.
func exchangeChain(ctx context.Context, m *mDNS.Msg, members []func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), stagger time.Duration, mem *chainMemory) (*mDNS.Msg, error) {
	return exchangeChainWith(ctx, m, members, stagger, mem, usable)
}

// exchangeChainWith is exchangeChain with its own test of what a member's answer is worth: ok returns nil for one that wins.
func exchangeChainWith(ctx context.Context, m *mDNS.Msg, members []func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), stagger time.Duration, mem *chainMemory, ok func(*mDNS.Msg) error) (*mDNS.Msg, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		index int
		msg   *mDNS.Msg
		err   error
	}
	first := mem.first(len(members))
	order := make([]int, 0, len(members))
	order = append(order, first)
	for i := range members {
		if i != first {
			order = append(order, i)
		}
	}
	results := make(chan result, len(members))
	start := func(i int) {
		go func() {
			r, err := members[i](ctx, m.Copy())
			if err == nil {
				err = ok(r)
			}
			results <- result{i, r, err}
		}()
	}
	next, pending := 0, 0
	var lastErr error
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			if next < len(members) {
				start(order[next])
				next, pending = next+1, pending+1
				timer.Reset(stagger)
			}
		case r := <-results:
			pending--
			if r.err == nil {
				mem.remember(r.index)
				return r.msg, nil
			}
			lastErr = r.err
			if next < len(members) {
				timer.Reset(0) // a failure hands over at once
			} else if pending == 0 {
				return nil, lastErr
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
	}
}

// answered rejects only an answer that says the server failed: a server failure or refusal, or nothing. It is the test for the
// resolvers the person chose: a block-page or 0.0.0.0 answer (an ad-blocking resolver's) is the answer they asked for.
func answered(r *mDNS.Msg) error {
	if r == nil {
		return errors.New("dns: empty response")
	}
	if r.Rcode != mDNS.RcodeSuccess && r.Rcode != mDNS.RcodeNameError {
		return fmt.Errorf("dns: %s", mDNS.RcodeToString[r.Rcode])
	}
	return nil
}

// usable rejects an answer the next member may do better on: a server failure or refusal, or a block-page address.
func usable(r *mDNS.Msg) error {
	if r == nil {
		return errors.New("dns: empty response")
	}
	if r.Rcode != mDNS.RcodeSuccess && r.Rcode != mDNS.RcodeNameError {
		return fmt.Errorf("dns: %s", mDNS.RcodeToString[r.Rcode])
	}
	for _, rr := range r.Answer {
		var ip netip.Addr
		switch a := rr.(type) {
		case *mDNS.A:
			ip, _ = netip.AddrFromSlice(a.A.To4())
		case *mDNS.AAAA:
			ip, _ = netip.AddrFromSlice(a.AAAA)
		default:
			continue
		}
		for _, p := range poisonRanges {
			if p.Contains(ip.Unmap()) {
				return fmt.Errorf("dns: blocked answer %s", ip)
			}
		}
	}
	return nil
}
