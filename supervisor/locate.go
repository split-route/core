package supervisor

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/geo"
)

const locateTimeout = 4 * time.Second // per name; 64 ids at 8 a time stay well inside the socket's minute

// resolve is the server's address; a variable so a test needn't ask the network.
var resolve = resolveServer

// ServerCountries looks up the country of each tunnel's server: its name is resolved the way the tests do it (the
// bootstrap resolver over DoH from the physical interface while the engine runs, so a name is never asked of the tun), and
// the address is matched against the embedded database. Servers that share a name are resolved once. An id whose name
// can't be resolved is left out, so the app keeps what it knew.
func (a *Supervisor) ServerCountries(ids []string) map[string]string {
	a.mu.Lock()
	eps := a.endpoints
	a.mu.Unlock()
	up, bootstrap := a.host.engineUp()
	bound := 0
	if up {
		var err error
		if bound, err = a.net.PhysicalInterface(); err != nil {
			return nil
		}
	}
	db, err := geo.Open()
	if err != nil {
		return nil
	}
	defer db.Close()

	// Every server's own address first; a server behind a CDN (its address is the CDN's) is asked again by the host its transport
	// names, which is the real server's domain when the address was only an edge. A host that is a CDN's too stays a CDN.
	resolveAll := func(names map[string]bool) map[string]netip.Addr {
		got := make(map[string]netip.Addr, len(names))
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, testParallelism)
		for name := range names {
			wg.Add(1)
			sem <- struct{}{}
			go func(host string) {
				defer func() { <-sem; wg.Done() }()
				ctx, cancel := context.WithTimeout(context.Background(), locateTimeout)
				defer cancel()
				if ip, err := resolve(ctx, a.net, host, bound, bootstrap); err == nil {
					mu.Lock()
					got[host] = ip
					mu.Unlock()
				}
			}(name)
		}
		wg.Wait()
		return got
	}
	names := map[string]bool{}
	for _, id := range ids {
		if ep, ok := eps[id]; ok {
			names[ep.Host] = true
		}
	}
	hosts := resolveAll(names)
	fronts := map[string]bool{}
	for _, id := range ids {
		if ep, ok := eps[id]; ok && ep.Front != "" && hosts[ep.Host].IsValid() && db.Country(hosts[ep.Host]) == geo.CDN {
			fronts[ep.Front] = true
		}
	}
	frontIPs := resolveAll(fronts)
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		ep, ok := eps[id]
		if !ok {
			continue
		}
		ip := hosts[ep.Host]
		if !ip.IsValid() {
			continue
		}
		c := db.Country(ip)
		if c == geo.CDN {
			if fc := db.Country(frontIPs[ep.Front]); fc != "" {
				c = fc
			}
		}
		out[id] = c
	}
	return out
}
