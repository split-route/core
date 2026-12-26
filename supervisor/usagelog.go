package supervisor

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// The usage log: which program, site and server the traffic belonged to, in half-hour slots. It says which sites were visited, so nothing
// is recorded unless the snapshot asks for it, only a site's main domain is kept (its address when it has no name), and turning it off deletes what the service holds.
//
// Like the traffic log it holds only what the app has not fetched, in memory and in a file only the service's user can read
// (usage-log.json). A killed process loses at most the last few minutes.

const (
	usageSaveEvery = 5 * time.Minute
	usageMax       = 20_000 // entries: over it the oldest slots give up their sites first
	usageMaxAddrs  = 100    // of one program in a slot: a torrent client has thousands, and nobody reads them. The rest count without one
)

type usageBytes struct{ up, down int64 }

type usageLog struct {
	mu      sync.Mutex
	path    string // "" keeps no file
	on      bool
	since   time.Time             // when it was turned on: what a connection carried before is not counted
	last    time.Time             // the last sample
	seen    map[string]usageBytes // the connections of the last sample, and what was counted of each
	entries map[api.UsageKey]usageBytes
	addrs   map[string]int // how many addresses without a name each program has in slot addrsIn
	addrsIn int64
	dirty   bool // the entries differ from the file
}

func newUsageLog(path string) *usageLog {
	return &usageLog{path: path, seen: map[string]usageBytes{}, entries: map[api.UsageKey]usageBytes{}}
}

func usageSlot(t time.Time) int64 { return t.Unix() / api.UsageSlotSeconds }

// set turns recording on or off. On, it goes on from what an earlier run left in the file; off, everything is deleted.
func (l *usageLog) set(on bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if on && !l.on {
		l.since, l.last = now, now
		l.loadLocked(now)
	}
	l.on = on
	if !on {
		clear(l.seen)
		clear(l.entries)
		l.dirty = false
		if l.path != "" {
			_ = os.Remove(l.path)
			_ = os.Remove(l.path + ".tmp")
		}
	}
}

// sampledTo is where the next sample starts: ask for the connections closed since then. False while recording is off.
func (l *usageLog) sampledTo() (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// A second earlier: a connection that closed while the last sample was taken is in both, and seen keeps it from counting twice.
	return l.last.Add(-time.Second), l.on
}

// add counts what each connection carried since the last sample.
func (l *usageLog) add(now time.Time, conns []status.Connection) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.on {
		return
	}
	seen := make(map[string]usageBytes, len(conns))
	for i := range conns {
		c := &conns[i]
		cur := usageBytes{c.Up, c.Down}
		before, known := l.seen[c.ID]
		if !known && c.Started.Before(l.since) {
			before = cur
		}
		seen[c.ID] = cur
		up, down := max(cur.up-before.up, 0), max(cur.down-before.down, 0)
		if up+down == 0 {
			continue
		}
		k := api.UsageKey{Slot: usageSlot(now), App: c.App, Site: siteOf(c.Host), Direct: c.Direct, Pooled: c.Pooled, Tunnel: c.Tunnel}
		if k.Site == "" {
			k = l.addressedLocked(k, c)
		}
		l.countLocked(k, usageBytes{up, down})
	}
	l.seen, l.last = seen, now
	if len(l.entries) > usageMax {
		l.shrinkLocked()
	}
}

// addressedLocked is k, of a connection without a name, with the address in the name's place while the program has not too many.
func (l *usageLog) addressedLocked(k api.UsageKey, c *status.Connection) api.UsageKey {
	ip, err := netip.ParseAddr(c.Address)
	if err != nil {
		if ip, err = netip.ParseAddr(c.Host); err != nil {
			return k
		}
	}
	at := k
	at.Site = ip.Unmap().WithZone("").String()
	if _, known := l.entries[at]; known {
		return at
	}
	if l.addrs == nil || l.addrsIn != k.Slot {
		l.addrs, l.addrsIn = map[string]int{}, k.Slot
	}
	if l.addrs[k.App] >= usageMaxAddrs {
		return k
	}
	l.addrs[k.App]++
	return at
}

func (l *usageLog) countLocked(k api.UsageKey, b usageBytes) {
	e := l.entries[k]
	l.entries[k] = usageBytes{e.up + b.up, e.down + b.down}
	l.dirty = true
}

// shrinkLocked makes room: the oldest slots keep only the program and the server, and when that is not enough they go. The very oldest
// folds last: the app may have stored a part of it already, by site, and would count it twice.
func (l *usageLog) shrinkLocked() {
	target := usageMax * 9 / 10
	slots := map[int64][]api.UsageKey{}
	for k := range l.entries {
		slots[k.Slot] = append(slots[k.Slot], k)
	}
	order := make([]int64, 0, len(slots))
	for s := range slots {
		order = append(order, s)
	}
	slices.Sort(order)
	for _, s := range slices.Concat(order[1:], order[:1]) {
		if len(l.entries) <= target {
			return
		}
		for _, k := range slots[s] {
			b := l.entries[k]
			delete(l.entries, k)
			k.Site = api.UsageOtherSites
			l.countLocked(k, b)
		}
	}
	for _, s := range order {
		if len(l.entries) <= target {
			return
		}
		for k := range l.entries {
			if k.Slot == s {
				delete(l.entries, k)
			}
		}
	}
}

// from is the entries from `slot` on, oldest first; the ones before it are dropped: the app asks from there, so it has stored them (or
// had them deleted). Dropped ones leave the file at once.
func (l *usageLog) from(slot int64) ([]api.UsageEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.on {
		return nil, false
	}
	if l.dropLocked(slot) {
		l.saveLocked()
	}
	return l.listLocked(), true
}

func (l *usageLog) dropLocked(before int64) (dropped bool) {
	for k := range l.entries {
		if k.Slot < before {
			delete(l.entries, k)
			dropped, l.dirty = true, true
		}
	}
	return dropped
}

func (l *usageLog) listLocked() []api.UsageEntry {
	out := make([]api.UsageEntry, 0, len(l.entries))
	for k, b := range l.entries {
		out = append(out, api.UsageEntry{UsageKey: k, Up: b.up, Down: b.down})
	}
	slices.SortFunc(out, func(a, b api.UsageEntry) int { return int(a.Slot - b.Slot) })
	return out
}

func (l *usageLog) loadLocked(now time.Time) {
	if l.path == "" {
		return
	}
	b, err := os.ReadFile(l.path)
	var in []api.UsageEntry
	if err != nil || json.Unmarshal(b, &in) != nil {
		return
	}
	for _, u := range in {
		l.entries[u.UsageKey] = usageBytes{u.Up, u.Down}
	}
	l.dropLocked(usageSlot(now.Add(-trafficKeep)))
}

func (l *usageLog) save() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saveLocked()
}

func (l *usageLog) saveLocked() {
	if l.path == "" || !l.dirty {
		return
	}
	var err error
	if len(l.entries) == 0 {
		if err = os.Remove(l.path); os.IsNotExist(err) {
			err = nil
		}
	} else {
		err = writeJSON(l.path, l.listLocked())
	}
	l.dirty = err != nil // written again at the next save
}

// prune forgets what is older than the traffic log keeps.
func (l *usageLog) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropLocked(usageSlot(now.Add(-trafficKeep)))
}

// siteOf is the main domain of a host name (video.example.co.uk is example.co.uk); empty when only the address is known.
func siteOf(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return ""
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host // a single label, or itself a suffix
}
