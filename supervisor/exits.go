package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// Where each server's own traffic leaves, so the app can draw its flag and the network's mark from the exit and not from the address of
// the server (which says nothing for a server behind a CDN). After a successful test of a server, one request is made through that
// server to a lookup service; the answer is kept, and written to a file so a restart has the flags at once.
//
// The lookup never holds up a test: it is queued from the success path and runs apart, a few at a time. It is skipped for a server
// looked up recently (auto select tests every member every few minutes), and a failed one is not repeated at once. A failure never
// replaces a result.

const (
	exitsTTL      = time.Hour // a test after this long looks again, so a server whose exit moved is corrected
	exitsRetry    = 10 * time.Minute
	exitsParallel = 3
	exitsTimeout  = 8 * time.Second
)

// exitsTraceURL answers "ip=…\nloc=NL\n…" with no rate limit worth the name. It names no network.
const exitsTraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

type exitsCtl struct {
	lookup func(ctx context.Context, id string) (api.ExitInfo, error)
	now    func() time.Time

	mu     sync.Mutex
	ctx    context.Context
	res    map[string]api.ExitInfo
	busy   map[string]bool
	failed map[string]time.Time
	sig    map[string]string // each server's settings when its exit was kept (exitSig); not saved, so a restart starts afresh
	path   string
	sem    chan struct{}
	wg     sync.WaitGroup
	saveMu sync.Mutex
}

func newExitsCtl(lookup func(context.Context, string) (api.ExitInfo, error)) *exitsCtl {
	return &exitsCtl{lookup: lookup, now: time.Now, ctx: context.Background(), res: map[string]api.ExitInfo{}, busy: map[string]bool{}, failed: map[string]time.Time{}, sem: make(chan struct{}, exitsParallel)}
}

// start ties the lookups to ctx (the supervisor's life).
func (c *exitsCtl) start(ctx context.Context) {
	c.mu.Lock()
	c.ctx = ctx
	c.mu.Unlock()
}

func (c *exitsCtl) snapshot() map[string]api.ExitInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.res) == 0 {
		return nil
	}
	out := make(map[string]api.ExitInfo, len(c.res))
	for id, x := range c.res {
		out[id] = x
	}
	return out
}

// keep forgets the servers that are not in sigs (server ID -> exitSig), and the exit of a server whose settings changed since the
// last keep, so its next successful test looks again instead of waiting out exitsTTL. The first keep after a start only records.
func (c *exitsCtl) keep(sigs map[string]string) {
	c.mu.Lock()
	changed := false
	for id := range c.res {
		sig, ok := sigs[id]
		if !ok || (c.sig[id] != "" && c.sig[id] != sig) {
			delete(c.res, id)
			delete(c.failed, id)
			changed = true
		}
	}
	c.sig = sigs
	c.mu.Unlock()
	if changed {
		c.save()
	}
}

// enqueue asks for a lookup of server id when its result is old or missing. It returns at once.
func (c *exitsCtl) enqueue(id string) {
	c.mu.Lock()
	now := c.now()
	if x, ok := c.res[id]; (ok && now.Sub(time.UnixMilli(x.AtMS)) < exitsTTL) || c.busy[id] || now.Sub(c.failed[id]) < exitsRetry {
		c.mu.Unlock()
		return
	}
	c.busy[id] = true
	ctx := c.ctx
	c.mu.Unlock()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		select {
		case c.sem <- struct{}{}:
		case <-ctx.Done():
			c.mu.Lock()
			delete(c.busy, id)
			c.mu.Unlock()
			return
		}
		x, err := c.lookup(ctx, id)
		<-c.sem
		c.mu.Lock()
		delete(c.busy, id)
		if err != nil || x.IP == "" {
			c.failed[id] = c.now()
			c.mu.Unlock()
			return
		}
		x.AtMS = c.now().UnixMilli()
		c.res[id] = x
		delete(c.failed, id)
		c.mu.Unlock()
		c.save()
	}()
}

// exitSig is what decides where a server's traffic leaves: its protocol and settings, and the server it goes through.
func exitSig(t api.TunnelSpec) string {
	h := sha256.New()
	for _, s := range []string{t.Protocol, t.Profile, string(t.Options), t.Via} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// load reads the file of an earlier run. A missing or damaged file is nothing.
func (c *exitsCtl) load(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var in map[string]api.ExitInfo
	if json.Unmarshal(b, &in) != nil {
		return
	}
	for id, x := range in {
		if _, err := netip.ParseAddr(x.IP); err == nil && validCountry(x.Country) {
			c.res[id] = x
		}
	}
}

func (c *exitsCtl) save() {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	path := c.path
	b, err := json.Marshal(c.res)
	c.mu.Unlock()
	if path == "" || err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil && os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func validCountry(c string) bool {
	return c == "" || (len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z')
}

// parseTrace reads Cloudflare's trace: lines of key=value. Only an address and a two-letter country leave it.
func parseTrace(body []byte) (api.ExitInfo, error) {
	var out api.ExitInfo
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case !ok:
		case k == "ip":
			if ip, err := netip.ParseAddr(v); err == nil {
				out.IP = ip.Unmap().String()
			}
		case k == "loc" && validCountry(v):
			out.Country = v
		}
	}
	if out.IP == "" {
		return api.ExitInfo{}, errors.New("the answer has no address")
	}
	return out, nil
}

// exitFetcher is what an engine needs for the lookup: a request through one server.
type exitFetcher interface {
	FetchVia(ctx context.Context, id, link string, max int64) ([]byte, error)
}

// lookupVia is the lookup: the address, the country and the network from one request to ipwho.is through the server, else the
// address and the country from Cloudflare's trace.
func (a *Supervisor) lookupVia(ctx context.Context, id string) (api.ExitInfo, error) {
	a.host.mu.Lock()
	eng := a.host.eng
	a.host.mu.Unlock()
	f, ok := eng.(exitFetcher)
	if !ok {
		return api.ExitInfo{}, errors.New("the engine can't look up a server's exit")
	}
	get := func(link string) ([]byte, error) {
		c, cancel := context.WithTimeout(ctx, exitsTimeout)
		defer cancel()
		return f.FetchVia(c, id, link, exitMaxBody)
	}
	// The services are tried in turn from a random one, so no one of them sees every lookup (and its rate limit); the last resort
	// is Cloudflare's trace, which names no network.
	last := errors.New("no service answered")
	start := rand.IntN(len(exitServices))
	for i := range exitServices {
		body, err := get(exitServices[(start+i)%len(exitServices)])
		if err != nil {
			last = err
			continue
		}
		x, err := parseExit(body)
		if err != nil || x.Country == "" {
			last = errors.New("the answer has no country")
			continue
		}
		return api.ExitInfo{IP: x.IP, Country: x.Country, Provider: x.Provider}, nil
	}
	if body, err := get(exitsTraceURL); err == nil {
		return parseTrace(body)
	} else {
		last = err
	}
	return api.ExitInfo{}, last
}

// exitServices answer, for the address a request comes from, JSON with the address, a country and often the network (parseExit).
var exitServices = []string{
	"https://ipwho.is/",
	"https://ipapi.co/json/",
	"https://ipinfo.io/json",
	"https://api.ip.sb/geoip",
	"https://api.country.is/",
}
