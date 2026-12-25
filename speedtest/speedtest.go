// Package speedtest measures a line: how long a request takes, how much that varies, and how much data goes each way. It knows
// nothing of tunnels: the caller gives the dial function, so the same test runs through a server or without one.
package speedtest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Phases, in order.
const (
	Ping     = "ping"
	Download = "download"
	Upload   = "upload"
	Done     = "done"
)

// Result is what is known so far; every one carries all of it. While a phase runs its speed is the last second's, and once it is
// over the speed is the measurement.
type Result struct {
	Phase    string
	Progress float64 // of the phase, 0 to 1
	PingMS   float64 // the median round trip
	JitterMS float64 // the mean difference between one round trip and the next
	Down, Up float64 // bytes per second
	// The median round trip while the download, and the upload, fills the line; 0 while it is not known.
	DownPingMS, UpPingMS float64
	Used                 int64   // bytes moved by the test, both ways
	Place                string  // the airport code of the data center that answered
	Provider             string  // whose it is: a Server's Name
	Loss                 float64 // the percentage of small UDP packets that got no answer; negative while it is not known
}

// Dial opens a connection to host:port.
type Dial func(ctx context.Context, network, addr string) (net.Conn, error)

// Test is a run's settings; New's are the real ones.
type Test struct {
	Servers []Server // tried in turn: one of them measures all of it
	Dial    Dial
	TLS     *tls.Config
	Pings   int
	Echo    []string      // STUN servers (host:port) for the packet loss: the first that answers is used
	Packets int           // how many are sent there
	Streams int           // connections at once: one alone is held back by its own window on a far server
	Warm    time.Duration // the start of a phase, while the connections still speed up: left out of the measurement
	Measure time.Duration // what is measured, after Warm
	Wait    time.Duration // the longest wait for the first answer of a phase, and for the last uploads to be confirmed
}

// Server is where a test's requests go; the data center nearest to where the traffic leaves answers.
type Server struct {
	Name     string // cloudflare or apple
	Ping, Up string
	Down     func(size int64) string                 // a download of size bytes, or longer
	Place    func(h http.Header, body string) string // the airport code in Ping's answer, or ""
}

// servers are Cloudflare's, then Apple's, which macOS's own networkQuality measures against. Cloudflare gives an address only so much
// data an hour and then refuses (429) while it still answers pings, and everyone on a VPN server shares its address: so a refusal, at
// the start or halfway, moves the whole test to the next one.
var servers = []Server{
	{
		Name: "cloudflare",
		Ping: "https://speed.cloudflare.com/cdn-cgi/trace",
		Down: func(size int64) string { return fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size) },
		Up:   "https://speed.cloudflare.com/__up",
		Place: func(_ http.Header, body string) string {
			_, v, _ := strings.Cut(body, "\ncolo=")
			v, _, _ = strings.Cut(v, "\n")
			return airport(v)
		},
	},
	{
		Name: "apple",
		Ping: "https://mensura.cdn-apple.com/api/v1/gm/small",
		Down: func(int64) string { return "https://mensura.cdn-apple.com/api/v1/gm/large" }, // 4 GB: read until the time is up
		Up:   "https://mensura.cdn-apple.com/api/v1/gm/slurp",
		// Via: "http/1.1 defra1-edge-fx-026.ts.apple.com (acdn/29.17865)": the country, then the city.
		Place: func(h http.Header, _ string) string {
			_, host, _ := strings.Cut(h.Get("Via"), " ")
			if site, _, ok := strings.Cut(host, "-"); ok && len(site) >= 5 && strings.Contains(host, ".apple.com") {
				return airport(site[2:5])
			}
			return ""
		},
	},
}

func airport(s string) string {
	s = strings.ToUpper(s)
	if len(s) != 3 || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return ""
	}
	return s
}

// New is the real test.
func New(dial Dial) Test {
	return Test{Servers: servers, Dial: dial, Pings: 20, Echo: []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}, Packets: 100, Streams: 6, Warm: 3 * time.Second, Measure: 7 * time.Second, Wait: 12 * time.Second}
}

const (
	firstGet  = 25_000_000 // what is asked for counts against the server's limit, read or not: a slow line never asks for more
	maxGet    = 99_000_000 // Cloudflare refuses 100 MB
	getTime   = 10 * time.Second
	firstPost = 32 << 10
	maxPost   = 50 << 20
	postTime  = 2 * time.Second // what an upload's size aims for
	tick      = 200 * time.Millisecond
)

// client has connections of its own, HTTP/1.1 so that every stream is one.
func (t Test) client() *http.Client {
	tc := &tls.Config{}
	if t.TLS != nil {
		tc = t.TLS.Clone()
	}
	tc.NextProtos = []string{"http/1.1"}
	return &http.Client{Transport: &http.Transport{
		DialContext:         t.Dial,
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: t.Wait,
		MaxIdleConnsPerHost: t.Streams,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:  true,
	}}
}

// Run does the whole test and hands every step to emit, from this goroutine.
func (t Test) Run(ctx context.Context, emit func(Result)) error {
	var r Result
	// Beside the pings, before the line is full: packets dropped by the test's own load would say nothing of the line.
	lossCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lost := make(chan float64, 1)
	go func() { lost <- t.loss(lossCtx) }()
	loss := func() float64 { v := <-lost; lost <- v; return v } // measured once, whichever server the rest is measured with
	var err error
	for _, at := range t.Servers {
		r = Result{Phase: Ping, Loss: -1, Used: r.Used}
		if err = t.runAt(ctx, at, &r, loss, emit); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return err
	}
	r.Phase, r.Progress = Done, 1
	emit(r)
	return nil
}

// runAt is the whole test with one server.
func (t Test) runAt(ctx context.Context, at Server, r *Result, loss func() float64, emit func(Result)) error {
	emit(*r)
	if err := t.allowed(ctx, at); err != nil {
		return fmt.Errorf("the test server did not answer: %w", err)
	}
	if err := t.ping(ctx, at, r, emit); err != nil {
		return fmt.Errorf("the test server did not answer: %w", err)
	}
	r.Loss = loss()
	emit(*r)
	for _, phase := range []string{Download, Upload} {
		r.Phase, r.Progress = phase, 0
		emit(*r)
		if err := t.transfer(ctx, at, r, emit); err != nil {
			return fmt.Errorf("the %s could not be measured: %w", phase, err)
		}
	}
	return nil
}

// allowed asks for a download and leaves it at the answer's first line: whether the server would refuse one, before any time is spent.
func (t Test) allowed(ctx context.Context, at Server) error {
	ctx, cancel := context.WithTimeout(ctx, t.Wait)
	defer cancel()
	c := t.client()
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.Down(firstGet), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return refusal(resp.StatusCode)
	}
	return nil
}

// refusal is an answer other than 200: asking again would not help.
type refusal int

func (r refusal) Error() string { return fmt.Sprintf("HTTP %d", int(r)) }

// ping times small requests, one after the other, on one open connection. A TCP connect would be wrong here: a proxy answers it
// itself, before its server has. The first two are not counted: the connection and the server's caches are still cold.
func (t Test) ping(ctx context.Context, at Server, r *Result, emit func(Result)) error {
	c := t.client()
	defer c.CloseIdleConnections()
	const cold = 2
	r.Provider = at.Name
	var took []float64
	for i := range t.Pings + cold {
		ms, place, err := t.pingOnce(ctx, c, at)
		if err != nil {
			if len(took) >= 5 && ctx.Err() == nil { // enough is known: a single lost one doesn't end the test
				break
			}
			return err
		}
		if place != "" {
			r.Place = place
		}
		if i < cold {
			continue
		}
		took = append(took, ms)
		r.PingMS, r.JitterMS, r.Progress = median(took), jitter(took), float64(len(took))/float64(t.Pings)
		emit(*r)
	}
	return nil
}

func (t Test) pingOnce(ctx context.Context, c *http.Client, at Server) (ms float64, place string, err error) {
	ctx, cancel := context.WithTimeout(ctx, t.Wait)
	defer cancel()
	var sent, first atomic.Int64
	base := time.Now()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { sent.Store(int64(time.Since(base))) },
		GotFirstResponseByte: func() { first.Store(int64(time.Since(base))) },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.Ping, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return 0, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return max(0, float64(first.Load()-sent.Load())/1e6), at.Place(resp.Header, string(body)), nil
}

// busyPing times small requests on a connection of its own while the transfer's fill the line, from the end of Warm until stop. now is
// the median so far, or 0.
func (t Test) busyPing(ctx context.Context, at Server) (now func() float64, stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	c := t.client()
	warm := time.Now().Add(t.Warm)
	var mu sync.Mutex
	var took []float64
	var asked time.Time // when the one with no answer yet was sent
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.CloseIdleConnections()
		for ctx.Err() == nil {
			began := time.Now()
			mu.Lock()
			asked = began
			mu.Unlock()
			ms, _, err := t.pingOnce(ctx, c, at)
			mu.Lock()
			asked = time.Time{}
			if err == nil && !began.Before(warm) {
				took = append(took, ms)
			}
			mu.Unlock()
			select {
			case <-ctx.Done():
			case <-time.After(tick):
			}
		}
	}()
	now = func() float64 {
		mu.Lock()
		defer mu.Unlock()
		v := slices.Clone(took)
		// One that still waits counts once it is slower than the rest: left out, a line that stalls would look like a quick one.
		if !asked.IsZero() {
			from := asked
			if from.Before(warm) {
				from = warm
			}
			waited := float64(time.Since(from)) / 1e6
			if (len(v) > 0 && waited > median(v)) || waited > 1000 {
				v = append(v, waited)
			}
		}
		if len(v) == 0 {
			return 0
		}
		return median(v)
	}
	return now, func() { cancel(); <-done }
}

func median(v []float64) float64 {
	s := slices.Sorted(slices.Values(v))
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

func jitter(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	sum := 0.0
	for i := 1; i < len(v); i++ {
		sum += math.Abs(v[i] - v[i-1])
	}
	return sum / float64(len(v)-1)
}

// post is one upload the server confirmed.
type post struct {
	from, to time.Time
	bytes    int64
}

// flow is what a phase's connections report.
type flow struct {
	moved   atomic.Int64
	first   chan struct{} // closed when the first byte moves
	once    sync.Once
	stop    atomic.Bool   // no new upload
	refused chan struct{} // closed when the server refuses one: the rest alone would read as a slower line
	refuse  sync.Once
	mu      sync.Mutex
	posts   []post
	err     error
}

func (f *flow) add(n int) {
	if n > 0 {
		f.moved.Add(int64(n))
		f.once.Do(func() { close(f.first) })
	}
}

// transfer runs one direction. The clock starts at the first byte, so handshakes are not part of it.
func (t Test) transfer(parent context.Context, at Server, r *Result, emit func(Result)) error {
	ctx, cancel := context.WithCancel(parent)
	c := t.client()
	f := &flow{first: make(chan struct{}), refused: make(chan struct{})}
	var wg sync.WaitGroup
	idle := make(chan struct{})
	up := r.Phase == Upload
	for range t.Streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := t.stream(ctx, c, at, f, up); err != nil {
				no := errors.As(err, new(refusal))
				f.mu.Lock()
				if f.err == nil || no {
					f.err = err
				}
				f.mu.Unlock()
				if no {
					f.refuse.Do(func() { close(f.refused) })
				}
			}
		}()
	}
	go func() { wg.Wait(); close(idle) }()
	defer func() { cancel(); <-idle; c.CloseIdleConnections() }()

	// why is what a stream failed with, when nothing could be measured.
	why := func() error {
		f.mu.Lock()
		defer f.mu.Unlock()
		return cmpErr(parent.Err(), f.err, errors.New("no data came"))
	}
	wait := time.NewTimer(t.Wait)
	defer wait.Stop()
	select {
	case <-f.first:
	case <-idle:
		return why()
	case <-f.refused:
		return why()
	case <-wait.C:
		return why()
	case <-parent.Done():
		return parent.Err()
	}

	speed, ping := &r.Down, &r.DownPingMS
	if up {
		speed, ping = &r.Up, &r.UpPingMS
	}
	busy, enough := t.busyPing(ctx, at)
	defer enough()
	used, began := r.Used, time.Now()
	type mark struct {
		at    time.Time
		moved int64
	}
	marks := []mark{{began, 0}}
	warmed := mark{}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-idle: // every connection failed
			return why()
		case <-f.refused:
			return why()
		case <-parent.Done():
			return parent.Err()
		}
		now := mark{time.Now(), f.moved.Load()}
		if warmed.at.IsZero() && now.at.Sub(began) >= t.Warm {
			warmed = now
		}
		marks = append(marks, now)
		if len(marks) > int(time.Second/tick)+1 {
			marks = marks[1:]
		}
		*speed = float64(now.moved-marks[0].moved) / now.at.Sub(marks[0].at).Seconds()
		*ping = busy()
		r.Used = used + now.moved
		r.Progress = min(1, now.at.Sub(began).Seconds()/(t.Warm+t.Measure).Seconds())
		if now.at.Sub(began) >= t.Warm+t.Measure {
			enough()
			if !up {
				*speed = float64(now.moved-warmed.moved) / now.at.Sub(warmed.at).Seconds()
				break
			}
			// What was written may still sit in buffers on this side of the line, so an upload counts what the server confirmed.
			f.stop.Store(true)
			select {
			case <-idle:
			case <-time.After(t.Wait):
			case <-parent.Done():
				return parent.Err()
			}
			f.mu.Lock()
			*speed = confirmed(f.posts, warmed.at, now.at)
			f.mu.Unlock()
			r.Used = used + f.moved.Load()
			break
		}
		emit(*r)
	}
	if *speed <= 0 {
		return why()
	}
	emit(*r)
	return nil
}

func cmpErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// confirmed is the speed between from and to: every upload counts by the part of its time that is between them.
func confirmed(posts []post, from, to time.Time) float64 {
	sum := 0.0
	for _, p := range posts {
		a, b := p.from, p.to
		if a.Before(from) {
			a = from
		}
		if b.After(to) {
			b = to
		}
		if whole := p.to.Sub(p.from); whole > 0 && b.After(a) {
			sum += float64(p.bytes) * float64(b.Sub(a)) / float64(whole)
		}
	}
	return sum / to.Sub(from).Seconds()
}

// stream keeps one connection busy until the phase ends. An error is returned only when nothing can go on.
func (t Test) stream(ctx context.Context, c *http.Client, at Server, f *flow, up bool) error {
	size := int64(firstPost)
	if !up {
		size = firstGet
	}
	for fails := 0; ctx.Err() == nil && !f.stop.Load(); {
		var err error
		if up {
			var took time.Duration
			if took, err = t.upload(ctx, c, at.Up, f, size); err == nil {
				want := int64(float64(size) * float64(postTime) / float64(max(took, time.Millisecond)))
				size = min(max(want, firstPost), size*8, maxPost)
			}
		} else {
			began := time.Now()
			if err = t.download(ctx, c, at.Down(size), f); err == nil {
				size = min(max(int64(float64(size)*float64(getTime)/float64(max(time.Since(began), time.Millisecond))), firstGet), maxGet)
			}
		}
		if err == nil {
			fails = 0
			continue
		}
		if fails++; fails == 3 || errors.As(err, new(refusal)) {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
	}
	return nil
}

func (t Test) download(ctx context.Context, c *http.Client, link string, f *flow) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return refusal(resp.StatusCode)
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(buf)
		f.add(n)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// noise is what is uploaded: a tunnel that compresses must gain nothing.
var noise = sync.OnceValue(func() []byte {
	b := make([]byte, 1<<20)
	_, _ = rand.Read(b)
	return b
})

type body struct {
	f    *flow
	left int64
	at   int
}

func (b *body) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	src := noise()
	n := copy(p[:min(int64(len(p)), b.left)], src[b.at:])
	b.at = (b.at + n) % len(src)
	b.left -= int64(n)
	b.f.add(n)
	return n, nil
}

func (t Test) upload(ctx context.Context, c *http.Client, link string, f *flow, size int64) (time.Duration, error) {
	var from atomic.Pointer[time.Time]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { now := time.Now(); from.Store(&now) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, link, &body{f: f, left: size})
	if err != nil {
		return 0, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	to := time.Now()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // so the connection is used again
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, refusal(resp.StatusCode)
	}
	p := post{from: *from.Load(), to: to, bytes: size}
	f.mu.Lock()
	f.posts = append(f.posts, p)
	f.mu.Unlock()
	return to.Sub(p.from), nil
}
