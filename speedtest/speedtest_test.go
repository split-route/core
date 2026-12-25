package speedtest

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// line is a slow line shared by every connection: rate bytes a second each way, and half of rtt added to each answer's way.
type line struct {
	rate float64
	rtt  time.Duration
	mu   sync.Mutex
	free time.Time
}

func (l *line) pass(n int) {
	l.mu.Lock()
	if now := time.Now(); l.free.Before(now) {
		l.free = now
	}
	l.free = l.free.Add(time.Duration(float64(n) / l.rate * 1e9))
	until := l.free
	l.mu.Unlock()
	time.Sleep(time.Until(until))
}

func (l *line) server(t *testing.T, refuse bool) Test {
	mux := http.NewServeMux()
	mux.HandleFunc("/cdn-cgi/trace", func(w http.ResponseWriter, _ *http.Request) {
		l.pass(1) // behind what fills the line
		time.Sleep(l.rtt)
		_, _ = io.WriteString(w, "ip=192.0.2.1\ncolo=HEL\n")
	})
	mux.HandleFunc("/__down", func(w http.ResponseWriter, _ *http.Request) {
		if refuse {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		for b := make([]byte, 16<<10); ; {
			l.pass(len(b))
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/__up", func(_ http.ResponseWriter, r *http.Request) {
		for b := make([]byte, 16<<10); ; {
			n, err := r.Body.Read(b)
			l.pass(n)
			if err != nil {
				time.Sleep(l.rtt)
				return
			}
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	dead := Server{Down: func(int64) string { return s.URL + "/none" }} // the next one is tried
	at := Server{Ping: s.URL + "/cdn-cgi/trace", Down: func(int64) string { return s.URL + "/__down" }, Up: s.URL + "/__up", Place: servers[0].Place}
	return Test{Servers: []Server{dead, at}, Dial: (&net.Dialer{}).DialContext, Pings: 10, Streams: 6, Warm: time.Second, Measure: 3 * time.Second, Wait: 4 * time.Second}
}

func TestMeasuresWhatTheLineCarries(t *testing.T) {
	t.Parallel()
	const rate = 4e6
	l := &line{rate: rate, rtt: 20 * time.Millisecond}
	var phases []string
	var last Result
	err := l.server(t, false).Run(context.Background(), func(r Result) {
		if last.Phase != r.Phase {
			phases = append(phases, r.Phase)
		}
		last = r
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) != 4 || last.Phase != Done || last.Place != "HEL" {
		t.Errorf("phases %v, last %+v", phases, last)
	}
	if last.PingMS < 20 || last.PingMS > 35 || last.JitterMS > 10 {
		t.Errorf("ping %.1f, jitter %.1f", last.PingMS, last.JitterMS)
	}
	for name, got := range map[string]float64{"down": last.Down, "up": last.Up} {
		if math.Abs(got-rate)/rate > 0.1 {
			t.Errorf("%s: %.2f MB/s on a line of %.0f", name, got/1e6, rate/1e6)
		}
	}
	// Up to six streams' 16 KB are before it in the queue: 4 ms each.
	for name, got := range map[string]float64{"down": last.DownPingMS, "up": last.UpPingMS} {
		if got < last.PingMS+5 || got > 100 {
			t.Errorf("ping during the %s: %.1f, without it %.1f", name, got, last.PingMS)
		}
	}
	if last.Used < 8*rate/2 {
		t.Errorf("used %d", last.Used)
	}
}

func TestARefusalIsAnErrorNotASpeed(t *testing.T) {
	t.Parallel()
	l := &line{rate: 1e6}
	if err := l.server(t, true).Run(context.Background(), func(Result) {}); err == nil {
		t.Error("no error")
	}
}

// Cloudflare's way: pings are answered and so are some downloads, then no more.
func TestARefusalHalfwayMovesTheWholeTestToTheNextServer(t *testing.T) {
	t.Parallel()
	const rate = 4e6
	l := &line{rate: rate}
	test := l.server(t, false)
	next := test.Servers[1]
	next.Name = "second"
	var asked atomic.Int64
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/trace" {
			_, _ = io.WriteString(w, "\ncolo=XXX\n")
			return
		}
		if asked.Add(1) > 4 { // the check and three of the six streams pass
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		b := make([]byte, 16<<10)
		for {
			if _, err := w.Write(b); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}))
	defer limited.Close()
	test.Servers = []Server{{Ping: limited.URL + "/trace", Down: func(int64) string { return limited.URL }, Place: servers[0].Place, Name: "first"}, next}
	var last Result
	if err := test.Run(context.Background(), func(r Result) { last = r }); err != nil {
		t.Fatal(err)
	}
	if last.Provider != next.Name {
		t.Errorf("provider = %q, want the one that measured", last.Provider)
	}
	if last.Place != "HEL" || math.Abs(last.Down-rate)/rate > 0.1 || asked.Load() < 5 {
		t.Errorf("%+v after %d requests", last, asked.Load())
	}
}

func TestCancelEndsTheRunAtOnce(t *testing.T) {
	t.Parallel()
	l := &line{rate: 1e6}
	ctx, cancel := context.WithCancel(context.Background())
	var at time.Time
	err := l.server(t, false).Run(ctx, func(r Result) {
		if r.Phase == Download && r.Progress > 0 && at.IsZero() {
			at = time.Now()
			cancel()
		}
	})
	if err == nil || time.Since(at) > time.Second {
		t.Errorf("%v after %s", err, time.Since(at))
	}
}

func TestPlaceIsReadFromTheAnswer(t *testing.T) {
	t.Parallel()
	for via, want := range map[string]string{"http/1.1 defra1-edge-fx-026.ts.apple.com (acdn/29.17865)": "FRA", "1.1 proxy-7.example": "", "": ""} {
		if got := servers[1].Place(http.Header{"Via": {via}}, ""); got != want {
			t.Errorf("%q: %q", via, got)
		}
	}
}

// A line that stops answering must not look like a quick one, or like one that wasn't measured.
func TestAPingThatWaitsCounts(t *testing.T) {
	t.Parallel()
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	now, stop := Test{Dial: (&net.Dialer{}).DialContext, Wait: 10 * time.Second}.busyPing(context.Background(), Server{Ping: s.URL})
	defer stop()
	time.Sleep(300 * time.Millisecond)
	if v := now(); v != 0 {
		t.Errorf("%.0f ms before anything is known", v)
	}
	time.Sleep(time.Second)
	if v := now(); v < 1000 {
		t.Errorf("%.0f ms after 1.3 s with no answer", v)
	}
}

func TestJitterAndMedian(t *testing.T) {
	t.Parallel()
	v := []float64{10, 14, 12, 40}
	if median(v) != 13 || math.Abs(jitter(v)-34.0/3) > 1e-9 {
		t.Errorf("median %v, jitter %v", median(v), jitter(v))
	}
}

// SPEEDTEST=1 runs it on this machine's own line.
func TestLive(t *testing.T) {
	if os.Getenv("SPEEDTEST") == "" {
		t.Skip("uses the network and a lot of data")
	}
	phase := ""
	if err := New((&net.Dialer{}).DialContext).Run(context.Background(), func(r Result) {
		if r.Phase != phase || r.Progress == 1 {
			t.Logf("%+v (%.1f / %.1f Mbit/s)", r, r.Down*8/1e6, r.Up*8/1e6)
		}
		phase = r.Phase
	}); err != nil {
		t.Fatal(err)
	}
}
