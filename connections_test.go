//go:build with_openvpn

package core

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/status"
)

// Android names a package where a desktop has a program's path.
func TestConnectionAppIsThePathOrThePackage(t *testing.T) {
	c := newConnections(nil, nil, nil, nil)
	for want, owner := range map[string]*adapter.ConnectionOwner{
		"/usr/bin/curl":       {ProcessPaths: []string{"/usr/bin/curl"}},
		"org.example.browser": {UserId: -1, PackageNames: []string{"org.example.browser"}},
		"":                    nil,
	} {
		m := &trafficcontrol.TrackerMetadata{Metadata: adapter.InboundContext{ProcessInfo: owner}, Upload: new(atomic.Int64), Download: new(atomic.Int64)}
		if got := c.describe(m, nil).App; got != want {
			t.Errorf("app = %q, want %q", got, want)
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

// A connection is listed with what decided its route, the program it came from and what it carried; it can be ended, and then is listed as closed.
func TestConnections(t *testing.T) {
	web, resolver := webPort(t), fakeDNS(t, "127.0.0.1")
	c := byAddressConfig(t, true)
	c.Lists[0].Action = rules.Direct
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, running := e.Connections(time.Time{}); running {
		t.Error("a stopped engine has no connections")
	}
	e.CloseConnections([]string{"x"}) // nothing to close: no panic
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.dns.apply(e.dns.get(false), []config.Resolver{loopback(resolver)}); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ // it keeps its connection open
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: fmt.Sprintf("127.0.0.1:%d", c.Inbound.Port)})}}
	resp, err := client.Get("http://localhost:" + web + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// The answer can be here before what was sent for it is counted.
	var cs []status.Connection
	var running bool
	waitFor(t, "the request to be counted", func() bool {
		cs, running = e.Connections(time.Time{})
		return len(cs) != 1 || cs[0].Up > 0 && cs[0].Down > 0
	})
	if !running || len(cs) != 1 {
		t.Fatalf("running %v, connections %+v", running, cs)
	}
	got := cs[0]
	if got.Host != "localhost" || got.Address != "127.0.0.1" || fmt.Sprint(got.Port) != web || got.Network != "tcp" || got.Protocol != "http" ||
		got.Rule != "list" || got.List != "Near" || !got.Direct || got.Tunnel != "" || got.Up == 0 || got.Down == 0 || !got.Closed.IsZero() {
		t.Errorf("connection = %+v", got)
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		exe, _ := os.Executable()
		if filepath.Base(got.App) != filepath.Base(exe) {
			t.Errorf("app = %q, want %q", got.App, exe)
		}
	}

	e.CloseConnections([]string{"not an id", got.ID})
	var closed []status.Connection
	waitFor(t, "the connection to close", func() bool {
		closed, _ = e.Connections(time.Time{})
		return len(closed) == 1 && !closed[0].Closed.IsZero()
	})
	if closed[0].ID != got.ID || closed[0].App != got.App || closed[0].List != "Near" {
		t.Errorf("closed = %+v", closed[0])
	}
	if later, _ := e.Connections(closed[0].Closed.Add(time.Millisecond)); len(later) != 0 {
		t.Errorf("closed before the time asked for, listed anyway: %+v", later)
	}

	// One that has come and gone before anyone asks for the list has its program too: it was looked for as the connection opened.
	client.Transport.(*http.Transport).DisableKeepAlives = true
	if resp, err = client.Get("http://localhost:" + web + "/"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	waitFor(t, "the short connection to close", func() bool { return len(e.flows.ClosedConnections()) == 2 })
	cs, _ = e.Connections(time.Time{})
	for _, x := range cs {
		if x.Closed.IsZero() || x.App != got.App {
			t.Errorf("a short connection = %+v, want app %q", x, got.App)
		}
	}
}
