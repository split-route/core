//go:build with_utls && with_wireguard

package supervisor

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// With sing-box itself: a server it can't read or create fails alone, whether the engine starts with it or gets it while running.
func TestABadServerDoesNotStopTheOthersInTheRealEngine(t *testing.T) {
	good := proxy("good", "Good")
	for name, bad := range map[string]api.TunnelSpec{
		"not created": {Protocol: "vless", Options: []byte(`{"type":"vless","server":"example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4","tls":{"enabled":true,"min_version":"9.9"}}`)},
		"not read":    {Protocol: "vless", Options: []byte(`{"type":"vless","server":"example.com","server_port":"x","uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`)},
		"an endpoint": {Protocol: "wireguard", Options: []byte(`{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"x","peers":[{"address":"192.0.2.1","port":51820,"public_key":"x","allowed_ips":["0.0.0.0/0"]}]}`)},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := New(Config{Version: "test", WorkDir: filepath.Join(t.TempDir(), "engine"), KillSwitch: &fakeKS{}, Network: fakeNet{}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.host.close)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := l.Addr().(*net.TCPAddr).Port
			l.Close()
			bad.ID, bad.Name = "bad", "Bad"
			apply := func(tunnels ...api.TunnelSpec) {
				t.Helper()
				if err := a.Apply(api.Snapshot{VPN: true, Selected: "good", LoadAll: true, Proxy: &api.ProxySpec{Port: port}, Tunnels: tunnels}); err != nil {
					t.Fatal(err)
				}
				a.host.applyNow()
				running, _, _, text := a.host.engineStatus()
				if !running || text != "" || a.host.snapshot("good").state == api.Failed {
					t.Fatalf("running %v, %q, good %+v", running, text, a.host.snapshot("good"))
				}
			}
			apply(good, bad)
			if v := a.host.snapshot("bad"); v.state != api.Failed || v.err == "" {
				t.Errorf("at the start: %+v", v)
			}
			apply(good)
			apply(good, bad)
			if v := a.host.snapshot("bad"); v.state != api.Failed || v.err == "" {
				t.Errorf("while running: %+v", v)
			}
		})
	}
}

// A server that can't be read, added or edited while connected, costs the others no connection.
func TestAServerThatCannotBeReadKeepsConnectionsOpen(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, rw) // an echo
	}))
	defer upstream.Close()
	server := func(id, port string) api.TunnelSpec {
		return api.TunnelSpec{ID: id, Name: id, Protocol: "http", Options: []byte(`{"type":"http","server":"127.0.0.1","server_port":` + port + `}`)}
	}
	_, up, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	a, err := New(Config{Version: "test", WorkDir: filepath.Join(t.TempDir(), "engine"), KillSwitch: &fakeKS{}, Network: fakeNet{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.host.close)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	l.Close()
	apply := func(tunnels ...api.TunnelSpec) {
		t.Helper()
		if err := a.Apply(api.Snapshot{VPN: true, Selected: "good", LoadAll: true, Proxy: &api.ProxySpec{Port: addr.Port}, Tunnels: tunnels}); err != nil {
			t.Fatal(err)
		}
		a.host.applyNow()
	}
	good, bad := server("good", up), server("bad", `"x"`)
	apply(good)
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	fmt.Fprint(c, "CONNECT 203.0.113.5:7 HTTP/1.1\r\nHost: 203.0.113.5:7\r\n\r\n")
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v, %v", resp, err)
	}
	defer resp.Body.Close()
	echo := func(when string) {
		t.Helper()
		fmt.Fprintln(c, when)
		if got, err := r.ReadString('\n'); err != nil || got != when+"\n" {
			t.Fatalf("%s: %q, %v", when, got, err)
		}
	}
	echo("connected")
	apply(good, bad)
	if v := a.host.snapshot("bad"); v.state != api.Failed || v.err == "" {
		t.Errorf("%+v", v)
	}
	echo("a bad server added")

	// The selected server itself, edited into one that can't be read, must not go on with its old options.
	apply(server("good", `"x"`))
	if running, _, _, _ := a.host.engineStatus(); running || a.host.snapshot("good").state != api.Failed {
		t.Errorf("running %v, %+v", running, a.host.snapshot("good"))
	}
}
