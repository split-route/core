//go:build with_openvpn

package core

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
)

// The engine takes the rules that guard a shared proxy: this device still reaches its loopback, another one does not. The other device is
// this machine's own LAN address, which the engine sees as the source.
func TestSharedProxyKeepsOtherDevicesOffTheLoopback(t *testing.T) {
	c := config.Config{
		Tunnels: []config.Tunnel{{ID: "a", Name: "A", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":9}`)}},
		WorkDir: shortDir(t), Final: config.Final{Action: rules.Direct}, Ordered: true,
		Inbound: config.Inbound{Mode: "proxy", Listen: "0.0.0.0", Port: freePort(t), HTTPPort: freePort(t)},
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	web := webPort(t)
	if !reachesAt("127.0.0.1", c.Inbound.Port, "127.0.0.1", web) {
		t.Error("this device can not use its own proxy")
	}
	if !connects("127.0.0.1", c.Inbound.HTTPPort, "127.0.0.1", web) {
		t.Error("this device can not use its own HTTP proxy")
	}

	busy, err := New(func() config.Config { d := c; d.WorkDir = shortDir(t); return d }())
	if err == nil {
		err = busy.Start()
		busy.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "proxy-in") {
		t.Errorf("a taken port: %v; the supervisor knows the proxy's failure by its tag", err)
	}

	lan := ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			lan = n.IP.String()
		}
	}
	if lan == "" {
		t.Skip("no private address on this machine")
	}
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0"} {
		if reachesAt(lan, c.Inbound.Port, host, web) {
			t.Errorf("another device reached this one's %s", host)
		}
		if connects(lan, c.Inbound.HTTPPort, host, web) {
			t.Errorf("another device reached this one's %s over HTTP", host)
		}
	}
}

// connects is whether the HTTP proxy at proxy:port gets something from a web server at host:web.
func connects(proxy string, port int, host, web string) bool {
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse(fmt.Sprintf("http://%s:%d", proxy, port))
	}}}
	r, err := c.Get(fmt.Sprintf("http://%s:%s/", host, web))
	if err != nil {
		return false
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, r.Body)
	return r.StatusCode < 500 && r.StatusCode != http.StatusForbidden
}
