//go:build with_openvpn

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// udpRelay passes datagrams between clients and a server until it is cut.
func udpRelay(t *testing.T, server int) (port int, cut *atomic.Bool) {
	t.Helper()
	in, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	cut = &atomic.Bool{}
	var mu sync.Mutex
	out := map[string]net.Conn{}
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := in.ReadFrom(b)
			if err != nil {
				return
			}
			if cut.Load() {
				continue
			}
			mu.Lock()
			c := out[from.String()]
			if c == nil {
				if c, err = net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", server)); err != nil {
					mu.Unlock()
					return
				}
				out[from.String()] = c
				t.Cleanup(func() { c.Close() })
				go func() {
					b := make([]byte, 65536)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						if !cut.Load() {
							_, _ = in.WriteTo(b[:n], from)
						}
					}
				}()
			}
			mu.Unlock()
			_, _ = c.Write(b[:n])
		}
	}()
	return in.LocalAddr().(*net.UDPAddr).Port, cut
}

// A dead OpenVPN server goes unnoticed until the session's own timeout. Told to, the session starts over at once; paused, it does not
// try, and connects the moment it is resumed.
func TestAnOpenVPNSessionReconnectsWhenTold(t *testing.T) {
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	cert, key := testPEM(t)
	pem := func(l []string) string { b, _ := json.Marshal(l); return string(b) }
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sport := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, fmt.Appendf(nil, `{"log":{"disabled":true},"endpoints":[{"type":"openvpn-server","tag":"v","listen":"127.0.0.1","listen_port":%d,"network":"udp","address":["10.99.0.1/24"],"topology":"subnet",
		"users":[{"username":"u","password":"p"}],"tls":{"certificate":%s,"key":%s,"verify_client_certificate":"none"},"push":{"redirect_gateway":true}}]}`, sport, pem(cert), pem(key)))
	if err != nil {
		t.Fatal(err)
	}
	server, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	port, cut := udpRelay(t, sport)
	vpn := tj("v", "openvpn", "", fmt.Sprintf(`{"type":"openvpn-client","servers":[{"server":"127.0.0.1","server_port":%d,"network":"udp"}],"username":"u","password":"p","tls":{"certificate":%s}}`, port, pem(cert)))
	e, err := New(config.Config{Tunnels: []config.Tunnel{vpn}, Default: "v", WorkDir: shortDir(t), Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	is := func(want status.State) func() bool {
		return func() bool { return e.Status().Tunnels[0].State == want }
	}
	waitFor(t, "the first connection", is(status.StateConnected))

	e.Reconnect("v")
	waitFor(t, "it to start over", is(status.StateConnecting))
	waitFor(t, "it to connect again", is(status.StateConnected))

	cut.Store(true)
	time.Sleep(300 * time.Millisecond)
	if !is(status.StateConnected)() {
		t.Fatal("the session noticed by itself: the check is not needed")
	}
	e.Pause("v", true)
	waitFor(t, "it to stop", is(status.StateConnecting))
	cut.Store(false)
	time.Sleep(1500 * time.Millisecond)
	if is(status.StateConnected)() {
		t.Error("it connected while paused")
	}
	began := time.Now()
	e.Pause("v", false)
	waitFor(t, "it to connect once resumed", is(status.StateConnected))
	t.Logf("connected %v after it was resumed", time.Since(began))
}
