//go:build with_openvpn

package core

import (
	"context"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/split-route/core/config"
)

// A connection that fails through the selected tunnel of a running engine is reported with that tunnel's ID; one the application gave
// up on is not.
func TestAFailedConnectionNamesTheSelectedTunnel(t *testing.T) {
	cfg := config.Config{
		Tunnels: []config.Tunnel{proxyTunnel(t, "a"), proxyTunnel(t, "b")}, // their servers don't exist
		WorkDir: shortDir(t),
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
		Default: "b",
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	got := make(chan string, 8)
	e.OnDialFail(func(id string) { got <- id })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	ob, ok := e.inst.Outbound().Outbound(config.SelectorTag)
	if !ok {
		t.Fatal("no selector")
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ob.DialContext(gone, "tcp", M.ParseSocksaddr("192.0.2.1:80")); err == nil {
		t.Fatal("a canceled dial worked")
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if _, err := ob.DialContext(ctx, "tcp", M.ParseSocksaddr("192.0.2.1:80")); err == nil {
		t.Skip("something answers at the test tunnel's address")
	}
	select {
	case id := <-got:
		if id != "b" {
			t.Fatalf("reported %q, want b", id)
		}
	case <-time.After(time.Second):
		t.Fatal("the failure was not reported")
	}
	if len(got) != 0 {
		t.Fatal("the canceled dial was reported too")
	}
}
