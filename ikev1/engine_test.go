//go:build with_gvisor

package ikev1_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	core "github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/ikev1"
	"github.com/split-route/core/status"
)

// A packet that enters the engine's proxy goes through its network stack and the IKEv1 endpoint to the server, and its answer comes back.
func TestEngineCarriesTraffic(t *testing.T) {
	ike, natt := ikev1.StartEchoServer(t, "k", "ali", "p")
	options, _ := json.Marshal(map[string]any{"type": config.IKEv1Type, "server": "127.0.0.1", "server_port": ike, "nat_traversal_port": natt,
		"pre_shared_key": "k", "username": "ali", "password": "p"})
	dir, err := os.MkdirTemp("", "sr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	e, err := core.New(config.Config{Tunnels: []config.Tunnel{{ID: "v", Name: "v", Protocol: "ikev1", Options: options}}, WorkDir: dir,
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); e.Status().Tunnels[0].State != status.StateConnected; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not connected: %+v", e.Status().Tunnels[0])
		}
	}
	to := M.ParseSocksaddrHostPort("192.0.2.1", 7)
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := client.ListenPacket(ctx, to)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, n := range []int{1, 100, 1300} {
		p := bytes.Repeat([]byte{byte(n)}, n)
		if _, err := c.WriteTo(p, to.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 2000)
		m, _, err := c.ReadFrom(got)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if !bytes.Equal(got[:m], p) {
			t.Errorf("%d bytes came back as %d", n, m)
		}
	}
}
