//go:build with_openvpn

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/split-route/core/config"
	"github.com/split-route/core/warp"
)

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func TestClosingEndsWhatWaitsOnTheEnginesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	began := time.Now()
	_ = closeEngine(closerFunc(func() error { <-ctx.Done(); return nil }), cancel)
	if d := time.Since(began); d < closeGrace || d > 3*closeGrace {
		t.Errorf("closed after %v", d)
	}
}

// WARP's handshake still leaves in two pieces with the server's name split, and not on a connection sing-box would wait on forever.
func TestWarpSplitsItsHandshakeWithoutWaitingForAnAnswer(t *testing.T) {
	if _, ok := N.CastWriter[*net.TCPConn](plainConn{&net.TCPConn{}}); ok {
		t.Fatal("sing-box sees the socket")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert, key := testPEM(t)
	const name = "a-rather-long-label.example.com"
	keys, _ := json.Marshal(warp.Keys{Tunnel: warp.MASQUE, PrivateKey: strings.Join(key, "\n"), Certificate: strings.Join(cert, "\n"), PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", V4: "172.16.0.2"})
	w, err := warp.Settings{Protocol: "h2", Server: "192.0.2.9", ServerName: name}.Config(keys)
	if err != nil {
		t.Fatal(err)
	}
	w.Options = []byte(strings.NewReplacer(`"192.0.2.9"`, `"127.0.0.1"`, `"server_port":443`, fmt.Sprintf(`"server_port":%d`, ln.Addr().(*net.TCPAddr).Port)).Replace(string(w.Options)))
	e, err := New(config.Config{Tunnels: []config.Tunnel{tj("a", "socks", "", `{"type":"socks","server":"192.0.2.1","server_port":1080}`)}, WorkDir: shortDir(t), Warp: w, TLSFragment: true,
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 16<<10)
	n, err := conn.Read(b)
	if err != nil || bytes.Contains(b[:n], []byte(name)) {
		t.Fatalf("the first piece: %d bytes, %v; it must not have the whole name", n, err)
	}
	began := time.Now()
	if _, err := conn.Read(b[n:]); err != nil || time.Since(began) < 200*time.Millisecond {
		t.Errorf("the second piece came %v later, %v", time.Since(began), err)
	}
}
