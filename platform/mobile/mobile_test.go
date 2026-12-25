//go:build !windows

package mobile

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/split-route/core/config"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

type fakePlatform struct{}

func (fakePlatform) OpenTun(*TunConfig) (int32, error)         { return 0, nil }
func (fakePlatform) Protect(int32) error                       { return nil }
func (fakePlatform) StartNetworkMonitor(NetworkListener) error { return nil }
func (fakePlatform) StopNetworkMonitor() error                 { return nil }
func (fakePlatform) Interfaces() (string, error)               { return "[]", nil }
func (fakePlatform) SetKillSwitch(bool, string, string) error  { return nil }

func (fakePlatform) ConnectionOwner(protocol int32, source string, sourcePort int32, destination string, destinationPort int32) (string, error) {
	switch {
	case destinationPort == 1:
		return "", errors.New("not the VPN")
	case protocol == 6 && source == "172.19.0.1" && sourcePort == 40000 && destination == "203.0.113.9" && destinationPort == 443:
		return "org.example.browser", nil
	}
	return "", nil
}

func (fakePlatform) SDKVersion() int32          { return 36 }
func (fakePlatform) WifiState() (string, error) { return "", nil }

func TestDefaultStack(t *testing.T) {
	for _, x := range []struct {
		sdk               int32
		mode, stack, want string
	}{
		{36, "tun", "", ""},
		{37, "tun", "", "gvisor"},
		{37, "", "", "gvisor"}, // no mode is a tunnel
		{38, "tun", "", "gvisor"},
		{37, "tun", "mixed", "mixed"},
		{37, "proxy", "", ""}, // a proxy has no stack, and is refused with one
	} {
		if got := withDefaultStack(config.Config{Inbound: config.Inbound{Mode: x.mode, Stack: x.stack}}, x.sdk).Inbound.Stack; got != x.want {
			t.Errorf("API %d, %s, %q: stack = %q, want %q", x.sdk, x.mode, x.stack, got, x.want)
		}
	}
}

func TestConnectionOwnerIsThePackage(t *testing.T) {
	p := newPlatform(fakePlatform{})
	r := adapter.FindConnectionOwnerRequest{IpProtocol: 6, SourceAddress: "172.19.0.1", SourcePort: 40000, DestinationAddress: "203.0.113.9", DestinationPort: 443}
	if o, err := p.FindConnectionOwner(&r); err != nil || len(o.PackageNames) != 1 || o.PackageNames[0] != "org.example.browser" {
		t.Errorf("owner = %+v, %v", o, err)
	}
	for _, port := range []int32{1, 2} { // refused, and unknown
		r.DestinationPort = port
		if o, err := p.FindConnectionOwner(&r); err == nil {
			t.Errorf("port %d: owner = %+v, want an error", port, o)
		}
	}
}

func TestStartServesTheOwnerOnAPrivateSocket(t *testing.T) {
	// A unix socket's path is limited to about 100 bytes: t.TempDir is longer than that on macOS.
	dir, err := os.MkdirTemp("/tmp", "sr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "run", "s.sock")
	if err := Start(filepath.Join(dir, "state"), sock, "test", fakePlatform{}); err != nil {
		t.Fatal(err)
	}
	if err := Start(filepath.Join(dir, "state"), sock, "test", fakePlatform{}); err == nil {
		t.Fatal("a second Start must be refused")
	}
	if !Running() {
		t.Fatal("not running")
	}
	st, err := os.Stat(sock)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v; want 0600", st.Mode(), err)
	}
	if d, _ := os.Stat(filepath.Dir(sock)); d.Mode().Perm() != 0o700 {
		t.Fatalf("socket directory mode = %v; want 0700", d.Mode().Perm())
	}
	conn, err := grpc.NewClient("passthrough:///x", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The test runs as the same user, so the peer check lets it in.
	resp, err := pb.NewSupervisorClient(conn).Status(ctx, &pb.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Version != "test" {
		t.Fatalf("version = %q", resp.Version)
	}
	Stop()
	if Running() {
		t.Fatal("still running")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket must be removed: %v", err)
	}
}

func TestNetFlagsAndPrefixes(t *testing.T) {
	if got := joinPrefixes(nil); got != "" {
		t.Fatalf("empty = %q", got)
	}
	if netFlags(0) != 0 {
		t.Fatal("no bits, no flags")
	}
}
