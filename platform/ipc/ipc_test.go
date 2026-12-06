//go:build darwin || linux

package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/split-route/core/supervisor/api"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

type backend struct{ api.Backend }

func (backend) Status() api.Status { return api.Status{BootID: "b"} }

func serve(t *testing.T, allow Allow) pb.SupervisorClient {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(append(api.ServerOptions(), grpc.Creds(Credentials(allow)))...)
	api.Register(srv, backend{})
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	cc, err := grpc.NewClient("unix://"+p, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return pb.NewSupervisorClient(cc)
}

func TestPeerAuthentication(t *testing.T) {
	me := uint32(os.Getuid())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ok := serve(t, func(p Peer) bool { return p.UID == me })
	if r, err := ok.Status(ctx, &pb.StatusRequest{}); err != nil || r.GetBootId() != "b" {
		t.Fatalf("own uid: %v", err)
	}
	// A different uid is refused during the handshake: no request is ever read.
	no := serve(t, func(p Peer) bool { return p.UID == me+1 })
	if _, err := no.Status(ctx, &pb.StatusRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("another uid: %v", err)
	}
	// No policy means nobody.
	none := serve(t, nil)
	if _, err := none.Status(ctx, &pb.StatusRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("nil policy: %v", err)
	}
}

// Root is allowed; so is the console user (macOS); another account, even one in a group the service used to trust, is not.
func TestRootOrConsoleUser(t *testing.T) {
	allow := RootOrConsoleUser()
	if !allow(Peer{UID: 0}) {
		t.Error("root refused")
	}
	if allow(Peer{UID: 4242424, Groups: []uint32{80}}) { // 80 is macOS's admin group
		t.Error("an unrelated account in the admin group was allowed")
	}
	if console, ok := consoleUID(); ok && console != 0 && !allow(Peer{UID: console}) {
		t.Error("the console user was refused")
	}
}
