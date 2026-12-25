//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

func testApp(t *testing.T) *app {
	t.Helper()
	a, err := newApp(t.TempDir(), func(config.Config) (supervisor.Engine, error) { return nil, errors.New("no engine in tests") })
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Restart makes run return, so the service manager starts the updated binary.
func TestRestartEndsRun(t *testing.T) {
	a := testApp(t)
	done := make(chan error, 1)
	go func() { done <- a.run(context.Background()) }()
	if err := a.Restart(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after Restart")
	}
}

type statusOnly struct {
	pb.UnimplementedSupervisorServer
	running bool
}

func (s statusOnly) Status(context.Context, *pb.StatusRequest) (*pb.StatusResponse, error) {
	return &pb.StatusResponse{Running: s.running}, nil
}

// An update blocks traffic only when this service says it runs the VPN: not connected, or not there, nothing is blocked.
func TestConnectedAsksTheService(t *testing.T) {
	dir, err := os.MkdirTemp("", "sr") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if p := filepath.Join(dir, "none"); connected(p) || answers(p, 0) == nil {
		t.Fatal("nothing listens there")
	}
	for name, running := range map[string]bool{"on": true, "off": false} {
		p := filepath.Join(dir, name)
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer()
		pb.RegisterSupervisorServer(srv, statusOnly{running: running})
		go func() { _ = srv.Serve(ln) }()
		defer srv.Stop()
		if connected(p) != running || answers(p, time.Second) != nil {
			t.Fatalf("%s: connected = %v", name, !running)
		}
	}
}
