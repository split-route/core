//go:build darwin || linux

// Command devservice is the supervisor with no sing-box, no root and no firewall: the real API, the real validation and the real
// parsers, with a simulated engine (the selected tunnel connects, the others are ready). The app is developed and its contract with
// the service tested against it, on any machine, without touching the network.
//
//	devservice -socket /tmp/sr.sock
//
// Never installed and never shipped: it can't carry a packet.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/split-route/core/config"
	"github.com/split-route/core/platform/ipc"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor"
	"github.com/split-route/core/supervisor/api"
)

// engine pretends to be one instance: whatever it is given runs.
type engine struct {
	mu     sync.Mutex
	st     status.Status
	events chan status.Event
}

func newEngine(c config.Config) (supervisor.Engine, error) {
	e := &engine{events: make(chan status.Event, 16)}
	e.apply(c)
	return e, nil
}

func (e *engine) apply(c config.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := status.Status{Running: true, Default: c.Default}
	for _, t := range c.Tunnels {
		state := status.StateReady
		if t.ID == c.Default {
			state = status.StateConnected
		}
		st.Tunnels = append(st.Tunnels, status.TunnelStatus{ID: t.ID, State: state})
	}
	e.st = st
}

func (e *engine) Start() error { return nil }
func (e *engine) Reload(c config.Config) (bool, error) {
	e.apply(c)
	return true, nil
}
func (e *engine) Status() status.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st
}
func (e *engine) Stats() (status.Stats, bool)                            { return status.Stats{}, false }
func (e *engine) Events() <-chan status.Event                            { return e.events }
func (e *engine) AnswerChallenge(string, status.ChallengeResponse) error { return nil }
func (e *engine) Test(context.Context, string, string) (time.Duration, error) {
	return 42 * time.Millisecond, nil
}
func (e *engine) Fetch(context.Context, string, int64) ([]byte, error) {
	return nil, errors.New("no network here")
}
func (e *engine) Close() error {
	close(e.events)
	return nil
}

type noKillSwitch struct{}

func (noKillSwitch) Set(bool, bool) error   { return nil }
func (noKillSwitch) Restore()               {}
func (noKillSwitch) Status() (bool, string) { return false, "" }

type noNetwork struct{}

func (noNetwork) PhysicalInterface() (int, error) { return 0, nil }
func (noNetwork) BindControl(int) func(string, string, syscall.RawConn) error {
	return nil
}
func (noNetwork) Ping(context.Context, netip.Addr, int) (time.Duration, error) {
	return 0, errors.New("no ping here")
}

type app struct{ *supervisor.Supervisor }

func (app) Restart() error { return nil }
func (app) LegacyExport() (api.LegacyState, error) {
	return api.LegacyState{Tunnels: map[string]api.LegacyTunnel{}, Subscriptions: map[string]api.LegacySub{}}, nil
}

func main() {
	sock := flag.String("socket", "", "the unix socket to serve on (required)")
	flag.Parse()
	if *sock == "" {
		log.Fatal("devservice: -socket is required")
	}
	dir, err := os.MkdirTemp("", "devservice")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, err := supervisor.New(supervisor.Config{
		Version: "devservice", WorkDir: filepath.Join(dir, "engine"), KillSwitch: noKillSwitch{}, Network: noNetwork{}, NewEngine: newEngine,
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		log.Fatal(err)
	}
	me := uint32(os.Getuid())
	srv := grpc.NewServer(append(api.ServerOptions(), grpc.Creds(ipc.Credentials(func(p ipc.Peer) bool { return p.UID == me })))...)
	api.Register(srv, app{s})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.Stop()
	}()
	log.Printf("devservice: listening on %s", *sock)
	go func() {
		if err := s.Run(ctx); err != nil {
			log.Printf("devservice: supervisor: %v", err)
		}
	}()
	if err := srv.Serve(ln); err != nil {
		log.Printf("devservice: %v", err)
	}
}
