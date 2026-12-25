//go:build !windows

// Package mobile runs the engine inside an Android app. Kotlin's VpnService owns the tunnel device and the system's network
// callbacks and hands them to Go through [Platform]; the supervisor and its gRPC service are the desktop's, listening on a socket in
// the app's private directory instead of a root service's. It is the only package built into the Android library (gomobile bind), so
// every exported type here is limited to what gomobile can carry: integers, strings, and interfaces and structs of those.
package mobile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"google.golang.org/grpc"

	core "github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/platform/ipc"
	"github.com/split-route/core/supervisor"
	"github.com/split-route/core/supervisor/api"
)

// Platform is what Android gives the engine. Kotlin implements it (in the VpnService).
type Platform interface {
	// OpenTun establishes the VPN with these options and returns the tunnel's file descriptor. The engine duplicates it, so
	// Kotlin keeps ownership of the one it returns.
	OpenTun(options *TunConfig) (int32, error)
	// Protect keeps a socket out of the VPN (VpnService.protect): the engine's own connections to its servers must not enter the
	// tunnel they carry.
	Protect(fd int32) error
	// StartNetworkMonitor starts reporting the default network (the one the phone reaches the internet by, outside the VPN) to l, and
	// calls it once with the current one.
	StartNetworkMonitor(l NetworkListener) error
	StopNetworkMonitor() error
	// Interfaces is the phone's network interfaces as a JSON array of [NetworkInterface].
	Interfaces() (string, error)
	// ConnectionOwner is the package name of the application behind a connection in the tunnel (protocol: 6 TCP, 17 UDP), empty when
	// the system doesn't say.
	ConnectionOwner(protocol int32, source string, sourcePort int32, destination string, destinationPort int32) (string, error)
	// WifiState is the Wi-Fi the phone is on, "<bssid>\n<ssid>", or "" when it is on none or the system doesn't say: it says only to an
	// application with the location permission, allowed all the time, and while location is on. Asked only while a rule names a Wi-Fi.
	WifiState() (string, error)
	// SDKVersion is Android's API level (Build.VERSION.SDK_INT).
	SDKVersion() int32
	// SetKillSwitch arms or releases the kill switch's hole: a tunnel that takes the given routes (comma-separated "address/prefix")
	// and drops every packet. Armed, Kotlin holds it whenever the real tunnel is not up and until the real one replaces it. An error
	// means it could not be armed. Releasing it also closes it.
	SetKillSwitch(on bool, inet4Routes, inet6Routes string) error
}

// NetworkListener is told which network is the default; Go implements it, Kotlin calls it.
type NetworkListener interface {
	// UpdateDefaultInterface: index -1 means no network.
	UpdateDefaultInterface(name string, index int32, expensive, constrained bool)
}

var (
	mu      sync.Mutex
	current *running
)

type running struct {
	cancel context.CancelFunc
	srv    *grpc.Server
	ln     net.Listener
	sock   string
	done   chan struct{}
}

// Start runs the engine and serves the control API on the unix socket socketPath, for this app's own user only. stateDir is where
// the engine keeps its files. version is what the status reports. It returns once the socket is listening.
func Start(stateDir, socketPath, version string, platform Platform) error {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return errors.New("the engine is already running")
	}
	if platform == nil {
		return errors.New("mobile: a platform is required")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	p := newPlatform(platform)
	sup, err := supervisor.New(supervisor.Config{
		Version:    version,
		WorkDir:    filepath.Join(stateDir, "engine"),
		KillSwitch: newKillSwitch(platform),
		Network:    p,
		NewEngine: func(c config.Config) (supervisor.Engine, error) {
			return core.New(withDefaultStack(c, platform.SDKVersion()), core.WithPlatform(p))
		},
	})
	if err != nil {
		return err
	}
	ln, err := listen(socketPath)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	// Only this app's own user: the socket sits in the app's private directory already, and the kernel says who is on the other end.
	uid := uint32(os.Getuid())
	srv := grpc.NewServer(append(api.ServerOptions(), grpc.Creds(ipc.Credentials(func(peer ipc.Peer) bool { return peer.UID == uid })))...)
	api.Register(srv, backend{sup})
	// Serve returns when Stop closes it; the app sees a socket that fails as its calls failing, so there is nothing to report here.
	go func() { _ = srv.Serve(ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, srv: srv, ln: ln, sock: socketPath, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		_ = sup.Run(ctx)
	}()
	current = r
	return nil
}

// localNetworkSDK is Android 17, which keeps applications without a permission off local networks, the tunnel's own subnet included.
const localNetworkSDK = 37

// withDefaultStack picks gVisor for a tunnel that names no stack where the system stack can't work: that one hands TCP to a socket of
// this app on the tunnel's address, which Android 17 blocks, so every TCP connection would hang.
func withDefaultStack(c config.Config, sdk int32) config.Config {
	if sdk >= localNetworkSDK && c.Inbound.Mode != "proxy" && c.Inbound.Stack == "" {
		c.Inbound.Stack = "gvisor"
	}
	return c
}

// Stop brings the tunnels down and closes the socket.
func Stop() {
	mu.Lock()
	r := current
	current = nil
	mu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
	r.srv.Stop()
	r.ln.Close()
	_ = os.Remove(r.sock)
}

// Running reports whether Start has been called and not Stop.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil
}

// listen opens the socket with mode 0600 in a directory only this user can enter.
func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(path) // a stale socket from a run that was killed
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// backend is the supervisor plus what a desktop service adds: there is no service to restart and no old install to export.
type backend struct{ *supervisor.Supervisor }

func (backend) Restart() error {
	return errors.New("the engine runs inside the app: there is no service to restart")
}
