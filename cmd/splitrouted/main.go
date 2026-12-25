//go:build darwin || linux

// Command splitrouted is the Split Route desktop service: it runs as root (the tun needs it), runs one sing-box instance for
// what the app asks (the app owns the settings; this keeps none), and answers the app over gRPC on a local socket whose peer
// the kernel authenticates. It is the only place that wires the supervisor to the platform packages.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/split-route/core/platform/ipc"
	"github.com/split-route/core/platform/killswitch"
	"github.com/split-route/core/platform/service"
	"github.com/split-route/core/platform/sysdns"
	"github.com/split-route/core/supervisor/api"
	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

// version is set at build time (-X main.version=...).
var version = "dev"

// name is this service's identity on the machine: its socket, state directory and pf anchor. It differs from the Swift app's
// service ("splitroute") on purpose, so both can be installed while the new app is built; the release that replaces the old
// service changes it back, once.
const name = "splitroute-next"

const defaultState = "/var/db/" + name

const usage = `splitrouted is the Split Route service ("splitroute-next": side by side with the old one). The app starts it (launchd or systemd: "splitrouted watch").

usage:
  splitrouted watch           run the service (root)
  splitrouted install         install this binary as the system service and start it (root)
  splitrouted uninstall       stop and remove the system service, and its kill switch rules (root)
  splitrouted killswitch off  remove the kill switch's firewall rules (root)
  splitrouted dns off         remove the system DNS entry the service installs while the VPN is on (root)
  splitrouted version
`

// lock keeps two services from running at once.
func lock(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another splitroute service is already running")
	}
	return f, nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(version)
	case "watch", "daemon":
		if os.Geteuid() != 0 {
			log.Fatal("splitrouted: the service needs root (it creates the tunnel device)")
		}
		if err := serve(defaultState); err != nil {
			log.Fatalf("splitrouted: %v", err)
		}
	case "install", "uninstall":
		if os.Geteuid() != 0 {
			log.Fatalf("splitrouted: %s needs root", os.Args[1])
		}
		if err := manage(os.Args[1]); err != nil {
			log.Fatalf("splitrouted: %v", err)
		}
	case "killswitch":
		if len(os.Args) != 3 || os.Args[2] != "off" || os.Geteuid() != 0 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		if err := killswitch.Off(defaultState, killswitch.Anchor(name)); err != nil {
			log.Fatalf("splitrouted: %v", err)
		}
		fmt.Println("kill switch rules removed; turn it off in the app too, or the next change puts them back")
	case "dns":
		if len(os.Args) != 3 || os.Args[2] != "off" || os.Geteuid() != 0 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		if err := sysdns.Off(); err != nil {
			log.Fatalf("splitrouted: %v", err)
		}
		fmt.Println("system DNS entry removed")
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func serve(stateDir string) error {
	l, err := lock(stateDir)
	if err != nil {
		return err
	}
	defer l.Close()
	a, err := newApp(stateDir, nil)
	if err != nil {
		return err
	}
	ln, err := ipc.Listen(runtime.GOOS, name)
	if err != nil {
		return fmt.Errorf("control socket: %w", err) // without it nothing can drive the service
	}
	srv := grpc.NewServer(append(api.ServerOptions(), grpc.Creds(ipc.Credentials(ipc.RootOrConsoleUser())))...)
	api.Register(srv, a)
	go func() {
		// Stop (below, when the service ends) makes Serve return nil; anything else is the socket failing under it.
		if err := srv.Serve(ln); err != nil {
			log.Printf("control socket: %v", err)
		}
	}()
	defer srv.Stop()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go keepLogSmall(ctx, logPath)
	go watchdog(ctx, aliveEvery, aliveWithin, func() { a.Status() }, func() { exitStuck(stateDir) })
	return a.run(ctx)
}

// install puts this binary in as the service. Traffic that would leave outside the tunnel is blocked from before the old one stops until
// the new one has the VPN back up, if this service carries it now; a new one that does not come up must not leave the machine blocked.
func install(self string) error {
	lift := func() error { return nil }
	sock := ipc.SockPath(runtime.GOOS, name)
	if runtime.GOOS == "darwin" && connected(sock) {
		var err error
		if lift, err = killswitch.NewPF(defaultState, killswitch.Anchor(name)).HoldForUpdate(); err != nil {
			log.Printf("blocking traffic during the update: %v (it goes ahead without)", err)
		}
	}
	err := service.Install(service.Spec{Name: name, Binary: self})
	if err == nil {
		err = answers(sock, 20*time.Second)
	}
	if err != nil {
		if e := lift(); e != nil {
			log.Printf("kill switch rules: %v", e)
		}
	}
	return err
}

// connected is whether the service at the socket runs the VPN. Asked of it, not told by the tun alone: another sing-box app's has the
// same address.
func connected(path string) bool {
	cc, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return false
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := pb.NewSupervisorClient(cc).Status(ctx, &pb.StatusRequest{})
	return err == nil && s.GetRunning()
}

// answers waits until something listens on the socket.
func answers(path string, limit time.Duration) error {
	for end := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.Dial("unix", path)
		if err == nil {
			return c.Close()
		}
		if time.Now().After(end) {
			return fmt.Errorf("the new service does not answer: %w", err)
		}
	}
}

// manage installs or removes the system service.
func manage(what string) error {
	if what == "install" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		return install(self)
	}
	// The firewall rules outlive the service by design: removing the service without removing them would leave the network
	// blocked with nobody to lift it.
	if err := killswitch.Off(defaultState, killswitch.Anchor(name)); err != nil {
		log.Printf("kill switch rules: %v", err)
	}
	return service.Uninstall(name)
}
