//go:build darwin || linux

package main

import (
	"context"
	"log"
	"path/filepath"
	"time"

	core "github.com/split-route/core"
	"github.com/split-route/core/config"
	"github.com/split-route/core/platform/killswitch"
	"github.com/split-route/core/platform/legacy"
	"github.com/split-route/core/platform/netbind"
	"github.com/split-route/core/platform/sysdns"
	"github.com/split-route/core/supervisor"
	"github.com/split-route/core/supervisor/api"
)

// app is the supervisor plus what only a root service has: the restart that lets the service manager start an updated
// binary, and the export of the old root-only files. Embedding the supervisor makes it an api.Backend.
type app struct {
	*supervisor.Supervisor
	old     *legacy.Install
	restart chan struct{} // exit, so the service manager starts the updated binary
}

// newApp builds the service. A nil factory runs the real engine.
func newApp(stateDir string, f func(config.Config) (supervisor.Engine, error)) (*app, error) {
	a := &app{old: &legacy.Install{StateDir: stateDir}, restart: make(chan struct{}, 1)}
	core.SystemResolvers = sysdns.Servers // the engine's "system" resolver asks the physical interface's servers itself
	s, err := supervisor.New(supervisor.Config{
		Version:    version,
		WorkDir:    filepath.Join(stateDir, "engine"),
		KillSwitch: killswitch.New(stateDir, killswitch.Anchor(name)),
		Network:    netbind.Network{},
		SystemDNS:  sysdns.New(),
		NewEngine:  f,
		Cleanup:    a.old.Cleanup,
	})
	if err != nil {
		return nil, err
	}
	a.Supervisor = s
	return a, nil
}

// Restart asks the loop to stop the tunnels and exit. The exit waits a moment so the reply goes out first.
func (a *app) Restart() error {
	time.AfterFunc(300*time.Millisecond, func() {
		select {
		case a.restart <- struct{}{}:
		default:
		}
	})
	return nil
}

func (a *app) LegacyExport() (api.LegacyState, error) { return a.old.Export() }

// run keeps the service up until ctx ends or a restart is asked for.
func (a *app) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-a.restart:
			log.Print("restarting to run the updated binary")
			cancel()
		case <-ctx.Done():
		}
	}()
	return a.Supervisor.Run(ctx)
}
