//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor"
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

func TestLegacyExportOfAnEmptyState(t *testing.T) {
	l, err := testApp(t).LegacyExport()
	if err != nil || l.Tunnels == nil || l.Subscriptions == nil || len(l.Tunnels)+len(l.Subscriptions) != 0 {
		t.Fatalf("%+v, %v", l, err)
	}
}
