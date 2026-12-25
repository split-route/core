//go:build darwin || linux

package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	aliveEvery = 5 * time.Second
	// aliveWithin is well over the slowest start or stop of an engine, during which the service legitimately answers nothing.
	aliveWithin = 25 * time.Second
)

// watchdog calls alive every so often until ctx ends, and stuck when a call has not returned within limit: the service then answers
// nobody, and only a new process helps.
func watchdog(ctx context.Context, every, limit time.Duration, alive, stuck func()) {
	for {
		done := make(chan struct{})
		go func() { alive(); close(done) }()
		late := time.NewTimer(limit)
		select {
		case <-done:
			late.Stop()
		case <-ctx.Done():
			late.Stop()
			return
		case <-late.C:
			stuck()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// exitStuck keeps where every goroutine waits (code positions, no traffic or settings) in stuck.txt, for root alone, and ends the process: the
// service manager starts a new one and the app sends it the settings. The kill switch's rules outlive the process, as in a crash.
func exitStuck(stateDir string) {
	b := make([]byte, 4<<20)
	b = b[:runtime.Stack(b, true)]
	path := filepath.Join(stateDir, "stuck.txt")
	log.Printf("the service stopped answering: restarting it; where it was stuck is in %s", path)
	if err := os.WriteFile(path, append([]byte(time.Now().Format(time.RFC3339)+" "+version+"\n\n"), b...), 0o600); err != nil {
		log.Printf("%v", err)
	}
	os.Exit(1)
}
