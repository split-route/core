//go:build darwin || linux

package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchdogActsOnlyOnAServiceThatStoppedAnswering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	hang := make(chan struct{})
	defer close(hang)
	stuck := make(chan int32, 1)
	go watchdog(ctx, time.Millisecond, 200*time.Millisecond, func() {
		if calls.Add(1) == 4 {
			<-hang
		}
	}, func() { stuck <- calls.Load() })
	select {
	case n := <-stuck:
		if n != 4 {
			t.Errorf("acted after %d calls", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a hang went unnoticed")
	}
}
