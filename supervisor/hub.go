package supervisor

import (
	"context"
	"reflect"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The hub is what Watch (API rev 34) reads: the events for every app connected. Nothing here is a log to replay: a subscriber
// that misses events is closed, subscribes again, and is sent the whole status. Events only say "it changed"; Status is the truth.

const (
	hubBuffer = 64 // events a subscriber may be behind before it is closed
	hubTick   = time.Second
)

type hub struct {
	mu   sync.Mutex
	subs map[chan api.Event]struct{}
}

func newHub() *hub { return &hub{subs: map[chan api.Event]struct{}{}} }

func (h *hub) subscribe() (<-chan api.Event, func()) {
	ch := make(chan api.Event, hubBuffer)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() { h.drop(ch) }
}

// drop closes ch once. Sending and closing both happen under mu, so a send never meets a closed channel.
func (h *hub) drop(ch chan api.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// publish never blocks: a subscriber whose buffer is full is closed (it resubscribes and reads the status afresh).
func (h *hub) publish(e api.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Subscribe is api.Watcher.
func (a *Supervisor) Subscribe() (<-chan api.Event, func()) { return a.hub.subscribe() }

// watch turns the supervisor's state into events while anyone listens: the status when it differs from the one last sent, and each
// new speed sample. With no subscriber it does nothing at all.
func (a *Supervisor) watch(ctx context.Context) {
	tick := time.NewTicker(hubTick)
	defer tick.Stop()
	var last *api.Status
	lastSpeed := time.Now().UnixMilli()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if a.hub.count() == 0 {
				last, lastSpeed = nil, now.UnixMilli()
				continue
			}
			if st := a.Status(); last == nil || !reflect.DeepEqual(*last, st) {
				last = &st
				a.hub.publish(api.Event{Status: &st})
			}
			for _, s := range a.Speeds(lastSpeed) {
				s := s
				lastSpeed = max(lastSpeed, s.T)
				a.hub.publish(api.Event{Speed: &s})
			}
		}
	}
}
