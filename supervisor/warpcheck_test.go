package supervisor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/split-route/core/config"
)

func TestWarpIsCalledDownOnlyWhenItIsToBlame(t *testing.T) {
	now, w := time.Now(), &config.Warp{}
	var err error
	blame := true
	redials, online := 0, true
	c := &warpCheck{online: func() bool { return online }, reconnect: func() { redials++ }, now: func() time.Time { return now }, current: func() *config.Warp { return w }, try: func(context.Context) error { return err }, blame: func(context.Context) bool { return blame }}
	step := func(wait time.Duration, want string) {
		t.Helper()
		now = now.Add(wait)
		c.tick(context.Background())
		if st := c.status(w); st.State != want {
			t.Fatalf("%+v, want %s", st, want)
		}
	}
	if st := c.status(w); st.State != warpConnecting {
		t.Fatal(st)
	}
	step(0, warpUp)
	err = errors.New("tls: unknown certificate")
	step(warpCheckUp-time.Second, warpUp) // not asked yet
	step(time.Second, warpUp)             // once is not enough
	step(warpCheckAgain, warpDown)
	if c.status(w).Error == "" {
		t.Error("no reason")
	}
	blame = false
	step(warpCheckDown, warpUnknown)
	if e := c.status(w).Error; e != reasonNoAnswer || redials == 0 {
		t.Errorf("reason %q, %d redials", e, redials)
	}
	online, redials = false, 0
	step(warpCheckDown, warpUnknown)
	if e := c.status(w).Error; e != reasonNoInternet || redials != 0 {
		t.Errorf("reason %q, %d redials with no internet", e, redials)
	}
	online = true
	step(warpCheckAgain, warpUnknown)
	if redials != 1 {
		t.Error("not redialed when the internet came back")
	}
	err, blame = nil, true
	step(warpCheckDown, warpUp)
	if w = (&config.Warp{}); c.status(w).State != warpUp {
		t.Error("the same WARP, applied again, was forgotten")
	}
	w, err = &config.Warp{After: true}, errors.New("x")
	if st := c.status(w); st.State != warpConnecting {
		t.Error("what was found of another WARP stands for this one", st)
	}
	step(0, warpConnecting)
	step(warpCheckAgain, warpDown)
	if c.status(nil) != nil {
		t.Error("a status without WARP")
	}
}
