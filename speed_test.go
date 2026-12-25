package core

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// drip gives size bytes every pause until left runs out, then err; stop makes a waiting read fail, as closing a connection does.
type drip struct {
	size, left int
	pause      time.Duration
	err        error
	stopped    chan struct{}
}

func (d *drip) Read(p []byte) (int, error) {
	if d.left == 0 {
		return 0, d.err
	}
	select {
	case <-d.stopped:
		return 0, errors.New("canceled")
	case <-time.After(d.pause):
	}
	n := min(len(p), d.size, d.left)
	d.left -= n
	return n, nil
}

func TestMeasure(t *testing.T) {
	// 10 kB every 10 ms is 8 Mbit/s at most; the time runs out long before the data does, and that is a measurement.
	d := &drip{size: 10_000, left: 1 << 30, pause: 10 * time.Millisecond, stopped: make(chan struct{})}
	began := time.Now()
	kbps, err := measure(d, 300*time.Millisecond, func() { close(d.stopped) })
	if err != nil || kbps < 1000 || kbps > 8800 {
		t.Errorf("got %d kbit/s, %v", kbps, err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("ran for %s", took)
	}
	cut := &drip{size: 10_000, left: 50_000, err: io.ErrUnexpectedEOF, stopped: make(chan struct{})}
	if _, err := measure(cut, time.Minute, func() {}); err == nil {
		t.Error("a download cut in the middle is not a measurement")
	}
	if _, err := measure(bytes.NewReader([]byte("blocked")), time.Minute, func() {}); err == nil {
		t.Error("a block page is not a measurement")
	}
}
