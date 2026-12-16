package api

import (
	"context"
	"errors"
	"io"
	"testing"

	"google.golang.org/grpc/codes"

	pb "github.com/split-route/core/supervisor/api/pb/splitroute/v1"
)

type watcher struct {
	fake
	ch chan Event
}

func (w *watcher) Subscribe() (<-chan Event, func()) { return w.ch, func() {} }
func (w *watcher) TestStream(ctx context.Context, ids []string, _ TestOptions, emit func(string, TestResult)) {
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		emit(id, TestResult{MS: len(id)})
	}
}

func TestWatchSendsTheStatusFirstThenEvents(t *testing.T) {
	w := &watcher{ch: make(chan Event, 4)}
	sup, _ := dial(t, w)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := sup.Watch(ctx, &pb.WatchRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := st.Recv()
	if err != nil || e.GetStatus().GetBootId() != "b1" {
		t.Fatalf("first event %v %v", e, err)
	}
	w.ch <- Event{Speed: &SpeedSample{T: 5, Down: 7, Up: 9}}
	if e, err = st.Recv(); err != nil || e.GetSpeed().GetDown() != 7 {
		t.Fatalf("speed %v %v", e, err)
	}
	close(w.ch) // the subscriber fell behind
	if _, err = st.Recv(); code(err) != codes.Aborted {
		t.Fatalf("want Aborted, got %v", err)
	}
}

func TestWatchIsUnimplementedWithoutAWatcher(t *testing.T) {
	sup, _ := dial(t, &fake{})
	st, err := sup.Watch(context.Background(), &pb.WatchRequest{})
	if err == nil {
		_, err = st.Recv()
	}
	if code(err) != codes.Unimplemented {
		t.Fatalf("got %v", err)
	}
}

func TestTestStreamSendsOneEventPerServerAndEnds(t *testing.T) {
	sup, _ := dial(t, &watcher{ch: make(chan Event)})
	st, err := sup.TestStream(context.Background(), &pb.TestStreamRequest{Ids: []string{"a", "bb"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int32{}
	for {
		e, err := st.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[e.GetId()] = e.GetResult().GetMs()
	}
	if len(got) != 2 || got["a"] != 1 || got["bb"] != 2 {
		t.Fatalf("got %v", got)
	}
	// An address that isn't https is refused like Test refuses it.
	st, err = sup.TestStream(context.Background(), &pb.TestStreamRequest{Ids: []string{"a"}, Url: "ftp://x"})
	if err == nil {
		_, err = st.Recv()
	}
	if code(err) != codes.InvalidArgument {
		t.Fatalf("got %v", err)
	}
}
