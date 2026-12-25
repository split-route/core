package supervisor

import (
	"testing"
	"time"
)

// Second tries are spread: 1 to 2 seconds from the start of a quick failure, up to 1 after a timeout, and not all the same.
func TestRetryWaitIsSpread(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 200 {
		w := retryWait(100 * time.Millisecond)
		if w < testRetryGap-100*time.Millisecond || w >= testRetryGap+testRetryJitter-100*time.Millisecond {
			t.Fatalf("quick failure waits %v", w)
		}
		seen[w.Truncate(100*time.Millisecond)] = true
		if w := retryWait(10 * time.Second); w < 0 || w >= testRetryJitter {
			t.Fatalf("after a timeout waits %v", w)
		}
	}
	if len(seen) < 5 {
		t.Errorf("waits are not spread: %d distinct", len(seen))
	}
}

func TestTheSecondTryIsShorter(t *testing.T) {
	for first, want := range map[time.Duration]time.Duration{
		time.Second: time.Second, 5 * time.Second: 3 * time.Second, 10 * time.Second: 5 * time.Second,
	} {
		if got := retryTimeout(first); got != want {
			t.Errorf("after a %v try: %v, want %v", first, got, want)
		}
	}
}
