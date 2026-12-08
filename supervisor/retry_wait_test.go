package supervisor

import (
	"testing"
	"time"
)

// Second tries are spread: 3 to 6 seconds from the start of a quick failure, up to 3 after a timeout, and not all the same.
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
