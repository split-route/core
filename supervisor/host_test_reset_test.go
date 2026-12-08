package supervisor

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestIsReset(t *testing.T) {
	for err, want := range map[error]bool{
		errors.New("read tcp 192.168.1.101:52784->162.159.129.53:443: read: connection reset by peer"): true,
		fmt.Errorf("wrapped: %w", io.EOF):          true,
		errors.New("remote error: unexpected EOF"): true,
		errors.New("context deadline exceeded"):    false,
		errors.New("connection refused"):           false,
		errors.New("tls: bad certificate"):         false,
	} {
		if got := isReset(err); got != want {
			t.Errorf("isReset(%q) = %v, want %v", err, got, want)
		}
	}
}
