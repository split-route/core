//go:build darwin

package netbind

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPingLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d, err := pingOnce(ctx, netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatalf("ping 127.0.0.1: %v", err)
	}
	if d <= 0 || d > time.Second {
		t.Errorf("took %v", d)
	}
}

func TestPhysicalInterfaceIsFoundOrSaysWhy(t *testing.T) {
	idx, err := physicalInterface()
	if err != nil {
		t.Skipf("no default route here: %v", err) // an offline machine
	}
	if ifi, err := net.InterfaceByIndex(idx); err != nil || ifi.Flags&net.FlagLoopback != 0 {
		t.Errorf("index %d: %v %v", idx, ifi, err)
	}
}
