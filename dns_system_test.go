package core

import (
	"net/netip"
	"testing"
)

// The system resolver never asks the tun's own address (it would loop into the engine), loopback, or the same server twice, and
// asks at most four.
func TestAskableSystemServers(t *testing.T) {
	var in []netip.Addr
	for _, s := range []string{"172.19.0.2", "127.0.0.1", "0.0.0.0", "10.104.8.8", "10.104.8.8", "8.8.4.4", "224.0.0.1", "::ffff:1.1.1.1", "9.9.9.9", "8.8.8.8"} {
		in = append(in, netip.MustParseAddr(s))
	}
	want := []string{"10.104.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"}
	got := askable(in)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}
