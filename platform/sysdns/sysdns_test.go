package sysdns

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestSetClearRestore(t *testing.T) {
	var got []string
	fail := false
	d := NewWithRunner(func(in string) (string, error) {
		got = append(got, in)
		if fail {
			return "boom", errors.New("exit 1")
		}
		return "", nil
	})
	a := netip.MustParseAddr("172.19.0.2")
	if err := d.Set(a); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got[0], "d.add ServerAddresses * 172.19.0.2\n") || !strings.HasSuffix(got[0], "set State:/Network/Service/splitroute/DNS\n") {
		t.Fatalf("set input: %q", got[0])
	}
	if err := d.Set(a); err != nil || len(got) != 1 {
		t.Fatalf("the same address again must write nothing: %v %d", err, len(got))
	}
	if cur, ok := d.Installed(); !ok || cur != a {
		t.Fatal("not installed")
	}
	d.Clear()
	if got[len(got)-1] != removeCommands {
		t.Fatalf("clear input: %q", got[len(got)-1])
	}
	if _, ok := d.Installed(); ok {
		t.Fatal("still installed after clear")
	}
	// Restore removes a leftover this process never made.
	n := len(got)
	d.Restore()
	if len(got) != n+1 || got[n] != removeCommands {
		t.Fatalf("restore must remove the entry: %q", got[n:])
	}
	// A failed write is an error and leaves nothing recorded as installed.
	fail = true
	if err := d.Set(a); err == nil {
		t.Fatal("a failed scutil must fail Set")
	}
	if _, ok := d.Installed(); ok {
		t.Fatal("recorded as installed after a failed write")
	}
	if err := d.Set(netip.Addr{}); err == nil {
		t.Fatal("an invalid address must be refused")
	}
}

func TestSetCommandsHaveNoStrayLines(t *testing.T) {
	for _, l := range strings.Split(strings.TrimSpace(setCommands(netip.MustParseAddr("172.19.0.2"))), "\n") {
		if !strings.HasPrefix(l, "d.") && !strings.HasPrefix(l, "set State:/Network/Service/"+Service+"/") {
			t.Fatalf("unexpected scutil line %q", l)
		}
	}
}
