package killswitch

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type pfCalls struct {
	calls []string
	fail  string // a call containing this fails
}

func (p *pfCalls) run(args []string, _ string) (string, error) {
	c := strings.Join(args, " ")
	p.calls = append(p.calls, c)
	if p.fail != "" && strings.Contains(c, p.fail) {
		return "boom", errors.New("exit 1")
	}
	if c == "-E" {
		return "pf enabled\nToken : 4242\n", nil
	}
	return "", nil
}

func newTest(t *testing.T) (*PF, *pfCalls) {
	t.Helper()
	k := NewPF(t.TempDir(), testAnchor)
	p := &pfCalls{}
	k.run = p.run
	return k, p
}

const testAnchor = "com.apple/250.test"

const loadRules = "-E|-a " + testAnchor + " -f -"

// The networks the tun leaves out pass, each as a rule of its own before the block, and nothing else changes.
func TestRulesLetTheExcludedNetworksPass(t *testing.T) {
	r := rules(false, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}, nil)
	want := strings.TrimSuffix(rules(false, nil, nil), "block drop out quick all\n") +
		"pass out quick inet from any to 203.0.113.0/24\npass out quick inet6 from any to 2001:db8::/32\nblock drop out quick all\n"
	if r != want {
		t.Errorf("got:\n%s\nwant:\n%s", r, want)
	}
}

// What leaves from an address in another VPN passes, only from that one address, and before the block.
func TestRulesLetAnotherVPNPass(t *testing.T) {
	want := strings.TrimSuffix(rules(false, nil, nil), "block drop out quick all\n") + "pass out quick inet from 100.92.0.7 to any no state\nblock drop out quick all\n"
	if r := rules(false, nil, []netip.Addr{netip.MustParseAddr("100.92.0.7")}); r != want {
		t.Errorf("got:\n%s\nwant:\n%s", r, want)
	}
}

// The address this machine has on its network would let everything out: it never gets a rule, and the switch arms all the same.
func TestArmNeverLetsTheNetworksOwnAddressPass(t *testing.T) {
	old := onNetwork
	t.Cleanup(func() { onNetwork = old })
	onNetwork = func(a netip.Addr) bool { return a.String() == "192.168.1.45" }
	k := NewPF(t.TempDir(), testAnchor)
	var loaded string
	k.run = func(_ []string, stdin string) (string, error) {
		if stdin != "" {
			loaded = stdin
		}
		return "", nil
	}
	if err := k.Set(true, false, nil, []netip.Addr{netip.MustParseAddr("192.168.1.45"), netip.MustParseAddr("100.92.0.7")}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(loaded, "192.168.1.45") || !strings.Contains(loaded, "from 100.92.0.7 to any") {
		t.Errorf("rules:\n%s", loaded)
	}
}

// The real check, against this machine: every address of an interface that is not point to point counts, and one nobody has does not.
func TestOnNetwork(t *testing.T) {
	if !onNetwork(netip.MustParseAddr("127.0.0.1")) || onNetwork(netip.MustParseAddr("192.0.2.1")) {
		t.Error("the loopback's address is on an interface that is no VPN, and 192.0.2.1 on none")
	}
}

func TestRules(t *testing.T) {
	for _, lan := range []bool{false, true} {
		r := rules(lan, nil, nil)
		if !strings.HasSuffix(r, "block drop out quick all\n") {
			t.Errorf("lan=%v: the block rule must be last:\n%s", lan, r)
		}
		if got := strings.Contains(r, "192.168.0.0/16"); got != lan {
			t.Errorf("lan=%v: LAN rule present = %v", lan, got)
		}
		for _, want := range []string{"pass quick on lo0 all no state\n", "pass out quick inet from 172.19.0.0/30 to any no state\n", "user 0"} {
			if !strings.Contains(r, want) {
				t.Errorf("lan=%v: missing %q", lan, want)
			}
		}
		// Apple's pf never matches `on utun` against utunN: that rule dropped all tun traffic.
		if strings.Contains(r, "on utun") {
			t.Errorf("lan=%v: interface-group match on utun:\n%s", lan, r)
		}
	}
}

func TestArmThenDisarm(t *testing.T) {
	k, p := newTest(t)
	if err := k.Set(true, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.calls, "|"); got != loadRules {
		t.Fatalf("arm calls = %s", got)
	}
	if b, _ := os.ReadFile(k.marker); string(b) != "nolan\n" {
		t.Fatalf("marker = %q", b)
	}
	if armed, _ := k.Status(); !armed {
		t.Fatal("not armed")
	}
	p.calls = nil
	if err := k.Set(false, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.calls, "|"); got != "-a "+testAnchor+" -F all|-X 4242" {
		t.Fatalf("disarm calls = %s", got)
	}
	if _, err := os.Stat(k.marker); !os.IsNotExist(err) {
		t.Fatalf("marker left behind: %v", err)
	}
}

// The marker stays when the flush failed: the rules may still be loaded, so a reboot must restore them.
func TestMarkerSurvivesAFailedFlush(t *testing.T) {
	k, p := newTest(t)
	if err := k.Set(true, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	p.fail = "-F all"
	if err := k.Set(false, false, nil, nil); err == nil {
		t.Fatal("a failed flush was reported as done")
	}
	if b, _ := os.ReadFile(k.marker); string(b) != "lan\n" {
		t.Fatalf("marker = %q", b)
	}
}

func TestRestoreFromTheMarkerAfterReboot(t *testing.T) {
	for _, tc := range []struct{ name, marker, want string }{
		{"none", "", ""},
		{"lan", "lan\n", loadRules},
		{"nolan", "nolan\n", loadRules},
		{"garbage blocks with no LAN", "???", loadRules},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, p := newTest(t)
			if tc.marker != "" {
				if err := os.WriteFile(k.marker, []byte(tc.marker), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			k.Restore()
			if got := strings.Join(p.calls, "|"); got != tc.want {
				t.Fatalf("calls = %q, want %q", got, tc.want)
			}
			if armed, _ := k.Status(); armed != (tc.want != "") {
				t.Fatalf("armed = %v", armed)
			}
		})
	}
	// An unreadable marker blocks the LAN too.
	k, p := newTest(t)
	_ = os.WriteFile(k.marker, []byte("???"), 0o600)
	k.Restore()
	if len(p.calls) != 2 {
		t.Fatalf("calls = %v", p.calls)
	}
}

func TestArmRefusesWithoutAMarker(t *testing.T) {
	k, p := newTest(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k.marker = filepath.Join(blocker, markerName) // the directory is a file: the write fails
	if err := k.Set(true, false, nil, nil); err == nil {
		t.Fatal("armed without a marker")
	}
	if len(p.calls) != 0 {
		t.Fatalf("pfctl ran: %v", p.calls)
	}
}

func TestRefusesToStartUnprotected(t *testing.T) {
	k, p := newTest(t)
	p.fail = "-f -"
	if err := k.Set(true, false, nil, nil); err == nil {
		t.Fatal("armed without the rules")
	}
	if armed, msg := k.Status(); armed || msg == "" {
		t.Fatalf("armed=%v err=%q", armed, msg)
	}
}

func TestRearmsEveryTimeAndOffFlushesOnlyWhenUnknown(t *testing.T) {
	k, p := newTest(t)
	_ = k.Set(true, false, nil, nil)
	_ = k.Set(true, false, nil, nil)
	all := strings.Join(p.calls, "|")
	if n := strings.Count(all, "-f -"); n != 2 {
		t.Fatalf("rules loaded %d times, want 2 (undoes an outside flush)", n)
	}
	if n := strings.Count(all, "-E"); n != 1 {
		t.Fatalf("pf enabled %d times, want 1", n)
	}
	// A fresh service doesn't know what the last run left: the first "off" flushes once, then it stays quiet.
	k2, q := newTest(t)
	_ = k2.Set(false, false, nil, nil)
	_ = k2.Set(false, false, nil, nil)
	if len(q.calls) != 1 || !strings.Contains(q.calls[0], "-F all") {
		t.Fatalf("off calls = %v", q.calls)
	}
}

func TestUnsupportedRefusesToArm(t *testing.T) {
	var u unsupported
	if u.Set(true, false, nil, nil) == nil {
		t.Error("armed on a system with no kill switch")
	}
	if u.Set(false, false, nil, nil) != nil {
		t.Error("off must always work")
	}
}

// The replacement of the service blocks only what the VPN carried, never touches the kill switch's own rules, and the new service knows
// the block for what it is.
func TestHoldForUpdate(t *testing.T) {
	up := false
	was := tunUp
	tunUp = func() bool { return up }
	t.Cleanup(func() { tunUp = was })

	k, p := newTest(t)
	if _, err := k.HoldForUpdate(); err != nil || len(p.calls) != 0 {
		t.Fatalf("the VPN is off: calls = %v, err = %v", p.calls, err)
	}
	up = true
	lift, err := k.HoldForUpdate()
	if err != nil || strings.Join(p.calls, "|") != loadRules {
		t.Fatalf("calls = %v, err = %v", p.calls, err)
	}
	next, np := newTest(t)
	next.marker = k.marker
	if !next.Restore() || strings.Join(np.calls, "|") != loadRules {
		t.Fatalf("the new service did not take the block over: %v", np.calls)
	}
	if err := lift(); err != nil {
		t.Fatal(err)
	}
	if armed, _ := k.Status(); armed {
		t.Fatal("still armed after the lift")
	}
	if next.Restore() {
		t.Fatal("the marker outlived the lift")
	}

	// The kill switch's own rules stay the kill switch's, also through the lift.
	k, p = newTest(t)
	_ = os.WriteFile(k.marker, []byte("nolan\n"), 0o600)
	lift, err = k.HoldForUpdate()
	if err != nil || lift() != nil || len(p.calls) != 0 {
		t.Fatalf("calls = %v, err = %v", p.calls, err)
	}
	if k.Restore() {
		t.Fatal("the kill switch was taken for an update")
	}

	// Rules that can not be loaded are taken back: nothing would lift them.
	k, p = newTest(t)
	p.fail = "-f -"
	if _, err := k.HoldForUpdate(); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(k.marker); err == nil {
		t.Fatal("a marker was left")
	}
}
