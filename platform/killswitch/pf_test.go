package killswitch

import (
	"errors"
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

func TestRules(t *testing.T) {
	for _, lan := range []bool{false, true} {
		r := rules(lan)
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
	if err := k.Set(true, false); err != nil {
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
	if err := k.Set(false, false); err != nil {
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
	if err := k.Set(true, true); err != nil {
		t.Fatal(err)
	}
	p.fail = "-F all"
	if err := k.Set(false, false); err == nil {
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
	if err := k.Set(true, false); err == nil {
		t.Fatal("armed without a marker")
	}
	if len(p.calls) != 0 {
		t.Fatalf("pfctl ran: %v", p.calls)
	}
}

func TestRefusesToStartUnprotected(t *testing.T) {
	k, p := newTest(t)
	p.fail = "-f -"
	if err := k.Set(true, false); err == nil {
		t.Fatal("armed without the rules")
	}
	if armed, msg := k.Status(); armed || msg == "" {
		t.Fatalf("armed=%v err=%q", armed, msg)
	}
}

func TestRearmsEveryTimeAndOffFlushesOnlyWhenUnknown(t *testing.T) {
	k, p := newTest(t)
	_ = k.Set(true, false)
	_ = k.Set(true, false)
	all := strings.Join(p.calls, "|")
	if n := strings.Count(all, "-f -"); n != 2 {
		t.Fatalf("rules loaded %d times, want 2 (undoes an outside flush)", n)
	}
	if n := strings.Count(all, "-E"); n != 1 {
		t.Fatalf("pf enabled %d times, want 1", n)
	}
	// A fresh service doesn't know what the last run left: the first "off" flushes once, then it stays quiet.
	k2, q := newTest(t)
	_ = k2.Set(false, false)
	_ = k2.Set(false, false)
	if len(q.calls) != 1 || !strings.Contains(q.calls[0], "-F all") {
		t.Fatalf("off calls = %v", q.calls)
	}
}

func TestUnsupportedRefusesToArm(t *testing.T) {
	var u unsupported
	if u.Set(true, false) == nil {
		t.Error("armed on a system with no kill switch")
	}
	if u.Set(false, false) != nil {
		t.Error("off must always work")
	}
}
