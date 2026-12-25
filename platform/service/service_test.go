package service

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRenderRefusesWhatCouldBreakOutOfTheFile(t *testing.T) {
	for _, s := range []Spec{
		{Name: "Splitroute", Binary: "/x"}, // capitals
		{Name: "a/b", Binary: "/x"},        // path
		{Name: "", Binary: "/x"},
		{Name: "ok", Binary: "relative/path"},       // not absolute
		{Name: "ok", Binary: "/x\n<key>evil</key>"}, // a newline
	} {
		if _, err := Render("darwin", s); err == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
	if _, err := Render("windows", Spec{Name: "ok", Binary: `C:\x`}); err == nil {
		t.Error("no manager for windows yet: it must say so, not write something")
	}
}

func TestRenderEscapesTheBinaryInTheXML(t *testing.T) {
	out, err := Render("darwin", Spec{Name: "splitroute-next", Binary: "/Applications/Split Route.app/Contents/Resources/splitrouted"})
	if err != nil {
		t.Fatal(err)
	}
	// The manager runs the root-owned copy, never the file in the app bundle (which the user can replace).
	if strings.Contains(out, "Applications/Split Route.app") || !strings.Contains(out, "/Library/Application Support/splitroute-next/splitrouted") {
		t.Errorf("the plist must run the installed copy:\n%s", out)
	}
	for _, want := range []string{"io.github.aliraghebi.splitroute-next", "<string>watch</string>", "<key>KeepAlive</key>", "<key>RunAtLoad</key>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestInstallOrderOnDarwin(t *testing.T) {
	sleep = func(time.Duration) {}
	var calls []string
	var wrote string
	r := func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[0] == "print" {
			return "Could not find service", errors.New("exit 113") // nothing loaded: no waiting
		}
		return "", nil
	}
	w := func(p string, b []byte, m os.FileMode) error { wrote = p; return nil }
	var copied [2]string
	cp := func(src, dst string) error { copied = [2]string{src, dst}; return nil }
	if err := install("darwin", Spec{Name: "splitroute-next", Binary: "/Applications/Split Route.app/Contents/Resources/splitrouted"}, r, w, cp); err != nil {
		t.Fatal(err)
	}
	if copied != [2]string{"/Applications/Split Route.app/Contents/Resources/splitrouted", "/Library/Application Support/splitroute-next/splitrouted"} {
		t.Errorf("copied %v", copied)
	}
	if wrote != "/Library/LaunchDaemons/io.github.aliraghebi.splitroute-next.plist" {
		t.Errorf("wrote %s", wrote)
	}
	want := []string{copied[1] + " version", "/bin/launchctl bootout system/io.github.aliraghebi.splitroute-next", "/bin/launchctl print system/io.github.aliraghebi.splitroute-next", "/bin/launchctl bootstrap system " + wrote}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Errorf("calls = %v", calls)
	}
}

func TestAProgramThatDoesNotStartLeavesTheOldServiceRunning(t *testing.T) {
	r := func(_ string, args ...string) (string, error) {
		if args[0] != "version" {
			t.Errorf("ran %v", args)
		}
		return "", errors.New("killed")
	}
	if err := install("darwin", Spec{Name: "ok", Binary: "/x"}, r, func(string, []byte, os.FileMode) error { return nil }, func(string, string) error { return nil }); err == nil {
		t.Error("no error")
	}
}

func TestInstallFailsLoudlyWhenTheManagerRefuses(t *testing.T) {
	r := func(name string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "bootstrap" {
			return "Bootstrap failed: 5", errors.New("exit 5")
		}
		return "", nil
	}
	err := install("darwin", Spec{Name: "ok", Binary: "/x"}, r, func(string, []byte, os.FileMode) error { return nil }, func(string, string) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Bootstrap failed") {
		t.Errorf("err = %v", err)
	}
}

func TestUninstallIsQuietWhenNothingIsInstalled(t *testing.T) {
	r := func(string, ...string) (string, error) { return "no such service", errors.New("exit 3") }
	if err := uninstall("darwin", "splitroute-next", r, func(string) error { return os.ErrNotExist }); err != nil {
		t.Errorf("%v", err)
	}
	if err := uninstall("linux", "../etc", r, os.Remove); err == nil {
		t.Error("a name that is a path was accepted")
	}
}

func TestCopyBinaryReplacesWholeAndRefusesWhatIsNotAFile(t *testing.T) {
	dir := t.TempDir()
	src, dst := dir+"/src", dir+"/sub/dst"
	if err := os.WriteFile(src, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyBinary(src, dst); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(src, []byte("version 2"), 0o755)
	if err := copyBinary(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "version 2" {
		t.Errorf("dst = %q", b)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	if err := copyBinary(dir, dir+"/x"); err == nil {
		t.Error("a directory was copied as a binary")
	}
}

// A running service takes seconds to stop: bootstrapping at once failed with "Input/output error". The install waits until launchd
// has let go of the old one, and tries the bootstrap again if it is still refused.
func TestInstallWaitsForTheOldServiceAndRetriesTheBootstrap(t *testing.T) {
	var sleeps int
	sleep = func(time.Duration) { sleeps++ }
	prints, boots := 0, 0
	r := func(name string, args ...string) (string, error) {
		switch args[0] {
		case "print":
			prints++
			if prints <= 3 {
				return "found", nil // still shutting down
			}
			return "Could not find service", errors.New("exit 113")
		case "bootstrap":
			boots++
			if boots <= 2 {
				return "Bootstrap failed: 5: Input/output error", errors.New("exit 5")
			}
		}
		return "", nil
	}
	err := install("darwin", Spec{Name: "ok", Binary: "/x"}, r, func(string, []byte, os.FileMode) error { return nil }, func(string, string) error { return nil })
	if err != nil || prints != 4 || boots != 3 {
		t.Errorf("err=%v prints=%d boots=%d", err, prints, boots)
	}
	if sleeps != 3+2 {
		t.Errorf("sleeps = %d", sleeps)
	}
	// A bootstrap that keeps failing is an error, after a bounded number of tries.
	boots = 0
	always := func(name string, args ...string) (string, error) {
		if args[0] == "bootstrap" {
			boots++
			return "Bootstrap failed: 5", errors.New("exit 5")
		}
		if args[0] == "version" {
			return "v1", nil
		}
		return "", errors.New("gone")
	}
	err = install("darwin", Spec{Name: "ok", Binary: "/x"}, always, func(string, []byte, os.FileMode) error { return nil }, func(string, string) error { return nil })
	if err == nil || boots != 24 {
		t.Errorf("err=%v boots=%d", err, boots)
	}
}

// No test waits for real: the waits are for launchd, which the fakes are not.
func init() { sleep = func(time.Duration) {} }
