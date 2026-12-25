//go:build darwin || linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheLogIsCutToItsLastLinesAndGoesOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	open, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // as launchd holds it
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	_, _ = open.WriteString(strings.Repeat("an older line\n", 100) + "the last\n")
	if err := cutLog(path, 2000, 50); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); len(b) != 1409 {
		t.Errorf("a small one was cut to %d", len(b))
	}
	if err := cutLog(path, 1000, 50); err != nil {
		t.Fatal(err)
	}
	_, _ = open.WriteString("a new one\n")
	b, _ := os.ReadFile(path)
	if s := string(b); !strings.HasPrefix(s, "an older line\n") || !strings.HasSuffix(s, "the last\na new one\n") || len(s) > 60 {
		t.Errorf("%q", s)
	}
}
