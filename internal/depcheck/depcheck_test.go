// Package depcheck holds the dependency rules of the module as tests.
package depcheck

import (
	"os/exec"
	"strings"
	"testing"
)

// cheap are the packages that must stay free of sing-box: they are linked into
// the app process, which must stay small and unprivileged.
var cheap = []string{"./rules", "./warp", "./ikev1", "./lists", "./ruleset", "./importers/...", "./config", "./status", "./supervisor/api"}

func TestCheapPackagesDoNotImportSingBox(t *testing.T) {
	args := append([]string{"list", "-deps"}, cheap...)
	cmd := exec.Command("go", args...)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.Contains(pkg, "sagernet") {
			t.Errorf("a sing-box-free package depends on %s", pkg)
		}
	}
}

// The root package runs one sing-box; it must not know the supervisor or the platform code above it.
func TestRootDoesNotImportSupervisorOrPlatform(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.Contains(pkg, "/supervisor") || strings.Contains(pkg, "/platform") {
			t.Errorf("the root package depends on %s", pkg)
		}
	}
}

// The supervisor reaches the platform only through its interfaces (KillSwitch, Network); cmd/ wires the two together.
func TestSupervisorDoesNotImportPlatform(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./supervisor/...")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.Contains(pkg, "/platform") {
			t.Errorf("the supervisor depends on %s", pkg)
		}
	}
}
