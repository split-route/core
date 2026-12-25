package depcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// It fails when an upgrade of sing-box changed what a workaround of ours is for: time to check whether it can go.
func TestSingBoxStillNeedsTheFragmentWorkaround(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/sagernet/sing-box").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"std_client.go", "utls_client.go"} {
		b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "common", "tls", f))
		if err != nil || !strings.Contains(string(b), "wrapConn(c.ctx, conn)") {
			t.Errorf("sing-box changed %s (%v): see fragment-wait under \"sing-box workarounds\" in CLAUDE.md, and remove the workaround if it is fixed", f, err)
		}
	}
}
