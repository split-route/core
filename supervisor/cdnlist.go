package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/split-route/core/internal/fileutil"
	"github.com/split-route/core/supervisor/geo"
)

// The CDN address list the service marks servers by (geo.CDN) is refreshed once a day from the routing-rules release. What the build
// holds is the base; a copy that was downloaded and checked is kept in the work dir and read at start, so a restart or a network that
// blocks GitHub never goes back further than the last good list. The request carries no address of the user's.

const (
	cdnListFile  = "geoip-cdn.json"                 // its name in the work dir
	cdnListPath  = "sing-box/source/geoip-cdn.json" // its path in the release branch, and in SHA256SUMS
	cdnEvery     = 24 * time.Hour
	cdnFirstWait = time.Minute // not in the way of the start
	cdnMaxBytes  = 4 << 20
)

// cdnBase is where the release is published; a variable so tests can point it at a server.
var cdnBase = "https://raw.githubusercontent.com/split-route/routing-rules/release"

// loadCDN applies the last downloaded list, if there is one and it is sound.
func loadCDN(dir string) {
	if b, err := os.ReadFile(filepath.Join(dir, cdnListFile)); err == nil {
		_ = geo.SetCDN(b) // a damaged copy leaves the built-in list
	}
}

// refreshCDN downloads the list, checks it against the release's SHA256SUMS, applies it and keeps it. It returns whether a new
// list was applied (false when it is the one already kept).
func refreshCDN(ctx context.Context, dir string) (bool, error) {
	sums, err := httpGetCDN(ctx, cdnBase+"/SHA256SUMS")
	if err != nil {
		return false, err
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == cdnListPath {
			want = f[0]
		}
	}
	if want == "" {
		return false, fmt.Errorf("%s is not in the release", cdnListPath)
	}
	path := filepath.Join(dir, cdnListFile)
	if old, err := os.ReadFile(path); err == nil {
		if h := sha256.Sum256(old); hex.EncodeToString(h[:]) == want {
			return false, nil
		}
	}
	b, err := httpGetCDN(ctx, cdnBase+"/"+cdnListPath)
	if err != nil {
		return false, err
	}
	if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != want {
		return false, fmt.Errorf("%s does not match its checksum", cdnListFile)
	}
	if err := geo.SetCDN(b); err != nil {
		return false, err
	}
	return true, fileutil.WriteAtomic(path, b)
}

func httpGetCDN(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, cdnMaxBytes))
}

// cdnLoop refreshes the list every day until ctx ends. A failure is tried again at the next turn.
func cdnLoop(ctx context.Context, dir string) {
	wait := cdnFirstWait
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		_, _ = refreshCDN(ctx, dir)
		wait = cdnEvery
	}
}
