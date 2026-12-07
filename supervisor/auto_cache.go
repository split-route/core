package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// What the last run measured is kept in a file, so a start has something to begin on: the first tests go to the members that were
// fastest, and the first pick is the fastest of them. It is only a hint: a cached answer never makes a member alive (the set and the
// pool are made from this run's answers), is not shown, and is dropped after a day.

type autoCacheFile struct {
	Members map[string]autoCacheEntry `json:"members"`
}

type autoCacheEntry struct {
	MS   int   `json:"ms"`
	AtMS int64 `json:"at_ms"`
}

// loadCacheLocked reads the file once. A missing or damaged file is no cache. The caller holds mu.
func (c *autoCtl) loadCacheLocked() {
	if c.cachePath == "" || len(c.cached) > 0 {
		return
	}
	b, err := os.ReadFile(c.cachePath)
	if err != nil {
		return
	}
	var f autoCacheFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	now := c.now()
	for id, e := range f.Members {
		at := time.UnixMilli(e.AtMS)
		if e.MS > 0 && now.Sub(at) < autoCacheMaxAge && now.Sub(at) > -time.Hour {
			c.cached[id] = autoSample{ms: e.MS, at: at}
		}
	}
}

// cacheWriterLocked is the write of the members that answer, after a full pass: to a temporary file that then replaces the old one, so
// a stop in the middle leaves the old file whole. The data is taken now, under mu; the caller runs the write when it has let go of mu
// (the one goroutine that runs the passes, so the writes are in order and none outlives the pass).
func (c *autoCtl) cacheWriterLocked() func() {
	if c.cachePath == "" {
		return func() {}
	}
	f := autoCacheFile{Members: map[string]autoCacheEntry{}}
	for id, s := range c.samples {
		if s.ms > 0 {
			f.Members[id] = autoCacheEntry{MS: s.ms, AtMS: s.at.UnixMilli()}
			c.cached[id] = s
		}
	}
	path := c.cachePath
	return func() {
		b, err := json.Marshal(f)
		if err != nil {
			return
		}
		tmp := path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) != nil {
			return
		}
		if os.Rename(tmp, path) != nil {
			os.Remove(tmp)
		}
	}
}

// autoCachePath is where the service keeps the file, in its own working folder.
func autoCachePath(workDir string) string {
	if workDir == "" {
		return ""
	}
	return filepath.Join(workDir, "auto-cache.json")
}
