package supervisor

import (
	"slices"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

func speedFixture() (*autoCtl, *fakeAutoHost, *time.Time, api.AutoSpec) {
	c, f, clock := newAutoFixture(api.AutoSpeed)
	spec := api.AutoSpec{Strategy: api.AutoSpeed, Members: []string{"a", "b", "c", "d", "e", "g", "h"}}
	f.ms = map[string]int{"a": 400, "b": 90, "c": 150, "d": 60, "e": 70, "g": 80, "h": 0}
	c.configure(&spec, "a")
	return c, f, clock, spec
}

// The five with the lowest delay are measured, and the current one, one after another; the fastest download wins over the lowest delay.
func TestAutoSpeedPicksTheFastestDownloadOfTheBestFew(t *testing.T) {
	c, f, clock, _ := speedFixture()
	f.kbps = map[string]int{"a": 20_000, "b": 40_000, "c": 90_000, "d": 5_000, "e": 30_000, "g": 10_000}
	c.tick()
	if want := []string{"d", "e", "g", "b", "c", "a"}; !slices.Equal(f.sped, want) {
		t.Fatalf("measured %v, want %v", f.sped, want)
	}
	if len(f.moved) != 1 || f.moved[0] != "c" || c.status().Speeds["c"] != 90_000 {
		t.Fatalf("moved %v, status %+v", f.moved, c.status())
	}
	// A health pass keeps the speeds and downloads nothing.
	*clock = clock.Add(2 * autoHealthEvery)
	c.tick()
	if len(f.sped) != 6 || len(f.moved) != 1 {
		t.Fatalf("a health pass measured %v, moved %v", f.sped, f.moved)
	}
	// The next full pass: a little faster is not worth cutting the connections, much faster is.
	f.kbps["b"] = 100_000
	*clock = clock.Add(2 * autoSpeedInterval)
	c.tick()
	if len(f.moved) != 1 {
		t.Fatalf("moved for a tenth more: %v", f.moved)
	}
	f.kbps["b"] = 200_000
	*clock = clock.Add(2 * autoSpeedInterval)
	c.tick()
	if len(f.moved) != 2 || f.moved[1] != "b" {
		t.Fatalf("moved %v", f.moved)
	}
}

// Full passes that come close together (a phone between networks) must not download each time; the one that was due follows later.
func TestAutoSpeedIsNotMeasuredAgainWithinTheGap(t *testing.T) {
	c, f, clock, _ := speedFixture()
	f.kbps = map[string]int{"b": 40_000}
	c.tick()
	n := len(f.sped)
	for range 3 {
		*clock = clock.Add(time.Minute)
		c.nextFull = *clock
		c.tick()
	}
	if len(f.sped) != n {
		t.Fatalf("measured again within the gap: %v", f.sped[n:])
	}
	*clock = clock.Add(autoSpeedGap)
	c.tick()
	if len(f.sped) == n {
		t.Fatal("the skipped measurement never ran")
	}
}

// Where the downloads are blocked the strategy is the lowest delay, not a frozen choice.
func TestAutoSpeedFallsBackToTheDelay(t *testing.T) {
	c, f, _, _ := speedFixture()
	c.tick()
	if len(f.moved) != 1 || f.moved[0] != "d" {
		t.Fatalf("moved %v", f.moved)
	}
}

// A dead server is left before the downloads, not after them.
func TestAutoSpeedLeavesADeadServerFirst(t *testing.T) {
	c, f, _, _ := speedFixture()
	f.set("a", 0)
	f.kbps = map[string]int{"b": 40_000}
	c.tick()
	if len(f.moved) == 0 || f.moved[0] != "d" || slices.Contains(f.sped, "a") {
		t.Fatalf("moved %v, measured %v", f.moved, f.sped)
	}
}
