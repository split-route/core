package pool

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func picker(strategy string, members ...string) (*Picker, *time.Time) {
	p := New()
	clock := time.Unix(1_700_000_000, 0)
	p.Now = func() time.Time { return clock }
	p.Set(strategy, members, 0)
	return p, &clock
}

func TestRoundRobinGoesThroughEveryMemberInTurn(t *testing.T) {
	p, _ := picker(RoundRobin, "c", "a", "b")
	var got []string
	for range 6 {
		got = append(got, p.Order("x")[0])
	}
	if !slices.Equal(got, []string{"a", "b", "c", "a", "b", "c"}) {
		t.Fatalf("got %v", got)
	}
}

func TestStickyHashKeepsASiteOnItsServer(t *testing.T) {
	p, _ := picker(Sticky, "a", "b", "c", "d")
	first := map[string]string{}
	for i := 0; i < 50; i++ {
		k := fmt.Sprint("site", i, ".example")
		first[k] = p.Order(k)[0]
	}
	for k, want := range first {
		if got := p.Order(k)[0]; got != want {
			t.Fatalf("%s moved from %s to %s", k, want, got)
		}
	}
	seen := map[string]bool{}
	for _, m := range first {
		seen[m] = true
	}
	if len(seen) < 3 {
		t.Fatalf("keys not spread: %v", seen)
	}
}

func TestStickyHashMovesFewKeysWhenAServerIsAdded(t *testing.T) {
	p, _ := picker(Sticky, "a", "b", "c", "d")
	before := map[string]string{}
	for i := 0; i < 400; i++ {
		k := fmt.Sprint("k", i)
		before[k] = p.Order(k)[0]
	}
	p.Set(Sticky, []string{"a", "b", "c", "d", "e"}, 0)
	moved := 0
	for k, was := range before {
		if p.Order(k)[0] != was {
			moved++
		}
	}
	if moved > 400*35/100 { // about a fifth should move
		t.Fatalf("%d of 400 moved", moved)
	}
}

func TestOrderIgnoresTheOrderTheMembersWereGiven(t *testing.T) {
	a, _ := picker(Sticky, "a", "b", "c")
	b, _ := picker(Sticky, "c", "a", "b")
	for i := 0; i < 20; i++ {
		k := fmt.Sprint("k", i)
		if a.Order(k)[0] != b.Order(k)[0] {
			t.Fatal("order of the members changed the pick")
		}
	}
}

func TestFailedMemberIsTriedLastThenForgivenAfterASuccessOrTime(t *testing.T) {
	p, clock := picker(RoundRobin, "a", "b", "c")
	p.Failed("a")
	for range 6 {
		if o := p.Order("x"); o[len(o)-1] != "a" {
			t.Fatalf("a was not last: %v", o)
		}
	}
	*clock = clock.Add(badFor)
	seenFirst := false
	for range 3 {
		seenFirst = seenFirst || p.Order("x")[0] == "a"
	}
	if !seenFirst {
		t.Fatal("a was not forgiven")
	}
	p.Failed("a")
	p.Used("x", "a")
	if o := p.Order("y"); len(o) != 3 {
		t.Fatalf("every member must stay in the order: %v", o)
	}
}

func TestStickyKeepsTheServerUntilItLeavesTheSetOrExpires(t *testing.T) {
	p, clock := picker(Sticky, "a", "b", "c")
	p.Used("site.com", "c")
	if p.Order("site.com")[0] != "c" {
		t.Fatal("not sticky")
	}
	*clock = clock.Add(DefaultTTL - time.Second)
	p.Used("site.com", "c") // used again: the clock restarts
	*clock = clock.Add(DefaultTTL - time.Second)
	if p.Order("site.com")[0] != "c" {
		t.Fatal("expired too soon")
	}
	*clock = clock.Add(2 * time.Second)
	if _, ok := p.index["site.com"]; !ok {
		t.Fatal("entry gone before it was looked at")
	}
	p.Order("site.com")
	if _, ok := p.index["site.com"]; ok {
		t.Fatal("expired entry stayed")
	}
	p.Used("site.com", "c")
	p.Set(Sticky, []string{"a", "b"}, 0)
	if _, ok := p.index["site.com"]; ok {
		t.Fatal("a site stayed on a server that left the set")
	}
}

func TestStickyTableIsBounded(t *testing.T) {
	p, _ := picker(Sticky, "a", "b")
	for i := 0; i < StickyMax+50; i++ {
		p.Used(fmt.Sprint("k", i), "a")
	}
	if p.lru.Len() != StickyMax || len(p.index) != StickyMax {
		t.Fatalf("%d / %d", p.lru.Len(), len(p.index))
	}
	if _, ok := p.index["k0"]; ok {
		t.Fatal("the oldest stayed")
	}
}

func TestEmptySetHasNoOrder(t *testing.T) {
	p, _ := picker(RoundRobin)
	if p.Order("x") != nil {
		t.Fatal("order with no members")
	}
}

func TestKeyOf(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com": "example.com", "a.b.example.co.uk": "example.co.uk", "example.com.": "example.com",
		"localhost": "localhost", "": "1.2.3.4", "API.Example.COM": "example.com",
	} {
		if got := KeyOf(in, "1.2.3.4"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestFailedTellsTheWatcherAfterLettingGoOfTheLock(t *testing.T) {
	p := New()
	p.Set(Sticky, []string{"a", "b"}, 0)
	var told []string
	p.SetOnFailed(func(m string) {
		told = append(told, m)
		p.Order("k") // takes the lock again: it must not be held while the watcher is told
	})
	p.Failed("b")
	if len(told) != 1 || told[0] != "b" {
		t.Fatalf("told %v", told)
	}
}
