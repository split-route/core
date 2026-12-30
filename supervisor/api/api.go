// Package api is the control API of the supervisor: the app's way to the network layer. The service keeps no settings.
// The app owns them and sends the desired state (Apply); the service runs it. The wire format is gRPC
// (proto/splitroute/v1/supervisor.proto, generated into pb); this package keeps the domain types, which the rest of the
// core uses and which validate everything that arrives, and adapts between the two (convert.go, server.go).
//
// Package api imports no sing-box: the app links it.
package api

import (
	"context"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
	"github.com/split-route/core/warp"
)

// Backend is what the socket needs from the daemon.
type Backend interface {
	Status() Status
	Apply(Snapshot) error
	Answer(id string, c Credentials) error
	Logs() []LogLine
	Restart() error
	// Test measures each tunnel (by ID): one request through it, or a TCP connect or ping to its server. The options are
	// validated before the call (https only for a request's address).
	Test(ids []string, o TestOptions) map[string]TestResult
	CheckProfile(text string) (TunnelCheck, error)
	ParseLinks(text string) (Nodes, error)
	ParseFile(data []byte, password string) (Nodes, error)
	ParseEntries(text, format string, wantLines bool) (Entries, error)
	CheckRuleSet(data []byte) (RuleSetInfo, error)
	CheckRules(spec config.RuleSpec) error
	CanonEntries(lines []string) []Canon
	// RouteTest says where a connection to a name or address would go, by the rules the engine has now.
	RouteTest(query string) (RouteResult, error)
	// Connections are the open connections and those closed at closedSinceMS or later; false while the engine is stopped. They say
	// which sites are visited: they are only ever answered to the caller, never logged or kept.
	Connections(closedSinceMS int64) ([]status.Connection, bool)
	// Blocked are the requests that rules refused at sinceMS or later.
	Blocked(sinceMS int64) []status.Blocked
	// CloseConnections ends the open connections with these IDs.
	CloseConnections(ids []string)
	// ExitIP asks a fixed address through the selected server for the address the internet sees. The address is the
	// service's own, never the socket's.
	ExitIP() (ExitIP, error)
	// RunLatency asks for a measurement of the default tunnel now; it returns at once, the result arrives in the status.
	RunLatency()
	// ServerCountries says which country each tunnel's server is in (by the address its name resolves to, against the
	// embedded database). An ID is absent when the server's name couldn't be looked up, "XC" when it is behind
	// Cloudflare (no country), and "" when it resolved to something that says nothing (a private address, an unknown one). Never more than MaxLocateIDs ids.
	ServerCountries(ids []string) map[string]string
	// Traffic is the log of what the engine carried, in 5-minute buckets from `sinceBucket` on; false while recording is off (the
	// snapshot's stats flag). The log is in memory only and starts empty with the service.
	Traffic(sinceBucket int64) (Traffic, bool)
	// Usage is what each program, site and server carried from slot `sinceSlot` on, and forgets what is before it; false while the
	// snapshot's usage flag is off.
	Usage(sinceSlot int64) ([]UsageEntry, bool)
	// Speeds are the per-second rates the service saw after `sinceMS`, oldest first (the last two minutes at most).
	Speeds(sinceMS int64) []SpeedSample
}

// Event is one thing Watch carries: the whole status after a change, or one speed sample.
type Event struct {
	Status *Status
	Speed  *SpeedSample
	// AutoTest is one member's result of auto select's own test (API rev 35).
	AutoTest *AutoTestEvent
}

// AutoTestEvent is a result of auto select's test of one tunnel.
type AutoTestEvent struct {
	ID     string
	Result TestResult
	AtMS   int64
}

// Watcher is what a backend needs for Watch (API rev 34). A backend without it answers Unimplemented and the app polls.
type Watcher interface {
	// Subscribe returns the events from now on, and a cancel that ends the subscription (safe to call twice). The channel is
	// closed when the subscriber falls behind: it then subscribes again and reads the status afresh.
	Subscribe() (events <-chan Event, cancel func())
}

// LineTester is what a backend needs for SpeedTest and DirectIp (API rev 44).
type LineTester interface {
	SpeedTest(ctx context.Context, emit func(SpeedResult)) error
	DirectIP(ctx context.Context) (ExitIP, error)
}

// WarpEnroller is what a backend needs for WarpAccount, WarpInfo and WarpRemove (API rev 48).
type WarpEnroller interface {
	WarpAccount(ctx context.Context, a warp.Account, tunnel, license string) (warp.Account, error)
	WarpInfo(ctx context.Context, a warp.Account) (warp.Info, error)
	WarpRemove(ctx context.Context, a warp.Account) error
}

// WarpPlace is one place a search for a WARP address has tried: MS is how long a request through it took, 0 when it didn't answer.
type WarpPlace struct {
	Done, Total      int
	Protocol, Server string
	Port, MS         int
}

// NetworkCheck is what works without the VPN.
type NetworkCheck struct {
	Network, Internet, DNS bool
	// Portal is a network that answers web pages itself, for a sign-in. ClockOff is how far the clock is ahead, 0 when that isn't known.
	Portal   bool
	ClockOff time.Duration
}

// MaxTries is how many servers one TryServers tries.
const MaxTries = 64

// ServerTrier is what a backend needs for TryServers (API rev 51).
type ServerTrier interface {
	// TryServers tries the servers named by ids among s.Tunnels, with s's TLS settings; the rest of s is not looked at. emit is called by one
	// goroutine at a time.
	TryServers(ctx context.Context, s Snapshot, ids []string, emit func(id string, r TestResult)) error
}

// Finder is what a backend needs for WarpScan and CheckNetwork (API rev 48).
type Finder interface {
	WarpScan(ctx context.Context, keys []byte, serverName string, emit func(WarpPlace)) error
	CheckNetwork(ctx context.Context) NetworkCheck
}

// TestStreamer is what a backend needs for TestStream (API rev 34).
type TestStreamer interface {
	// TestStream is Test with each result handed to emit as it is ready (emit may be called from several goroutines). When ctx
	// ends, the tests not finished are dropped: neither emitted nor recorded.
	TestStream(ctx context.Context, ids []string, o TestOptions, emit func(id string, r TestResult))
}
