# CLAUDE.md

`split-route/core`: the rewrite of the engine library. Stateless: no DB, no UI, no OS firewall code. The one thing it schedules is auto select (`supervisor/auto.go`): it tests the
members of the snapshot's `Auto` spec and moves the default route, and keeps nothing between runs (every snapshot restates the spec,
and `Selected` is only where it starts).
The old engine is `split-route/legacy-core` (fixes only); code is moved from it package by package, with its tests,
never rewritten from scratch (the tests carry the security rules).

## Layout

| Path | Role | sing-box |
|------|------|----------|
| `rules`, `lists`, `ruleset`, `importers/...` | Entries, list files, rule-set files, importers (fail-closed) | no |
| `config` | `Config` and its validation, `Build` (pure, deterministic), chain/endpoint/OpenConnect checks, `RuleSpec` | no |
| `status` | What a running instance reports: tunnel states, challenges, events, traffic counters | no |
| `srs` | Rules and rule-sets to sing-box's binary format and back (`CompileRules`, `NormalizeRuleSet`, `RuleSetFiles`) | yes |
| `core` (root) | `Instance`: one sing-box instance (Start, Stop, Reload, Select, Status, Events, Stats, Test, Fetch), `RouteTest`, session drivers, the stats tracker | yes |
| `supervisor` | Desired state in, running instance out (Apply, retries, credentials in memory, kill switch and network through interfaces) | via core |
| `supervisor/api` | The control API: `proto/` is the source of truth, `pb/` is generated (`scripts/proto.sh`), domain types and `Snapshot.Validate`, the gRPC adapter | no |
| `platform/ipc` | Local socket with peer authentication (gRPC transport credentials) | no |
| `platform/killswitch` | pf kill switch (macOS); other systems refuse to arm, never pretend | no |
| `platform/netbind` | Bind sockets and pings to the physical interface (macOS; stubs elsewhere) | no |
| `platform/legacy` | Cleanup and export of what macOS versions before 0.11 left; delete when unneeded | no |
| `cmd/splitrouted` | The desktop daemon: the only place that wires supervisor to platform | yes |

## Rules

- `rules`, `lists`, `ruleset`, `importers/...`, `config` and `status` must not import sing-box. `internal/depcheck`
  enforces it (`supervisor/api` is cheap too).
- Root `core` must never import `supervisor` or `platform`; `supervisor` must never import `platform` (`cmd/` wires them).
- A change to the proto only adds fields. A field that changes what the service does raises `APIRevision`. Credentials travel in requests: never log a message or put a field in an error.
- `Snapshot.Validate` runs in the server on everything that arrives: the daemon is root.
- Importers and parsers are fail-closed and take untrusted input: every bug fix gets a table test, parsers get a
  fixture copied from real output, and new parsers get a fuzz test.
- American English in code, comments, commit messages and log strings.

## Known upstream races

- sing-box v1.14.4 read rule-set rules without the lock `reloadRules` writes under. v1.14.8 fixed it (atomic content), but CI
  still runs `TestInstanceReloadsRuleSetsInPlace` without `-race`: drop that exception once the test passes under `-race` on both
  runners.
- sing-box v1.14.8 `clashmode.Manager.SetMode` writes the mode without a lock while routing and DNS rules read it.
  `TestSelectSwitchesWithoutRestarting`, `TestReloadSwitchesTheFinalRouteWithoutRestarting` and
  `TestModeSwitchesTheFinalResolverLive` fail under `-race` for this reason only. They pass without it. Not fixed upstream yet.

## Verify

```sh
gofmt -l . && go vet ./... && go test -race ./...
T=with_gvisor,with_quic,with_utls,with_wireguard,with_openvpn,with_openconnect
go vet -tags $T ./... && go test -race -tags $T ./...
```

sing-box registers protocols by build tag: apps build with `config.RequiredTags`. Anything that starts an instance in a test needs the tags.
