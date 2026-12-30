# CLAUDE.md

`split-route/core`: the rewrite of the engine library. Stateless: no DB, no UI, no OS firewall code. The one thing it schedules is auto select (`supervisor/auto.go`): it tests the
members of the snapshot's `Auto` spec and moves the default route, and keeps nothing between runs (every snapshot restates the spec,
and `Selected` is only where it starts).
The old engine is `split-route/legacy-core` (fixes only); code is moved from it package by package, with its tests,
never rewritten from scratch (the tests carry the security rules).

## Layout

| Path | Role | sing-box |
|------|------|----------|
| `warp` | Cloudflare WARP: the account API, and its keys to `config.Warp` | no |
| `rules`, `lists`, `ruleset`, `importers/...` | Entries, list files, rule-set files, importers (fail-closed) | no |
| `ikev1` | An IKEv1 client (Main and Aggressive Mode, XAUTH, Mode Config, ESP over UDP): sing-box has none. `ikev1_endpoint.go` runs it as an endpoint | no |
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

- `rules`, `lists`, `ruleset`, `importers/...`, `warp`, `config` and `status` must not import sing-box. `internal/depcheck`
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
  `TestAFailedConnectionNamesTheSelectedTunnel`, `TestAPoolsConnectionsHaveTheirServer`, `TestWarpAfterAPoolGoesThroughOneKnownServer`, `TestAnOpenVPNSessionReconnectsWhenTold`, `TestSelectSwitchesWithoutRestarting`, `TestReloadSwitchesTheFinalRouteWithoutRestarting` and
  `TestModeSwitchesTheFinalResolverLive` fail under `-race` for this reason only. They pass without it. Not fixed upstream yet.
- sing-box v1.15.0-beta.4 starts a WireGuard endpoint before `dns.Client.Start` has run, so the lookup of its server reads the client's
  cache settings while they are written. `TestInstanceStartsWithWarpAroundEveryProtocol` fails under `-race` for this reason only.

## sing-box workarounds

Code that is here only because of a sing-box bug. Each place is marked `singbox-workaround: <name>` (`grep -rn singbox-workaround .`). When
sing-box is upgraded, check each one and remove it once it is fixed.

- `fragment-wait` (found in v1.15.0-beta.4, still in beta.6). `common/tls/std_client.go` and `utls_client.go` give `tlsfragment` the engine's
  context (`wrapConn(c.ctx, conn)`), not the handshake's. `writeAndWaitAck` then waits for a lost first piece past every timeout, and
  closing the engine waits for it: the service stopped answering when WARP came before the servers with TLS fragment on.
  - `internal/depcheck` `TestSingBoxStillNeedsTheFragmentWorkaround` fails once sing-box changes those lines. If they now pass the
    handshake's context, remove `plainOutbound` and `registerPlain` (`plain_outbound.go`), `PlainType` and `plainTag` (`config`), their
    tests, that test and this entry.
  - `closeEngine` can go too, but it is also a general guard against a close that never returns: keeping it costs nothing.
- `endpoint-detour` (v1.15.0-beta.4). `endpoint.Manager.Start` holds its lock while it starts endpoints, and a WireGuard server looks up its
  detour then, so a detour straight to an endpoint hangs. Servers behind WARP go through `warpHopTag`, a selector with one member. Remove it
  when `Manager.Start` no longer holds the lock during `scope.Start`: detour to `WarpTag`, and
  `TestInstanceStartsWithWarpAroundEveryProtocol` must still pass.

## Verify

```sh
gofmt -l . && go vet ./... && go test -race ./...
T=with_gvisor,with_quic,with_utls,with_wireguard,with_openvpn,with_openconnect,with_sstp,with_ikev2,with_naive_outbound,with_dhcp
go vet -tags $T ./... && go test -race -tags $T ./...
```

sing-box registers protocols by build tag: apps build with `config.RequiredTags`. Anything that starts an instance in a test needs the tags.
