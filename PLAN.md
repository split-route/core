# Multiplatform plan: Windows, Linux, macOS, iOS, Android

Status: plan only. Phase 1 groundwork exists (supervisor extracted into its own module, uncommitted); this plan folds it back into `core`. Estimates are rough, solo. Unverified items are marked **VERIFY**. License: GPL-3.0 for everything.

## Goal

One Flutter UI on five platforms. Go owns the engine and everything untrusted-input. Dart owns the app: storage, scheduling, UI. One tunnel backend per platform.

## Principles

- Dependencies point down only. CI enforces it (`depguard` in golangci-lint plus a `go list -deps` test), not convention.
- `core` is stateless: no DB, no UI, no OS firewall code, no scheduling.
- The app owns data: the SQLite DB, downloads and update schedules, settings. Only the app writes the DB. Never two writers.
- Go is the authority for anything untrusted (option validation, list and link parsing, signature checks). Dart-side checks are UX only. The supervisor re-validates every snapshot, because the daemon runs as root.
- Wire types are defined once, in Go (`supervisor/api`). Dart types are generated. No hand-mirrored copies.
- The data plane (traffic) never touches Dart or IPC.

## Repos and modules

### 1. `core` (one Go module)

| Package | Role | Imports sing-box |
|---|---|---|
| `rules` | Entry types and syntax, parse, validate, actions | no |
| `lists` | List file formats, hosts files, domain sets, size limits, integrity check (hash and signature). No networking. | no |
| `ruleset` | Writes a list as sing-box rule-set files, in place | no |
| `importers/{links,openvpn,singbox}` | Fail-closed converters to tunnel options | no |
| `config` | `Config` types, validation, chain checks, denied-key checks, canonical keys | no |
| `srs` | Binary rule-set compile and decompile, `RuleSpec` | only `common/srs` |
| `internal/build` | `Config` to sing-box options, pure and deterministic | yes |
| `core` (root) | Thin facade: `Instance` (Start, Stop, Reload, Select, Status, Events, Stats, Test, Fetch), `RouteTest` | yes |
| `supervisor` | Reconciler: desired state in, running instance out. Retry rules, failed tunnel stays failed until `retry`, credentials only in memory. Interfaces for kill switch, network binding, tun. | via `core` |
| `supervisor/api` | Wire types, `Backend` interface, `Snapshot.Validate`, revision constant. Source of the generated Dart types. | no |
| `supervisor/{probe,dnsboot,geo}` | Interface-bound probes, DoH bootstrap, country DB | no |

Rules, all CI-enforced:
- Packages marked "no" never import sing-box.
- Root `core` never imports `supervisor`.
- No `core` package opens a DB or knows an OS firewall.
- `supervisor` holds interfaces only for platform differences (kill switch, network binding). Platform-only code stays out.

Naming: the type for one sing-box instance is `core.Instance` (was `Engine`). Reason: sing-box stays an implementation detail, and `engine.Engine` would stutter. `supervisor.Config.NewEngine` becomes `NewInstance`. Wire and JSON field names change only with an API revision.

### 2. `platform` (one Go module)

| Package | Role |
|---|---|
| `killswitch` | Implements `supervisor.KillSwitch`: `_darwin.go` (pf), `_windows.go` (WFP), `_linux.go` (nftables), plus an explicit unsupported fallback so every target builds. One shared contract test suite run against each OS implementation. |
| `netbind` | Implements `supervisor.Network`: interface binding and interface-bound probes per OS |
| `service` | Install and run as launchd, Windows Service or systemd |
| `secrets` | Credential storage: 0600 files, DPAPI or Credential Manager (Windows), Keychain (Apple) |
| `ipc` | Transport and framing (unix socket, named pipe), event stream, **peer authentication** (peer credentials on unix, ACL on pipes). Security-critical: own package, own tests. |
| `mobile` | gomobile entry for `VpnService` and the packet tunnel. Takes the tun fd and an in-process link. Separate: different shape (OS owns the tun and the kill switch). |
| `legacy` | One-time cleanup and export of the old macOS install. Deleted when no longer needed. |
| `cmd/splitrouted` | The desktop daemon `main` |

Packages are split by function, with GOOS-suffixed files (idiomatic Go), not one package per OS. Each implements `supervisor` interfaces and nothing else. One module, not one per OS: one release flow. CI cross-compiles every package for all five OSes, which catches a missing fallback. Name `platform` is kept: it is the normal word for per-OS code (and Flutter's "platform channel"). `host` clashes with `host.go` and `Tunnel.Host`; `daemon` and `service` are wrong for mobile and Network Extensions.

### 3. `app` (Flutter monorepo, melos)

| Package | Role | Depends on |
|---|---|---|
| `wire` | Generated Dart types from `supervisor/api`. Never hand-edited. | none |
| `store` | Drift DB, migrations, DAOs. Sole DB writer. | none |
| `domain` | Models, snapshot builder, Auto Select, stats merge. Pure Dart. | `wire`, `store` |
| `native` | FFI bindings to `bridge`, isolate wrappers | none |
| `link` | Supervisor client: transports per platform (socket, pipe, channel), reconnect, event stream, version handshake | `wire` |
| `updater` | List and app update checks, downloads, verification via `native` | `native` |
| `ui` | Design system, no business logic | none |
| `app` | Screens, state, platform runners, Kotlin and Swift tunnel shells | all |
| `native/bridge` (Go module) | Stateless JSON-in/JSON-out over `rules`, `lists`, `importers`, `config`, optionally `srs`. c-shared (desktop, Android) and gomobile or c-archive (iOS). No DB, no callbacks, no goroutines that outlive a call. | `core` |

## Data flow

Dart builds a snapshot, sends it over the platform link (`link` to `ipc` to `supervisor`). The supervisor re-validates it and runs `core.Instance`. Status and events come back the same way.

Lists: `updater` downloads (conditional GET, size cap, streaming) to the app's cache, then `bridge` verifies hash and signature and parses. The app never writes the engine's `WorkDir`: sing-box reloads rule-set files only when they are rewritten in place (truncate and write, never rename), and the supervisor owns that. Do not resend big lists in every snapshot: reference them by hash (**VERIFY** how the Swift app does this now).

## Per-platform tunnel backend

| Platform | Backend | Link from app | Kill switch |
|---|---|---|---|
| macOS (now) | root daemon (launchd) | unix socket | pf |
| macOS (later) | Network Extension (needs Apple Developer account) | `sendProviderMessage` + App Group | `includeAllNetworks` + `enforceRoutes` |
| Windows | Windows Service + Wintun | named pipe with ACL | WFP |
| Linux | systemd service + `/dev/net/tun` | unix socket | nftables |
| Android | `VpnService` (Kotlin), core via gomobile | platform channel | user's "Block connections without VPN" (not app-controlled) |
| iOS | `NEPacketTunnelProvider` (Swift), core via gomobile | platform channel | `includeAllNetworks` |

Daemons remain only on Windows and Linux (and macOS until the Network Extension).

## Performance

- IPC: send deltas, not full snapshots. Coalesce stats to about 1 Hz on a push stream. No polling.
- Editing a list never restarts the engine. Keep the restart and start speed tests.
- FFI: pass paths, not payloads. Run on isolates. Page large results.
- DB: WAL, transactions for batches, a Drift background isolate, the 5-minute stats recorder, indices on query paths.
- iOS packet tunnel has a hard memory limit (about 50 MB, **VERIFY**). Keep the supervisor lean there. Keep geo and probes out unless needed.
- Binary size: build tags per platform. `bridge` links no engine unless `srs` is used.

## Security

- Lists and app updates are signed. The key is pinned in the app, and verification runs in Go. A list decides what bypasses the tunnel, so a hash from the same origin is not enough.
- Credentials: 0600 files today. Windows: DPAPI or Credential Manager. Apple (NE): Keychain with an access group. Credentials only in memory while a tunnel is wanted.
- Keep the existing guards: failed tunnel stays failed until `retry`; no program started for tunnels; tunnel options are untrusted (denied keys at any depth).
- Kill switch changes need leak tests (crash, tunnel drop, sleep/wake) and `money-reviewer`-style review of the diff.
- `api` has a revision handshake. The daemon can outlive an app update, so define the compatibility window and a restart path.
- Route list fetches through the selected tunnel when direct access is blocked (`Instance.Fetch`): **VERIFY** whether `api` exposes it. Dart's own HTTP bypasses the tunnel in proxy mode.
- Search or catalog API (later): metadata only, optional, the app verifies lists by signature, never trusts the API. It leaks the user's IP and interests.

## Quality gates

- Go native fuzzing on every importer and parser (untrusted input).
- `go test -race` with and without the sing-box build tags. Golden tests for snapshots. Cross-compile matrix for all five OSes and architectures.
- `govulncheck`, `go-licenses` (GPL compatibility), SBOM, signed and reproducible releases.
- Existing DBs must open unchanged: 27 migrations, `user_version`, backup copy before rebuild migrations. Run `migration-reviewer` on the Drift port. Stop and get approval before any schema change.

## Phases

0. **Decisions before code.** CLA or DCO plus an App Store exception (GPLv3 conflicts with App Store terms; once outside contributions land without one, it is hard to grant later). Read sing-box's `LICENSE` and `NOTICE` for added naming or association clauses (**VERIFY**). Wire format generation: Go structs to JSON Schema to Dart (protobuf and gRPC rejected for dependency weight in the extension, **VERIFY**).
1. **Restructure `core`.**
   - Merge the `supervisor` module back as `core/supervisor`. Nothing is tagged yet, so this is cheap now.
   - Move `listen_unix.go` to `platform/ipc`.
   - Split `config` and `srs` out of the root package so the cheap set has no sing-box.
   - Rename `Engine` to `Instance`.
   - Add the dependency-rule checks to CI.
   - Gate: `gofmt`, `go vet`, `go test -race` incl. the build-tag run, cross-compile; macOS app unchanged.
2. **`platform` darwin parts and `platform/ipc`** from `macos/daemon`: `killswitch` (pf), `netbind`, `service`, `secrets`, `legacy`, `cmd/splitrouted`. The Swift app keeps working through them. Write the `killswitch` contract test suite here, before the Windows and Linux implementations exist.
3. **`bridge` and `wire`.** Decide the FFI shape (**VERIFY**): `dart:ffi` over c-shared versus gomobile. Measure binary size for desktop and iOS, with and without `srs`. Prototype `IngestList`.
4. **Dart data layer** (`store`, `domain`, `link`, `native`, `updater`): port the GRDB schema and 27 migrations to Drift (**VERIFY** a real current DB opens unchanged), snapshot builder, Auto Select, stats, subscriptions, update checks. Port the 98 Swift tests. Gate: golden snapshot JSON equals the Swift builder's for the same input.
5. **Flutter UI on macOS.** Replace Swift UI pages one area at a time. Freeze the Swift writer at cutover. Do not keep two store implementations alive long.
6. **Android** (~2 months): `VpnService`, gomobile `platform/mobile`, Play VPN declaration. VERIFY core (OpenVPN etc.) builds and runs on mobile.
7. **Windows** (~2 months): Windows Service, named pipe + ACL, Wintun, `IP_UNICAST_IF` for probes and DoH bootstrap, WFP kill switch, installer, signing (SmartScreen), updater. Test: Windows 11 ARM VM (UTM/Parallels), build `windows/arm64` + `windows/amd64`, final leak and kill-switch checks on real hardware.
8. **Linux** (~1-2 months): systemd service, nftables kill switch, netlink routes, packaging.
9. **iOS** (~3 months, last): paid Apple account, Swift extension target, memory limit in the extension (VERIFY sing-box fits), App Store VPN review. Same account then enables the macOS Network Extension (replaces pf and the darwin kill switch, probe rework).

## Estimate

About 10-14 months solo for all five. Windows first if you want one extra platform soon: Wails (Go + web UI) is the cheaper route for Windows alone (~3-5 months). Flutter pays off at three or more platforms.

## Open questions

- FFI vs gomobile for desktop, and whether the bridge may link `common/srs` (size on iOS).
- Does the engine's OpenVPN part run on mobile?
- Background work when the app is closed (subscription updates, Auto Select, list refresh). Flutter background execution is weak (iOS `BGTask`), and the extension cannot see the Dart DB. If Auto Select must run with the app closed, its policy has to move into the supervisor as snapshot data. Decide before the Dart port.
- Snapshot size with large lists: reference by hash instead of inline?
- Store policy for VPN apps in target regions (App Store, Play).
- Windows signing: certificate or Azure Trusted Signing (cost).
- Signing scheme for lists and app updates (minisign vs cosign) and key custody.
