# Split Route core

The engine library behind the Split Route apps. It stores nothing and has no UI: apps own storage, schedules,
secrets and platform glue. It runs inside privileged processes, so correctness and safety beat features.

Status: rewrite in progress. The engine the macOS app uses today is
[`split-route/legacy-core`](https://github.com/split-route/legacy-core). Code moves here package by package, with its
tests, and the plan is in `PLAN.md`.

| Package | Role | Imports sing-box |
|---|---|---|
| `rules` | Entry types and syntax, parsing, validation, actions | no |
| `lists` | List files, hosts files, domain sets, limits | no |
| `ruleset` | One list as sing-box rule-set files, written in place | no |
| `config` | `Config` and its validation, `Build` (Config to a sing-box config, pure and deterministic), chain and endpoint checks, `RuleSpec` | no |
| `srs` | Rules and rule-sets to sing-box's binary format and back | yes |
| `core` | `Instance`: one sing-box instance, `RouteTest`, session drivers, stats tracker | yes |
| `supervisor` | Desired state in, running instance out; `supervisor/api` is the gRPC control API | via core |
| `platform/...` | Per-OS code: `ipc` (peer-authenticated socket), `killswitch`, `netbind`, `legacy` | no |
| `cmd/splitrouted` | The desktop daemon | yes |
| `status` | What a running instance reports: tunnel states, challenges, events, traffic counters | no |
| `importers/...` | Share links, `.ovpn` and sing-box JSON to tunnel options, fail-closed | no |

Licensed GPL-3.0-or-later (see `LICENSE`). sing-box and its libraries carry the same license, with its own
additional terms: read them before shipping.
