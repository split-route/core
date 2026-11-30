# CLAUDE.md

`split-route/core`: the rewrite of the engine library. Stateless: no DB, no UI, no OS firewall code, no scheduling.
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

## Rules

- `rules`, `lists`, `ruleset`, `importers/...`, `config` and `status` must not import sing-box. `internal/depcheck`
  enforces it.
- Root `core` must never import `supervisor`.
- Importers and parsers are fail-closed and take untrusted input: every bug fix gets a table test, parsers get a
  fixture copied from real output, and new parsers get a fuzz test.
- American English in code, comments, commit messages and log strings.

## Verify

```sh
gofmt -l . && go vet ./... && go test -race ./...
T=with_gvisor,with_quic,with_utls,with_wireguard,with_openvpn,with_openconnect
go vet -tags $T ./... && go test -race -tags $T ./...
```

sing-box registers protocols by build tag: apps build with `config.RequiredTags`. Anything that starts an instance in a test needs the tags.
