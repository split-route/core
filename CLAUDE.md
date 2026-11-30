# CLAUDE.md

`split-route/core`: the rewrite of the engine library. Stateless: no DB, no UI, no OS firewall code, no scheduling.
The old engine is `split-route/legacy-core` (fixes only); code is moved from it package by package, with its tests,
never rewritten from scratch (the tests carry the security rules).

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
```
