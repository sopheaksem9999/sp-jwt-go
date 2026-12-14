# Agent Instructions — sp-jwt-go

Go library package `github.com/sopheaksem9999/sp-jwt-go`: the Laravel for Go port of the PHP package `sopheak/sp-jwt-auth`. It lives in the sp-package workspace (`projects/sp-jwt-go`) as its own git repo.

Start here (keep context lean, load only what your task needs):

- **Always read first:** [`CLAUDE.md`](CLAUDE.md) (entrypoint and working rules)
- **Read when relevant:**
  - [`.claude/rules/project-context.md`](.claude/rules/project-context.md): what this package is, contract owners, repo map, spec location
  - [`.claude/rules/architecture.md`](.claude/rules/architecture.md): layers, store abstraction, request guards, config
  - [`.claude/rules/commands.md`](.claude/rules/commands.md): build, test, vet, contract-gate commands
  - [`.claude/rules/coding-standards.md`](.claude/rules/coding-standards.md): conventions, testing, git and security rules
  - [`docs/`](docs/index.md): the public VitePress guide (getting started, configuration, modules, commands, differences from PHP)

## Key facts

- **PHP wins.** `../sp-jwt-auth` and the clients `../sp-nodejs/sp-jwt-auth-js` and `../sp-nodejs/sp-jwt-auth-dart` are the contract. Deviations are listed in `../../docs/go/jwt-go/laravel-go-compat.md`.
- Pinned: Go 1.27+, `go.laravel.com v0.3.0` (beta, `0.x`). Re-check the framework notes on every upgrade.
- The `go.mod` module path (`github.com/sopheaksem9999/sp-jwt-go`) matches the GitHub remote; do not change it. Releases are automated by `.github/workflows/release.yml`: never create, move or delete a tag by hand.
- The package is public: no internal client or brand names in code, tests or docs.
- Never read, print or commit `.env*`, tokens or keys.
- Never `git pull`; merge locally, never push without being asked.

## Commands

```bash
go build ./...
go vet ./...
gofmt -l .                  # must print nothing
go test ./...
scripts/contract_gate.sh --dry-run
```

See `.claude/rules/commands.md` for the full list, including the contract gate and live database tests.
