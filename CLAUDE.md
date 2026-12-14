# Claude Code Instructions — sp-jwt-go

Entrypoint. Project context lives in `.claude/rules/`; read what your task needs:

- `.claude/rules/project-context.md` — what this package is, contract owners, repo map, spec location, modules
- `.claude/rules/architecture.md` — layers, store abstraction, request guards, config (Laravel for Go findings)
- `.claude/rules/commands.md` — build / test / vet / contract-gate commands
- `.claude/rules/coding-standards.md` — conventions, testing, git and security rules

## Working Rules
- **PHP wins.** `../sp-jwt-auth` (PHP) and the clients `../sp-nodejs/sp-jwt-auth-js` and `../sp-nodejs/sp-jwt-auth-dart` are the contract. If the Go spec in `../../docs/go/jwt-go/` disagrees, follow PHP/JS/Dart and fix the doc.
- Any change to a route, header, cookie, claim, `error_code` or response shape is a contract change: update `../../docs/go/jwt-go/non-breaking-client-contract.md` and keep the contract gate green. Record deliberate deviations in `../../docs/go/jwt-go/laravel-go-compat.md`.
- Use Laravel for Go facilities (request guards, `crypt`, schema builder migrations, `app.Bare`, events, schedule) before hand-rolling. Docs: https://laravel.com/go/docs/installation
- Small diffs, follow existing patterns, TDD (failing test first). Run the commands in `commands.md` before committing.
- Never `git pull` here; merge locally, never push without being asked.
- Never read, print or commit `.env*`, tokens or keys.
- No internal client or brand names anywhere (this package is public).
- Track work in the CRM SPAPI space per `../../.agents/rules/task-tracking.md`; plans live in `../../docs/superpowers/plans/`.
