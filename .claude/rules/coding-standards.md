# Coding standards

- Go 1.27+, `gofmt` clean, `go vet ./...` clean. Return errors, wrap with context; no `panic` on request paths. Error text names config keys, never values.
- TDD: failing test first. Tests sit next to the code (`*_test.go`); framework tests use the `laraveltest` helpers and `internal/testapp`.
- Behavior parity beats elegance: check the PHP implementation and the JS/Dart clients before choosing semantics. Record deliberate deviations in `../../docs/go/jwt-go/laravel-go-compat.md` (known-deviations table) and mark client-visible ones.
- Secrets are never logged, printed or returned. Compare with `crypto/subtle`. No secret, token or key in a log line, error string, `String()` output or response body.
- Harness-only code stays under `internal/testapp`.
- The package is public-facing: no internal client or brand names in code, tests or docs.
- Pin the `go.laravel.com` version exactly; do not change the `go.mod` module path (it matches the GitHub remote). Never create, move or delete tags by hand; `.github/workflows/release.yml` does it.
- Git: work on `develop`, commit messages end with the co-author trailer; merge locally; do not push or `git pull` unless asked.
- Update the matching spec doc in `../../docs/go/jwt-go/` and the CRM task when behavior or scope changes.
