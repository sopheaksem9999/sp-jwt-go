# Commands (run in `projects/sp-jwt-go`)

```bash
go build ./...
go test ./...                       # full suite
go test ./guards/...                # one package
go test -run TestName ./...         # one test
go vet ./...                        # must be clean
gofmt -l .                          # must print nothing
```

Contract gate: `scripts/contract_gate.sh [--dry-run] [step ...]` (steps `auth verify sessions mfa otp account oauth dart`, or `all`, the default) builds `internal/testapp/contract`, starts it on a free port with every `CONTRACT_*=1` flag, and runs the unmodified JS and Dart client suites against it. The clients live in `$SP_CLIENTS_DIR` (default `../sp-nodejs`); run `pnpm install` / `dart pub get` there first. A step that cannot run is a failure. The JS `otp` wrong-code test is reported `KNOWN` (expects 422, PHP and Go answer 401); the clients are never edited. Needs `go node pnpm dart python3 curl`.

PHP interop tests (`interop/`) need `php` and `../sp-jwt-auth/vendor`; without them they skip. Live migration tests (`migrations/migrations_live_test.go`) always run on SQLite and add PostgreSQL and MariaDB/MySQL with `SP_JWT_TEST_PG_URL` / `SP_JWT_TEST_MYSQL_URL` (throwaway databases).

Console (all prefixed `sp-jwt:`, each also `sp-jwt-auth:*`): `validate [--json]`, `keys --generate|--rotate|--retire|--revoke`, `jwks`, `install`, `setup`, `prune`, `prune-devices`, `mcp`.
