# Project context

`sp-jwt-go` is a Laravel for Go package (`laravel.Package`) that ports the PHP package `sopheak/sp-jwt-auth`: JWT access tokens, rotating opaque refresh tokens, JWKS, MFA/OTP, API keys, devices, sessions, OAuth server mode and external identities. Existing JS/Dart/Flutter clients must work unchanged.

- Stack: Go 1.27+ (`go 1.27.5` in `go.mod`), `go.laravel.com v0.3.0`, module `github.com/sopheaksem9999/sp-jwt-go`, package name `spjwt`. DBs (SQLite, PostgreSQL, MySQL/MariaDB) through the framework's `db` and `schema` packages.
- Contract owners: `../sp-jwt-auth` (PHP: `config/sp-jwt-auth.php`, service provider, `HasJwtTokens`) and the clients `../sp-nodejs/sp-jwt-auth-js`, `../sp-nodejs/sp-jwt-auth-dart`. They beat the Go docs on any conflict.
- Spec: `../../docs/go/jwt-go/` (`README`, `non-breaking-client-contract`, `laravel-go-compat`). `laravel-go-compat.md` holds the decisions, env mapping, command alias table, known-deviations table and the PHP to Go cutover runbook. CRM space: SPAPI.
- Sibling port: `../sp-jwt-rust` (same contract, same layout of docs).
- Options (`spjwt.New(...)`): `WithSubjectResolver`, `WithEnvelope`, `WithOTPSender`, `WithSessions`, `WithSessionMiddleware`, `WithMFA`, `WithFirstFactorOTP`, `WithDevices` (+ `WithAttestation`), `WithOAuthServer`, `WithAccountSecurity`, `WithEmailVerificationSender`, `WithPasswordResetSender`, `WithAPIKeys`, `WithExternalIdentities`. Every module is also switchable by its `SP_JWT_*_ENABLED` variable.
- Repo map: root `*.go` (`package.go`, `options.go`, `config.go`, `routes.go`, `guards.go`, one file per module accessor), `signing/`, `token/`, `cookie/`, `envelope/`, `handlers/`, `guards/`, `modules/{sessions,mfa,ffotp,account,apikeys,devices,oauth,external}`, `store/` (+ `memory/`, `sql/`), `migrations/`, `commands/`, `events/`, `totp/`, `interop/`, `testdata/` (PHP fixtures), `internal/{args,testapp}`, `scripts/contract_gate.sh`.
- Host wiring: list `spjwt.New(...)` in `laravel.Options.Packages`; protect routes with `spjwt.AuthenticateJwt[U](pkg)` (see `architecture.md`).
- The host bridges the verified user to its own types through `SubjectResolver[U]`; the package does not depend on `sp-api-go`.
