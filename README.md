# sp-jwt-go

JWT authentication for [Laravel for Go](https://laravel.com/go/docs/installation): short-lived access tokens, rotating opaque refresh tokens, JWKS, and opt-in modules for MFA/OTP, passwordless first-factor OTP, API keys, devices, sessions, an OAuth 2.0 server, and external identities.

It is the Go counterpart of [`sopheak/sp-jwt-auth`](https://packagist.org/packages/sopheak/sp-jwt-auth) and speaks the same wire contract, so the existing JS and Dart/Flutter client SDKs work against both backends.

- **Module:** `github.com/sopheaksem9999/sp-jwt-go`
- **Repository:** [github.com/sopheaksem9999/sp-jwt-go](https://github.com/sopheaksem9999/sp-jwt-go)
- **PHP package (contract owner):** [packagist.org/packages/sopheak/sp-jwt-auth](https://packagist.org/packages/sopheak/sp-jwt-auth)
- **Rust counterpart:** [github.com/sopheaksem9999/sp-jwt-rust](https://github.com/sopheaksem9999/sp-jwt-rust)
- **JS / TS SDK:** [`@sokpheak/sp-jwt-auth`](https://www.npmjs.com/package/@sokpheak/sp-jwt-auth)
- **Dart / Flutter SDK:** [`sp_jwt_auth`](https://pub.dev/packages/sp_jwt_auth)

---

## Requirements

- **Go:** 1.27+
- **Laravel for Go:** `go.laravel.com v0.3.0` (beta, `0.x`: pin the exact version and re-check on every upgrade)

## Installation

```bash
go get github.com/sopheaksem9999/sp-jwt-go
```

`go get` resolves a released version (a `vX.Y.Z` tag created by the release workflow). To try an unreleased commit from a checkout, use a `replace` directive in your application's `go.mod`:

```go
require github.com/sopheaksem9999/sp-jwt-go v0.0.0

replace github.com/sopheaksem9999/sp-jwt-go => ../sp-jwt-go
```

The database is the application's own connection (SQLite, PostgreSQL, MySQL/MariaDB through Laravel for Go). The package ships PHP-named migrations that are no-ops on a database PHP already migrated.

### Modules

Every module is off by default. Turn one on with its option, its `SP_JWT_*_ENABLED` variable, or both.

| Module | Option | Environment switch | What it provides |
|---|---|---|---|
| JWT and JWKS | built in | `SP_JWT_JWKS_ENABLED` (default `true`) | JWT signing/verification, `AuthenticateJwt`, scope middlewares, JWKS route, `sp-jwt:keys`, `sp-jwt:jwks` |
| Token endpoints | built in | `SP_JWT_TOKEN_ENDPOINTS_ENABLED` | `POST /{prefix}/token/refresh` and `/token/revoke` |
| MFA and TOTP | `WithMFA()` | `SP_JWT_MFA_ENABLED`, `SP_JWT_TOTP_ENABLED` | Challenge, OTP and TOTP brokers via `Package.MFA()` |
| First-factor OTP | `WithFirstFactorOTP(resolver)` | `SP_JWT_FFOTP_ENABLED` | Passwordless sign-in routes and rate policy |
| Sessions | `WithSessions()` | `SP_JWT_SESSION_ROUTES_ENABLED` | Session list and revoke routes, `NewDeviceLogin` event |
| Devices | `WithDevices(...)` | `SP_JWT_DEVICES_ENABLED` | Anonymous device registration, credential exchange, device guards |
| Account security | `WithAccountSecurity()` | `SP_JWT_PASSWORD_RESET_ENABLED`, `SP_JWT_EMAIL_VERIFICATION_ENABLED` | Password reset and email verification brokers via `Package.Account()` |
| API keys | `WithAPIKeys()` | `SP_JWT_API_KEYS_ENABLED` | Scoped, IP-allowlisted keys, `AuthenticateApiKey` and scope middlewares |
| OAuth server | `WithOAuthServer()` | `SP_JWT_OAUTH_SERVER_ENABLED` | Authorization code + PKCE, client credentials, refresh, device code, token exchange, revoke, introspect |
| External identities | `WithExternalIdentities()` | `SP_JWT_EXTERNAL_IDENTITIES_ENABLED` | External identity linking and encrypted provider token storage |

---

## Quick Start

List the package in your application's options and protect routes with `AuthenticateJwt`:

```go
import (
    "context"

    spjwt "github.com/sopheaksem9999/sp-jwt-go"
    "github.com/sopheaksem9999/sp-jwt-go/token"
    laravel "go.laravel.com"
    "go.laravel.com/config"
    "go.laravel.com/routing"
    "go.laravel.com/web"
)

// User is your application's user. It satisfies auth.Authenticatable.
type User struct{ ID, Email string }

func (u User) AuthIdentifier() string  { return u.ID }
func (User) AuthPassword() string      { return "" }
func (User) AuthRememberToken() string { return "" }

// users is the SubjectResolver. FindByID returns nil, nil for an unknown id (a 401).
type users map[string]User

func (u users) FindByID(_ context.Context, id string) (*User, error) {
    found, ok := u[id]
    if !ok {
        return nil, nil
    }
    return &found, nil
}

var jwt = spjwt.New(spjwt.WithSubjectResolver[User](users{"1": {ID: "1", Email: "ada@example.test"}}))

func Options() laravel.Options {
    return laravel.Options{
        Packages: []laravel.Package{jwt},
        Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
            // Issue a token pair after you have checked the credentials.
            route.Post("/login", func(req *web.Request) *web.Response {
                svc, err := jwt.Tokens()
                if err != nil {
                    return web.JSON(map[string]string{"message": "Server error."}).WithStatus(500)
                }
                pair, err := svc.Issue(req.Context(), token.IssueRequest{UserType: "App\\Models\\User", UserID: "1", Scopes: []string{"profile"}})
                if err != nil {
                    return web.JSON(map[string]string{"message": "Server error."}).WithStatus(500)
                }
                return web.JSON(map[string]string{"access_token": pair.AccessToken, "refresh_token": pair.RefreshToken})
            })
            // Only a valid access token reaches the handler.
            route.Middleware(spjwt.AuthenticateJwt[User](jwt)).Get("/me", func(req *web.Request) *web.Response {
                u := req.User[User]()
                return web.JSON(map[string]string{"id": u.ID, "email": u.Email})
            })
        }},
    }
}
```

This is the code of [`examples/basic`](https://github.com/sopheaksem9999/sp-jwt-go/tree/develop/examples/basic), which is compiled and tested with the package (a trimmed copy: the example also has a `main` and a test).
Then bootstrap keys, migrations, and validate your configuration:

```bash
go run . sp-jwt:install --keys
go run . migrate
go run . sp-jwt:validate
```

Configuration is read from `SP_JWT_*` environment variables mirroring `sopheak/sp-jwt-auth` (`SP_JWT_ISSUER`, `SP_JWT_ALGORITHM`, `SP_JWT_ACTIVE_KID`, `SP_JWT_REFRESH_HASH_KEY`, `SP_JWT_TOKEN_ENDPOINTS_ENABLED`, etc.). `Register` reads configuration only, never touches the database, and fails startup with an error that names the key, never the value.

---

## Core Architecture & Modules

### Guard & Middlewares

- **Guard:** `spjwt.AuthenticateJwt[U](pkg)` is a Laravel for Go request guard, so `r.User[U]()`, `auth.Can` and `client.ActingAs` work. Every refusal, a device subject included, is a plain `401`.
- **Scopes:** `RequireScope` (all scopes) and `RequireAnyScope` (any scope) read the verified claims (`spjwt.ClaimsFrom(ctx)`). Put `AuthenticateJwt` before them. API key and device variants exist (`RequireApiKeyScope`, `RequireDeviceScope`, and the `Any` forms).
- **Other guards:** `AuthenticateApiKey`, `AuthenticateDevice`, `AuthenticateUserOrDevice`, `AuthenticateOAuthToken` (with `RequireOAuthScope`, `RequireAnyOAuthScope`, `RequireOAuthClient`; the OAuth scope match is exact, `*` is not a wildcard, as in PHP).

### Signing Keys & JWKS

- Supported algorithms (`SP_JWT_ALGORITHM`): `RS256` (default), `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`. `HS*` and `none` are rejected.
- The active key comes from `SP_JWT_ACTIVE_KID` plus `SP_JWT_PRIVATE_KEY_PATH` / `SP_JWT_PUBLIC_KEY_PATH` (or inline PEM in `SP_JWT_PRIVATE_KEY` / `SP_JWT_PUBLIC_KEY`). Retired keys (`SP_JWT_PREVIOUS_KIDS` with `SP_JWT_PREVIOUS_KEY_PATHS`) keep verifying and stay in the JWKS; leaked keys (`SP_JWT_COMPROMISED_KIDS`) are rejected and omitted.
- JWKS is served at `SP_JWT_JWKS_ROUTE` (default `/.well-known/sp-jwt-auth/jwks.json`).

### Refresh Tokens & Token Endpoints

- `Package.Tokens()` returns the token service: short-lived JWT access tokens and opaque refresh tokens stored as `HMAC-SHA256(secret, hash_key)` (`SP_JWT_REFRESH_HASH_KEY`, at least 32 bytes).
- Rotation is single-flight. Presenting a used token with its valid secret triggers reuse detection and applies `SP_JWT_REUSE_DETECTION` (`revoke_session` by default).
- Pass `WithSubjectResolver` so refresh can look up the account.
- With `SP_JWT_TOKEN_ENDPOINTS_ENABLED=true`, the routes `POST /{prefix}/token/refresh` and `/token/revoke` (default prefix `auth`) support `body`, `cookie` and `both` refresh transports, double-submit CSRF (`sp_csrf` / `X-SP-CSRF`), and optional `sp-laravel-api` error envelopes (opt-in, never the default).

### Optional Modules

- **MFA (`WithMFA`):** challenge, OTP and TOTP brokers for host-owned 2FA routes; TOTP secrets are AES-256-GCM encrypted with `SP_JWT_TOTP_ENCRYPTION_KEY` and readable by PHP.
- **First-factor OTP:** `POST /otp/request`, `/otp/resend`, `/otp/resend-by-destination`, `/otp/verify` with multi-bucket rate limiting (needs a shared `CACHE_STORE` across instances).
- **Sessions:** `GET /auth/sessions`, `DELETE /auth/sessions`, `DELETE /auth/sessions/devices/{deviceId}`, `DELETE /auth/sessions/{sessionId}`.
- **Account security and API keys:** `Package.Account()` and `Package.APIKeys()` (`<prefix>_<env>_<public_id>.<secret>`).
- **Devices:** `POST /auth/devices` and `POST /auth/devices/token`, with optional attestation (`WithAttestation`).
- **OAuth server:** `POST /oauth/token`, `/oauth/revoke`, `/oauth/introspect`, and `/oauth/device_authorization` when the device grant is enabled.
- **External identities:** `Package.ExternalIdentities()`; provider tokens are stored only when asked and encrypted with `APP_KEY`.

---

## Console Commands (`sp-jwt:*`)

Every command is also registered under its PHP name `sp-jwt-auth:*` with the same flags.

| Command | Description |
|---|---|
| `sp-jwt:validate [--json]` | Checks keys, hash keys, store, and enabled modules (exits `1` on errors) |
| `sp-jwt:keys --generate \| --rotate \| --retire --kid \| --revoke --kid` | Manages signing keypairs (prints the `.env` lines, never edits `.env`) |
| `sp-jwt:jwks [--output --pretty --active-only]` | Prints the public key set |
| `sp-jwt:install [--keys]` / `sp-jwt:setup` | Generates keys, writes a missing refresh hash key to `.env`, and explains guard wiring |
| `sp-jwt:prune [--expired-days --revoked-days --chunk --dry-run]` | Prunes expired/revoked token rows in chunks |
| `sp-jwt:prune-devices [--inactive-days --chunk --dry-run]` | Prunes inactive device rows |
| `sp-jwt:mcp` | Runs the read-only stdio MCP server (`validate`, `jwks`, `config` tools) |

---

## License

MIT, see [LICENSE](LICENSE).
