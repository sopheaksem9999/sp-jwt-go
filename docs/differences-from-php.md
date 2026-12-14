---
title: Differences from PHP
description: What changes when an application moves from SP JWT Auth for PHP to Laravel for Go.
---

# Differences from PHP

The Go package follows the PHP package's wire contract for shared flows. The same database, signing keys, and hash keys serve both implementations, and `migrate` is a no-op on a PHP-migrated database. When migrating an app, verify the routes and modules you use against your existing JavaScript, Dart, or Flutter clients.

| Area | Laravel for Go wiring |
| --- | --- |
| Registration | Add `spjwt.New(...)` to `laravel.Options.Packages`. |
| Auth guard | Attach `spjwt.AuthenticateJwt[U](pkg)` and read `r.User[U]()` in the route handler. |
| Settings | Use environment variables; PHP config arrays become comma-separated variables (`SP_JWT_PREVIOUS_KEY_PATHS`, `SP_JWT_LEGACY_HASH_KEYS`, `SP_JWT_FFOTP_PURPOSES`, and others). |
| Console | Run `sp-jwt:*` commands through the Go application; the PHP `sp-jwt-auth:*` names are aliases. |
| User lookup | Implement `SubjectResolver[U]` and pass it with `WithSubjectResolver`. |
| OAuth consent | PHP's `OAuthConsentRepository` is a container service; Go has the `oauth.ConsentRepository` interface (`Package.OAuth().Consents()`, replace with `WithOAuthConsentRepository`). Consent screens and the authorization endpoint stay host code in both. PHP's `sp.oauth*` middleware aliases are `AuthenticateOAuthToken`, `RequireOAuthScope`, `RequireAnyOAuthScope` and `RequireOAuthClient`. |
| Optional modules | Enable the matching option or `SP_JWT_*_ENABLED` switch. |
| Schedule | `SP_JWT_SCHEDULE_PRUNE` runs the prune commands daily when you want Go to schedule them (off by default, needs a shared `CACHE_STORE`). |

## Client-visible differences

| Area | Difference |
| --- | --- |
| OAuth refresh revoke | Same as PHP by default: revoking a refresh token revokes that one row, and a replayed retired token is just `invalid_grant`. The revoke also verifies the refresh token secret (PHP matches the public id alone). Set `SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY=true` to opt in to family revocation: revoke and replay then revoke the whole grant and the paired access token. |
| JS client OTP wrong code | The PHP package and this port answer `401` for a wrong first-factor OTP code; the JS client maps `422` to `invalid_code`. The client needs a one-line upstream change (see the workspace compat notes); the contract gate keeps this as a known item. |
| API keys | A PHP key row without expiry still validates. Creating a never-expiring key is refused unless `SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES` is set, and `sp-jwt:validate` warns about it. Rotation refuses revoked, expired, or unknown keys. |
| Sessions | The session id must be a lowercase canonical UUID (uppercase is `404`), and the list is capped at 500. |
| First-factor OTP policies | The PHP `limits.*` policy arrays are read from `SP_JWT_FFOTP_POLICY_*` variables (`max_attempts:decay_seconds`), see [Configuration](./configuration). The MFA OTP broker does not dispatch `OtpCodeSent` or `OtpDeliveryFailed` yet. |
| First-factor OTP | A locked destination answers `429` until its code expires, and `Retry-After` seconds differ because the limiter is a token bucket. A failed delivery keeps its quota. |
| Devices | Device tokens carry an extra `subject` claim that PHP ignores. Attestation fails closed and is capped at 8 KiB and 5 s. |
| MySQL/MariaDB | Secret and id lookups are exact (binary); PHP follows the column collation. |

## Not ported

- First-factor OTP delivery events and policy arrays (the host binds a resolver and sender instead).

Review your schema before pointing both implementations at the same database. On MySQL/MariaDB a Go-created database uses `datetime(6)` where PHP uses `timestamp` (the framework schema builder cannot create `timestamp`); every other column type matches. PHP reads both. Run [validation](./console-commands) in the target app before switching traffic.

The full deviations table, the env mapping, and the cutover runbook live in the workspace compatibility notes at `docs/go/jwt-go/laravel-go-compat.md`. For Laravel PHP, see the [PHP guide](/getting-started/overview).
