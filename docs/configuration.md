---
title: Configuration
description: Database storage, signing keys, token lifetime, and refresh transport settings.
---

# Configuration

The package reads the application's environment into `Config` when it registers. It uses the app's database connection by default. To use in-memory storage with `APP_ENV=local`, `testing`, `dev`, or `development`, set `SP_JWT_STORE=memory`; other environments refuse it.

## Signing and storage

| Setting | Purpose |
| --- | --- |
| `SP_JWT_ISSUER` | Token issuer. Falls back to `APP_URL`. |
| `SP_JWT_AUDIENCE` | Expected audience when configured. |
| `SP_JWT_ALGORITHM` | Signing algorithm. Defaults to `RS256`. |
| `SP_JWT_ACTIVE_KID` | Identifier of the active signing key. Falls back to `SP_JWT_KEY_ID`. |
| `SP_JWT_PRIVATE_KEY_PATH`, `SP_JWT_PUBLIC_KEY_PATH` | Paths to the active key pair. |
| `SP_JWT_PRIVATE_KEY`, `SP_JWT_PUBLIC_KEY` | Inline PEM alternative to the paths (Go only). |
| `SP_JWT_REFRESH_HASH_KEY` | Independent key used to hash refresh token secrets. Use at least 32 bytes. |
| `SP_JWT_ACCESS_TTL_MINUTES` | Access token lifetime. Defaults to 15 minutes. |
| `SP_JWT_REFRESH_TTL_DAYS` | Refresh token lifetime. Defaults to 60 days. |
| `SP_JWT_STORE` | `database` (default) or `memory` (tests and local only). |

Set signing and hash keys through your deployment's secret configuration. Keep database timestamps in UTC when sharing JWT tables with the PHP package. Retired keys go in `SP_JWT_PREVIOUS_KIDS` with `SP_JWT_PREVIOUS_KEY_PATHS` (`kid=public-key-path,...`); leaked keys go in `SP_JWT_COMPROMISED_KIDS`. For key rotation and JWKS inspection, see [Console commands](./console-commands).

## OAuth server

| Setting | Default | Effect |
| --- | --- | --- |
| `SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY` | `false` | Default (like PHP): revoking a refresh token revokes only that row, and replaying a retired refresh token answers `invalid_grant` without revoking anything. Set `true` for the stricter mode: revoking a refresh token, or replaying a retired one with its valid secret, revokes the whole grant (every refresh and access token of its family) and dispatches `OAuthRefreshReuseDetected`. |

## Refresh and JWKS

| Setting | Default | Effect |
| --- | --- | --- |
| `SP_JWT_TOKEN_ENDPOINTS_ENABLED` | `false` | Mounts token refresh and revoke endpoints. |
| `SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX` | `auth` | Prefix for token endpoints. |
| `SP_JWT_REFRESH_TRANSPORT` | `body` | Accepts `body`, `cookie`, or `both`. |
| `SP_JWT_REFRESH_COOKIE_SECURE` | `true` | Sets the refresh cookie's Secure attribute. Keep this enabled over HTTPS. |
| `SP_JWT_JWKS_ENABLED` | `true` | Publishes the JWKS. |
| `SP_JWT_JWKS_ROUTE` | `/.well-known/sp-jwt-auth/jwks.json` | Public signing-key discovery endpoint. |
| `SP_JWT_SCHEDULE_PRUNE` | `false` | Runs `sp-jwt:prune` and `sp-jwt:prune-devices` daily. Needs a shared `CACHE_STORE` (`database` or `redis`). |

In `both` mode a nonempty body token takes precedence. Requests that use the refresh cookie must echo the `sp_csrf` cookie in the `X-SP-CSRF` header. For a cookie transport, set CORS `Paths` to cover `auth/*`, `otp/*`, `oauth/*`, and `.well-known/*`, and expose `X-SP-CSRF` and `Retry-After`.
