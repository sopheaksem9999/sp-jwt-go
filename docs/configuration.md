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

## First-factor OTP

The routes need `SP_JWT_FFOTP_ENABLED=true`, `WithFirstFactorOTP(resolver)` and `WithOTPSender(sender)`. Names and defaults match PHP: `SP_JWT_FFOTP_ROUTE_PREFIX` (`otp`), `_DIGITS` (6), `_TTL_MINUTES` (5), `_MAX_ATTEMPTS` (5), `_RESEND_COOLDOWN_SECONDS` (60), `_LIMIT_REQUEST_DESTINATION` (5), `_LIMIT_REQUEST_IP` (20), `_LIMIT_VERIFY_IP` (30), `_LIMIT_DECAY_MINUTES` (60).

PHP's independent rate policies (`limits.send_per_destination`, `send_per_ip`, `sms_per_project`, `verify_per_ip`) are config arrays there. Go reads each from one variable, `max_attempts:decay_seconds` (the decay is optional and defaults to 60; both are at least 1). An unset variable keeps the legacy count and shared window, and `sms_per_project` stays off.

| Setting | Bucket |
| --- | --- |
| `SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION` | Sends to one destination and channel. |
| `SP_JWT_FFOTP_POLICY_SEND_PER_IP` | Sends from one client address (IPv6 by `/64`). |
| `SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT` | All SMS sends of the application, whoever asks. |
| `SP_JWT_FFOTP_POLICY_VERIFY_PER_IP` | Verifications from one client address. |

A malformed value stops startup naming the key. A sender that also implements `ffotp.DeliveryAwareSender` (`Deliver(ctx, destination, channel, code) (ffotp.DeliveryResult, error)`) is called through `Deliver`: an unsuccessful result removes the challenge, dispatches `OtpDeliveryFailed` and answers `502` with `{"message": failure_reason}`. A plain `Send` that returns an error does the same rollback and dispatch, and the error answers `500`. A delivery that worked dispatches `OtpCodeSent` (its `Delivery` is nil for a plain sender). Both events carry ids, the channel and the provider result only, never the code; for a sender that raised, the failure reason is the error's Go type, not its text. Test mode delivers nothing and dispatches neither.

## OAuth server

| Setting | Default | Effect |
| --- | --- | --- |
| `SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY` | `false` | Default (like PHP): revoking a refresh token revokes only that row, and replaying a retired refresh token answers `invalid_grant` without revoking anything. Set `true` for the stricter mode: revoking a refresh token, or replaying a retired one with its valid secret, revokes the whole grant (every refresh and access token of its family) and dispatches `OAuthRefreshReuseDetected`. |
| `SP_JWT_OAUTH_LEGACY_RESPONSES` | `false` | Keeps the pre-0.1.25 PHP response shapes while clients migrate. Failures become framework bodies: `401 {"message"}` for invalid client, invalid grant, access denied, pending, slow down and expired token, `500 {"message":"Server Error"}` for unsupported grant type, invalid scope, invalid request and a malformed token (no `WWW-Authenticate`). Introspection answers the camelCase members `active, clientId, userType, userId, grantType, scopes, claims, tokenId, expiresAt` (an ISO date) instead of RFC 7662. Client authentication stays required. |

### MCP connectors

All off by default. They let OAuth clients that register themselves, such as MCP connectors, use this server.

| Setting | Default | Effect |
| --- | --- | --- |
| `SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT` | unset | URL of your consent page. Set it to serve the RFC 8414 metadata at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`. |
| `SP_JWT_OAUTH_DCR_ENABLED` | `false` | Serve RFC 7591 registration at `POST /{prefix}/register`. An anonymous caller gets a public PKCE client with the authorization code and refresh grants. |
| `SP_JWT_OAUTH_DCR_ALLOWED_SCOPES` | empty | Comma-separated. The most a registered client can be granted. |
| `SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS` | empty | Comma-separated. Empty allows any HTTPS or loopback redirect URI. |
| `SP_JWT_OAUTH_DCR_RATE_LIMIT_PER_MINUTE` | `10` | Registrations per client address. Needs a shared `CACHE_STORE` when more than one instance runs. |
| `SP_JWT_OAUTH_RESOURCES` | empty | Comma-separated RFC 8707 resource URIs that tokens may be bound to. |
| `SP_JWT_OAUTH_REQUIRE_RESOURCE` | `false` | Every grant must name a resource. |
| `SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES` | `false` | Ignore requested scopes, instead of refusing them, for a client that lists none. |

Resource binding needs the `2026_12_22_000001_add_resource_to_sp_oauth_tables` migration: run `migrate` before setting either resource variable. While both are unset, `resource` is ignored and the column is not written.

Your consent page must carry `resource` from the authorization request into `AuthorizationParams.Resource`. A resource server compares `Principal.Resource` with its own URI.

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
