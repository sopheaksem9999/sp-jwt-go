---
title: Modules
description: Options, runtime switches, and Laravel for Go host responsibilities.
---

# Modules

Every optional module is off by default. Enable it with its option, its environment switch, or both, then set its runtime configuration.

| Area | Option | Runtime wiring |
| --- | --- | --- |
| JWT and JWKS | built in | Configure signing keys and attach `AuthenticateJwt` to protected routes. |
| Token refresh and revoke | built in | Enable `SP_JWT_TOKEN_ENDPOINTS_ENABLED` and register a `SubjectResolver`. The default endpoints are `POST /auth/token/refresh` and `POST /auth/token/revoke`. |
| MFA and authenticator apps | `WithMFA()` | Enable `SP_JWT_MFA_ENABLED` and supply an OTP sender (`WithOTPSender`). Enable `SP_JWT_TOTP_ENABLED` and set the dedicated TOTP encryption key for authenticator enrollment. Your app owns the routes; use `Package.MFA()`. |
| First-factor OTP | `WithFirstFactorOTP(resolver)` | Enable `SP_JWT_FFOTP_ENABLED`; supply the user resolver and an OTP sender for passwordless flows. Use a shared `CACHE_STORE` across instances. |
| Email verification and password reset | `WithAccountSecurity()` | Enable `SP_JWT_PASSWORD_RESET_ENABLED` or `SP_JWT_EMAIL_VERIFICATION_ENABLED` and set `WithPasswordResetSender` / `WithEmailVerificationSender`. Your app owns the routes and account changes; use `Package.Account()`. |
| API keys | `WithAPIKeys()` | Enable `SP_JWT_API_KEYS_ENABLED`. Use `AuthenticateApiKey` before `RequireApiKeyScope`. |
| Sessions | `WithSessions()` | Enable `SP_JWT_SESSION_ROUTES_ENABLED`. Add a rate limit with `WithSessionMiddleware`. |
| Devices | `WithDevices(...)` | Enable `SP_JWT_DEVICES_ENABLED`. Use `AuthenticateDevice` or `AuthenticateUserOrDevice` for routes that accept device identities; bind attestation with `WithAttestation`. |
| OAuth server | `WithOAuthServer()` | Enable `SP_JWT_OAUTH_SERVER_ENABLED` and configure your clients and consent flow. Guard resource routes with `AuthenticateOAuthToken` then `RequireOAuthScope`, `RequireAnyOAuthScope` or `RequireOAuthClient`. The consent screen is host code: `Package.OAuth().Consents()` records what a user granted (`HasConsent`, `RememberConsent`, `RevokeConsent`), and approving with `Consent{Remember: true}` records it. Replace the repository with `WithOAuthConsentRepository`. Device authorization and token exchange have separate switches (`SP_JWT_OAUTH_DEVICE_ENABLED`, `SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED`). |
| External identities | `WithExternalIdentities()` | Enable `SP_JWT_EXTERNAL_IDENTITIES_ENABLED`. Your app owns the provider login and account linking flow; use `Package.ExternalIdentities()`. |

Use [Configuration](./configuration) for the common settings and `sp-jwt:validate` to check the enabled modules. Custom response envelopes register with `WithEnvelope(name, envelope)`; the `sp-laravel-api` envelope is opt-in and never the default.
