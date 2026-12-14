---
title: JWT Auth for Go
description: JWT authentication for Laravel for Go, from setup to production configuration.
---

# JWT Auth for Go

`sp-jwt-go` adds short-lived JWT access tokens, rotating refresh tokens, and JWKS to [Laravel for Go](https://laravel.com/go/docs/installation). Options and `SP_JWT_*` switches add modules such as MFA, API keys, sessions, and OAuth.

::: warning Preview
This guide documents the development checkout. It targets Go 1.27+ and `go.laravel.com v0.3.0`, which is in beta (`0.x`). Pin the exact framework version and use a local checkout of the module when following the examples.
:::

| Page | Covers |
| --- | --- |
| [Getting started](./getting-started) | Add the module, register the package, and protect your first route |
| [Configuration](./configuration) | Choose a store, set up signing keys, and configure refresh transport |
| [Modules](./modules) | Choose options and switches and connect them to your app |
| [Console commands](./console-commands) | Install, validate, rotate keys, and prune records |
| [Differences from PHP](./differences-from-php) | Plan a migration and check client compatibility |
| [Releasing](./release) | CI checks, the automated release workflow and the version and tag process |

Your app owns user lookup, password validation, sign-in and registration routes, delivery, and business authorization.
