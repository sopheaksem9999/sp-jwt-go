---
title: Console Commands
description: Set up authentication and manage signing keys, JWKS, and retention from the host CLI.
---

# Console commands

Run these through the Laravel for Go application's console. For a `go run` host, a typical invocation is `go run . sp-jwt:validate`. Each command is also registered under its PHP name `sp-jwt-auth:*` with the same flags, so existing runbooks and cron entries keep working.

| Command | Purpose |
| --- | --- |
| `sp-jwt:setup [--keys] [--force] [--skip-migrations] [--skip-auth-guard]` | With `--keys`, generates a signing key pair. Writes a missing `SP_JWT_REFRESH_HASH_KEY` to `.env` (never overwritten, never printed). Prints guard wiring unless `--skip-auth-guard`. |
| `sp-jwt:install [--keys]` | Explains that nothing needs publishing (settings are environment variables, migrations ship in the package). With `--keys`, generates keys. Run the host's `migrate` command to apply migrations. |
| `sp-jwt:validate [--json]` | Checks configuration, storage, signing keys, and the enabled modules. Returns exit code 1 when validation finds errors. |
| `sp-jwt:keys` | Generates, rotates, retires, or revokes signing keys. Use `--generate`, `--rotate`, `--retire --kid`, or `--revoke --kid`. Prints the `.env` lines instead of editing `.env`. |
| `sp-jwt:jwks [--output] [--pretty] [--active-only]` | Prints the public key set. |
| `sp-jwt:prune [--expired-days] [--revoked-days] [--chunk] [--dry-run]` | Cleans up token rows in chunks. Use `--dry-run` to preview. |
| `sp-jwt:prune-devices [--inactive-days] [--chunk] [--dry-run]` | Cleans up inactive devices. |
| `sp-jwt:mcp` | Starts the read-only stdio MCP server for configuration, validation, and JWKS. |

`keys`, `validate`, `install`, `setup`, and `mcp` run on an unconfigured host. Keep private keys outside version control. Verify the public set and run validation after changing an active signing key. See [Configuration](./configuration) for the corresponding settings.
