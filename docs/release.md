---
title: Releasing
description: How sp-jwt-go is checked, versioned and released by the release workflow.
---

# Releasing

## Checks

`.github/workflows/ci.yml` runs on every push to `develop` or `main` and on every pull request:

- `gofmt -l .` must print nothing, `go vet ./...` and `go test -race -count=1 ./...` must pass.
- The coupling guard fails the build if `go list -deps ./...` mentions `sp-api-go`: this package must not depend on the data-API port.
- The `postgres` and `mariadb` jobs start a throwaway service container and run the live migration, store and module tests with `SP_JWT_TEST_PG_URL` / `SP_JWT_TEST_MYSQL_URL`. The tests skip, saying so, when a variable is unset, so the plain `test` job never needs a database. The PHP-migrated snapshot comparison needs `php` and the sibling PHP package, so it only runs on a workspace checkout.
- The `contract-gate` job runs the unmodified JS and Dart client suites from the separate `sp-nodejs` repository. It is manual (Actions > CI > Run workflow, tick `contract_gate`), and a private or separate repository needs a read token in the `CLIENTS_REPO_TOKEN` secret. The `js otp` step is reported `KNOWN` (see [Differences from PHP](./differences-from-php)). Locally, run `scripts/contract_gate.sh all`.

## Version and tag process

A Go module version is a git tag (`vMAJOR.MINOR.PATCH`, or `-beta.N` for a pre-release). The module path `github.com/sopheaksem9999/sp-jwt-go` matches the GitHub remote, so `go get github.com/sopheaksem9999/sp-jwt-go@vX.Y.Z` resolves a released tag.

`.github/workflows/release.yml` creates the tags and releases:

- On a push to `main` it runs gofmt, `go vet` and `go test -race`, then reads the version from the first `## [X.Y.Z]` heading in `CHANGELOG.md`, creates the tag `vX.Y.Z` and a GitHub Release whose notes are that changelog section. If the tag already exists it does nothing.
- On a push to `develop` it creates a `vX.Y.Z-beta.N` pre-release.

Release steps:

1. Do the work on `develop`. Every behaviour change updates `CHANGELOG.md` under `## Unreleased`.
2. Rename `## Unreleased` to `## [X.Y.Z] - <date>`, keep an empty `## Unreleased` above it, run the checks above and commit `chore(release): X.Y.Z`.
3. Merge `develop` into `main` locally and push `main` (and `develop`). The workflow creates the tag and the release.

Never create a tag by hand, never move or delete a published tag, and never force-push.

To try an unreleased commit from a checkout, use a `replace` directive as in [Getting started](./getting-started).
