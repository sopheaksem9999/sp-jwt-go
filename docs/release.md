---
title: Releasing
description: How sp-jwt-go is checked, versioned and tagged, and the open module path decision.
---

# Releasing

## Checks

`.github/workflows/ci.yml` runs on every push to `develop` or `main` and on every pull request:

- `gofmt -l .` must print nothing, `go vet ./...` and `go test -race -count=1 ./...` must pass.
- The coupling guard fails the build if `go list -deps ./...` mentions `sp-api-go`: this package must not depend on the data-API port.
- The `postgres` and `mariadb` jobs start a throwaway service container and run the live migration, store and module tests with `SP_JWT_TEST_PG_URL` / `SP_JWT_TEST_MYSQL_URL`. The tests skip, saying so, when a variable is unset, so the plain `test` job never needs a database. The PHP-migrated snapshot comparison needs `php` and the sibling PHP package, so it only runs on a workspace checkout.
- The `contract-gate` job runs the unmodified JS and Dart client suites from the separate `sp-nodejs` repository. It is manual (Actions > CI > Run workflow, tick `contract_gate`), and a private or separate repository needs a read token in the `CLIENTS_REPO_TOKEN` secret. The `js otp` step is reported `KNOWN` (see [Differences from PHP](./differences-from-php)). Locally, run `scripts/contract_gate.sh all`.

## Version and tag process

A Go module version is a git tag (`vMAJOR.MINOR.PATCH`, or `-beta.N` for a pre-release). Follow the workspace release workflow:

1. Do the work on `develop`. Every behaviour change updates `CHANGELOG.md` under `## Unreleased`.
2. To release, move the `Unreleased` entries under a new `## <version>` heading in `CHANGELOG.md` and commit that on `develop`. Run the checks above.
3. Merge `develop` into `main` locally and push `main`. Never push a tag by hand, never move or delete a published tag, and never force-push.
4. The tag `v<version>` is minted by automation, as in the sibling packages (CI creates the tag and the GitHub Release from the version and the changelog). This repository does not have that workflow yet: until it does, the owner creates the tag on the `main` commit. Add the workflow before the first release if you want it automated.

Pre-releases are tagged from `develop` (`v<version>-beta.N`).

## Open decision: module path

The module path in `go.mod` is `github.com/sopheak/sp-jwt-go`, but the repository's remote is `github.com/sopheaksem9999/sp-jwt-go`. `go get github.com/sopheak/sp-jwt-go@vX.Y.Z` resolves the module through the path, so a tag pushed to the current remote cannot be fetched under the current module path. The owner must pick one before the first tag:

- keep the module path and publish the repository under `github.com/sopheak/sp-jwt-go` (move or mirror the repository), or
- change the module path in `go.mod` (and every import) to `github.com/sopheaksem9999/sp-jwt-go`, or
- use a vanity import path that redirects to the repository.

Nothing in this repository changes the module path until that decision is taken. Until then, consumers use a `replace` directive to a local checkout, as in [Getting started](./getting-started).
