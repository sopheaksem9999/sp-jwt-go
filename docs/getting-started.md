---
title: Getting Started
description: Install and wire the JWT package and request guard in a Laravel for Go application.
---

# Getting started

## Add the module

Use Go 1.27 or later and an existing Laravel for Go application on `go.laravel.com v0.3.0`. Until a release is tagged, point your application at a local checkout.

```go
// go.mod of the host application
require github.com/sopheak/sp-jwt-go v0.0.0

replace github.com/sopheak/sp-jwt-go => ../sp-jwt-go
```

The package uses the application's database connection (SQLite, PostgreSQL, or MySQL/MariaDB). There is no build tag or driver selection to make.

## Register the package and guard

List the package in your application's options. Pass your app's `SubjectResolver` to `WithSubjectResolver` so the package can look up the account behind a token. The host user type must satisfy `auth.Authenticatable`; `FindByID` returns `nil, nil` for an unknown id. This example mounts a protected route that returns the authenticated user.

```go
import (
    spjwt "github.com/sopheak/sp-jwt-go"
    laravel "go.laravel.com"
)

var jwt = spjwt.New(
    spjwt.WithSubjectResolver[models.User](userResolver),
)

func Options() laravel.Options {
    return laravel.Options{
        Packages: []laravel.Package{jwt},
        // ...
    }
}

// in a route group:
route.Middleware(spjwt.AuthenticateJwt[models.User](jwt)).Get("/me", me)
```

## Set up the application

1. Configure the app's database and set the [JWT issuer and key settings](./configuration).
2. Run `sp-jwt:setup --keys` from the host app if you want the command to generate a key pair and write a missing `SP_JWT_REFRESH_HASH_KEY` to `.env`. It prints the `SP_JWT_*` lines for the key paths; follow the [command reference](./console-commands) for manual configuration.
3. Run the application's `migrate` command, then run `sp-jwt:validate`.
4. In your sign-in handler, validate the user's credentials, then issue a token pair with `jwt.Tokens()` for the authenticated subject.
5. Send the access token as an `Authorization: Bearer <access-token>` header when calling the protected route.

`Register` reads configuration only and does no database work. A missing key, an under-length hash key, or a missing resolver stops startup with an error that names the setting, never its value. See [Modules](./modules) to enable the refresh and revoke endpoints or add optional flows.
