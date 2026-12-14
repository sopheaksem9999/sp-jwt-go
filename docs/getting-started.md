---
title: Getting Started
description: Install and wire the JWT package and request guard in a Laravel for Go application.
---

# Getting started

## Add the module

Use Go 1.27 or later and an existing Laravel for Go application on `go.laravel.com v0.3.0`. Install with `go get github.com/sopheaksem9999/sp-jwt-go` once a version is tagged. To try an unreleased commit from a checkout, point your application at it with a `replace` directive.

```go
// go.mod of the host application
require github.com/sopheaksem9999/sp-jwt-go v0.0.0

replace github.com/sopheaksem9999/sp-jwt-go => ../sp-jwt-go
```

The package uses the application's database connection (SQLite, PostgreSQL, or MySQL/MariaDB). There is no build tag or driver selection to make.

## Register the package and guard

List the package in your application's options. Pass your app's `SubjectResolver` to `WithSubjectResolver` so the package can look up the account behind a token. The host user type must satisfy `auth.Authenticatable`; `FindByID` returns `nil, nil` for an unknown id. This example mounts a login route that issues a token pair and a protected route that returns the authenticated user.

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
## Set up the application

1. Configure the app's database and set the [JWT issuer and key settings](./configuration).
2. Run `sp-jwt:setup --keys` from the host app if you want the command to generate a key pair and write a missing `SP_JWT_REFRESH_HASH_KEY` to `.env`. It prints the `SP_JWT_*` lines for the key paths; follow the [command reference](./console-commands) for manual configuration.
3. Run the application's `migrate` command, then run `sp-jwt:validate`.
4. In your sign-in handler, validate the user's credentials, then issue a token pair with `jwt.Tokens()` for the authenticated subject.
5. Send the access token as an `Authorization: Bearer <access-token>` header when calling the protected route.

`Register` reads configuration only and does no database work. A missing key, an under-length hash key, or a missing resolver stops startup with an error that names the setting, never its value. See [Modules](./modules) to enable the refresh and revoke endpoints or add optional flows.
