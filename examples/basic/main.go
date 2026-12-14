// Command basic is the smallest host application for sp-jwt-go: a user type, a
// SubjectResolver, a login route that issues a token pair and a route behind
// AuthenticateJwt. It is compiled and exercised by main_test.go, and the
// README and docs/getting-started.md show the same code.
//
// Run it with the SP_JWT_* variables from docs/configuration.md set (at least
// the signing key paths, SP_JWT_ACTIVE_KID and SP_JWT_REFRESH_HASH_KEY) and a
// migrated database:
//
//	go run ./examples/basic
package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// User is the host application's user. It satisfies auth.Authenticatable.
type User struct {
	ID    string
	Email string
}

func (u User) AuthIdentifier() string  { return u.ID }
func (User) AuthPassword() string      { return "" }
func (User) AuthRememberToken() string { return "" }

// users stands in for your user table.
type users map[string]User

// FindByID is the SubjectResolver: nil, nil means "unknown user" (a 401).
func (u users) FindByID(_ context.Context, id string) (*User, error) {
	found, ok := u[id]
	if !ok {
		return nil, nil
	}
	return &found, nil
}

var directory = users{"1": {ID: "1", Email: "ada@example.test"}}

// userType is the subject type stored with the tokens. Use the same string your
// PHP application used if you share the database with sopheak/sp-jwt-auth.
const userType = "App\\Models\\User"

// newOptions wires the package. env is optional: nil reads the process environment.
func newOptions(env *config.Env) (laravel.Options, *spjwt.Package) {
	jwt := spjwt.New(spjwt.WithSubjectResolver[User](directory))
	return laravel.Options{
		Env:      env,
		Packages: []laravel.Package{jwt},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			// POST /login: check the credentials yourself, then issue a pair.
			route.Post("/login", func(req *web.Request) *web.Response {
				svc, err := jwt.Tokens()
				if err != nil {
					return web.JSON(map[string]string{"message": "Server error."}).WithStatus(http.StatusInternalServerError)
				}
				pair, err := svc.Issue(req.Context(), token.IssueRequest{
					UserType: userType, UserID: "1", Scopes: []string{"profile"},
					IPAddress: req.IP(), UserAgent: req.Header.Get("User-Agent"),
				})
				if err != nil {
					return web.JSON(map[string]string{"message": "Server error."}).WithStatus(http.StatusInternalServerError)
				}
				return web.JSON(map[string]any{
					"access_token":  pair.AccessToken,
					"refresh_token": pair.RefreshToken,
					"expires_at":    pair.AccessExpiresAt.UTC().Format(time.RFC3339),
				})
			})
			// GET /me: only a valid access token reaches the handler.
			route.Middleware(spjwt.AuthenticateJwt[User](jwt)).Get("/me", func(req *web.Request) *web.Response {
				u := req.User[User]()
				return web.JSON(map[string]string{"id": u.ID, "email": u.Email})
			})
		}},
	}, jwt
}

func main() {
	opts, _ := newOptions(nil)
	app, err := laravel.New(opts)
	if err != nil {
		log.Fatal(err)
	}
	defer app.Close()
	srv := &http.Server{Addr: ":8080", Handler: app, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
