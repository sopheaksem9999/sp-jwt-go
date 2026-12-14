package testapp

import (
	"context"
	"sync"
	"testing"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// User is a minimal host user for guard tests.
type User struct{ ID string }

// AuthIdentifier implements auth.Authenticatable.
func (u User) AuthIdentifier() string { return u.ID }

// AuthPassword implements auth.Authenticatable.
func (User) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (User) AuthRememberToken() string { return "" }

// Users is a SubjectResolver over a fixed set of ids.
type Users struct {
	mu    sync.Mutex
	known map[string]bool
}

// NewUsers returns a resolver that knows ids.
func NewUsers(ids ...string) *Users {
	u := &Users{known: map[string]bool{}}
	for _, id := range ids {
		u.known[id] = true
	}
	return u
}

// FindByID returns the user or nil.
func (u *Users) FindByID(_ context.Context, id string) (*User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.known[id] {
		return nil, nil
	}
	return &User{ID: id}, nil
}

// HTTP is a test client over an app with the token endpoints on.
type HTTP struct {
	*laraveltest.Client
	Users *Users
	Svc   *token.Service
	Pkg   *spjwt.Package
}

// HostRoutes registers host routes next to the package; pkg is the package
// value the app runs, for the guards.
type HostRoutes func(route *routing.Router, pkg *spjwt.Package)

// NewHTTP boots an app with the token endpoints enabled, ES256 test keys, the
// user "42" and "43" known to the resolver and env overlaid last. Extra options
// are appended after the resolver.
func NewHTTP(t testing.TB, env map[string]string, opts ...spjwt.Option) *HTTP {
	t.Helper()
	return NewHTTPRoutes(t, env, nil, opts...)
}

// NewHTTPRoutes is NewHTTP with host routes registered on the bare router.
func NewHTTPRoutes(t testing.TB, env map[string]string, routes HostRoutes, opts ...spjwt.Option) *HTTP {
	t.Helper()
	all := WriteKeys(t, t.TempDir(), "ES256", "test-kid")
	all["SP_JWT_TOKEN_ENDPOINTS_ENABLED"] = "true"
	all["SP_JWT_ISSUER"] = "https://api.example.test"
	for k, v := range env {
		all[k] = v
	}
	users := NewUsers("42", "43")
	pkg := spjwt.New(append([]spjwt.Option{spjwt.WithSubjectResolver[User](users)}, opts...)...)
	cfg := laraveltest.Config()
	applyAppKey(cfg, all)
	cfg.Database.URL = "sqlite::memory:"
	options := laravel.Options{
		Config:   cfg,
		Drivers:  []db.Driver{postgres.Driver, mysql.Driver, sqlite.Driver},
		Packages: []laravel.Package{pkg},
	}
	if routes != nil {
		options.Routes.Bare = func(route *routing.Router, _ *config.Config) { routes(route.JSON(), pkg) }
	}
	c := laraveltest.New(t, options, laraveltest.Env(all), laraveltest.RefreshDatabase)
	svc, err := pkg.Tokens()
	if err != nil {
		t.Fatal(err)
	}
	return &HTTP{Client: c, Users: users, Svc: svc, Pkg: pkg}
}

// Issue mints a pair for user id with scopes in a new session.
func (h *HTTP) Issue(t testing.TB, id string, scopes ...string) *token.TokenPair {
	t.Helper()
	p, err := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: "user", UserID: id, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
