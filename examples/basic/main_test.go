package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com"
	"go.laravel.com/config"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// The example runs end to end over the in-process store: it issues a token pair
// with the package's token service and uses the access token on a guarded route.
func TestExampleIssuesAPairAndTheGuardAcceptsIt(t *testing.T) {
	env := testapp.WriteKeys(t, t.TempDir(), "ES256", "example-kid")
	env["SP_JWT_STORE"] = "memory"
	env["APP_ENV"] = "testing"
	opts, jwt := newOptions(config.NewEnv(env))
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// the same call /login makes
	svc, err := jwt.Tokens()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := svc.Issue(app.Context(context.Background()), token.IssueRequest{UserType: userType, UserID: "1", Scopes: []string{"profile"}})
	if err != nil {
		t.Fatal(err)
	}

	get := func(authz string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/me", nil)
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		app.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("Bearer " + pair.AccessToken); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ada@example.test") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if rec := get(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}

	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token"`) {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
}
