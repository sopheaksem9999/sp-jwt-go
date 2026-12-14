package oauth_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
	"github.com/sopheaksem9999/sp-jwt-go/store"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
)

const (
	userType      = "App\\Models\\User"
	deviceGrant   = "urn:ietf:params:oauth:grant-type:device_code"
	exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessType    = "urn:ietf:params:oauth:token-type:access_token"
	redirect      = "https://app.example.test/callback"
)

// engines is every store the module runs on: the SQL engines of testapp and the in-process store.
type engine struct {
	name string
	kind testapp.Kind
	env  map[string]string
}

func engines() []engine {
	return []engine{
		{"sqlite", testapp.SQLite, nil},
		{"memory", testapp.SQLite, map[string]string{"SP_JWT_STORE": "memory"}},
		{"postgres", testapp.Postgres, nil},
		{"mysql", testapp.MySQL, nil},
	}
}

func forEach(t *testing.T, fn func(t *testing.T, e engine)) {
	for _, e := range engines() {
		t.Run(e.name, func(t *testing.T) {
			testapp.RequireKind(t, e.kind)
			fn(t, e)
		})
	}
}

type rig struct {
	t   *testing.T
	app *testapp.DBApp
	svc *oauth.Service
	ctx context.Context
}

func newRig(t *testing.T, e engine, env map[string]string) *rig {
	t.Helper()
	all := map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true", "SP_JWT_ISSUER": "https://api.example.test"}
	for k, v := range e.env {
		all[k] = v
	}
	for k, v := range env {
		all[k] = v
	}
	app := testapp.NewDB(t, e.kind, all, spjwt.WithOAuthServer())
	return &rig{t: t, app: app, svc: app.OAuth(t), ctx: app.Context()}
}

func (r *rig) client(confidential bool, grants, scopes []string) *oauth.ClientSecret {
	r.t.Helper()
	c, err := r.svc.CreateClient(r.ctx, oauth.ClientData{
		Name: "Test client", Confidential: confidential, RedirectURIs: []string{redirect}, AllowedGrants: grants, AllowedScopes: scopes,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func creds(c *oauth.ClientSecret) oauth.Credentials {
	return oauth.Credentials{ClientID: c.Client.ID, Secret: c.Secret, HasSecret: c.Secret != ""}
}

func (r *rig) token(c *oauth.ClientSecret, p oauth.Params) (*oauth.TokenResponse, error) {
	return r.svc.Token(r.ctx, creds(c), p)
}

func (r *rig) mustToken(c *oauth.ClientSecret, p oauth.Params) *oauth.TokenResponse {
	r.t.Helper()
	res, err := r.token(c, p)
	if err != nil {
		r.t.Fatalf("token %v: %v", p["grant_type"], err)
	}
	return res
}

// code approves an authorization request for user 42 and returns the code.
func (r *rig) code(c *oauth.ClientSecret, scope, challenge, method string) string {
	r.t.Helper()
	req, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{
		ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, Scope: scope, State: "xyz",
		CodeChallenge: challenge, CodeChallengeMethod: method,
	})
	if err != nil {
		r.t.Fatalf("validate: %v", err)
	}
	code, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, oauth.User{Type: userType, ID: "42"}, nil)
	if err != nil {
		r.t.Fatalf("approve: %v", err)
	}
	return code.Code
}

func (r *rig) counts(c *oauth.ClientSecret) store.OAuthCounts {
	r.t.Helper()
	n, err := r.svc.CountLive(r.ctx, c.Client.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return n
}

func wantErr(t *testing.T, err error, code string, status int) *oauth.Error {
	t.Helper()
	var oe *oauth.Error
	if !errors.As(err, &oe) {
		t.Fatalf("want OAuth error %s, got %v", code, err)
	}
	if oe.Code != code || oe.Status != status {
		t.Fatalf("want %s/%d, got %s/%d (%s)", code, status, oe.Code, oe.Status, oe.Description)
	}
	return oe
}

func has(list []string, v string) bool { return slices.Contains(list, v) }
