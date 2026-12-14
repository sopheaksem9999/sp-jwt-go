package spjwt_test

import (
	"testing"

	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func TestUnknownReuseModeAndIDTypeStopStartupNamingTheKey(t *testing.T) {
	wantKey(t, start(with(map[string]string{"SP_JWT_REUSE_DETECTION": "burn-it-all"})), "SP_JWT_REUSE_DETECTION")
	wantKey(t, start(with(map[string]string{"SP_JWT_ID_TYPE": "ulid"})), "SP_JWT_ID_TYPE")
	for _, mode := range []string{"revoke_session", "revoke_user", "revoke_all", "none"} {
		if err := start(with(map[string]string{"SP_JWT_REUSE_DETECTION": mode})); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}

func TestTokensServiceOverTheMemoryStoreInTesting(t *testing.T) {
	env := testapp.WriteKeys(t, t.TempDir(), "ES256", "mem-kid")
	env["SP_JWT_STORE"] = "memory"
	env["APP_ENV"] = "testing"
	c := testapp.New(t, nil, laraveltest.Env(env))
	svc, err := spjwt.From(c.Context()).Tokens()
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.Issue(c.Context(), token.IssueRequest{UserType: "u", UserID: "1", Scopes: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rotate(c.Context(), p.RefreshToken); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryStoreIsRefusedAtStartupInProduction(t *testing.T) {
	wantKey(t, start(with(map[string]string{"SP_JWT_STORE": "memory", "APP_ENV": "production"})), "SP_JWT_STORE")
}
