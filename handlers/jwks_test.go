package handlers_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

type jwks struct {
	Keys []map[string]any `json:"keys"`
}

func TestJWKSRouteServesActiveAndPreviousKeysNoStore(t *testing.T) {
	dir := t.TempDir()
	env := testapp.WriteKeys(t, dir, "ES256", "active-kid")
	_, prevPub, _ := signing.GenerateKeyPair(signing.ES256)
	prevPath := filepath.Join(dir, "prev.pub.pem")
	if err := os.WriteFile(prevPath, prevPub, 0o600); err != nil {
		t.Fatal(err)
	}
	env["SP_JWT_PREVIOUS_KIDS"] = "prev-kid"
	env["SP_JWT_PREVIOUS_KEY_PATHS"] = "prev-kid=" + prevPath
	env["SP_JWT_COMPROMISED_KIDS"] = "bad-kid"

	c := testapp.New(t, nil, laraveltest.Env(env))
	res := c.Get("/.well-known/sp-jwt-auth/jwks.json").AssertOK().
		AssertHeader("Cache-Control", "no-store")
	doc := res.JSON[jwks]()
	if len(doc.Keys) != 2 || doc.Keys[0]["kid"] != "active-kid" || doc.Keys[1]["kid"] != "prev-kid" {
		t.Fatalf("keys: %v", doc.Keys)
	}
	for _, k := range doc.Keys {
		if k["kty"] != "EC" || k["use"] != "sig" || k["alg"] != "ES256" {
			t.Fatalf("key %v", k)
		}
		if _, ok := k["d"]; ok {
			t.Fatal("private member published")
		}
	}
	if strings.Contains(res.Body, "bad-kid") {
		t.Fatal("compromised kid published")
	}
	if !strings.HasPrefix(res.Body, `{"keys":[`) {
		t.Fatalf("body %.40s", res.Body)
	}
}

func TestJWKSRouteIsOnByDefaultAndDisabledByFlag(t *testing.T) {
	env := testapp.WriteKeys(t, t.TempDir(), "RS256", "k")
	testapp.New(t, nil, laraveltest.Env(env)).Get("/.well-known/sp-jwt-auth/jwks.json").AssertOK()

	env["SP_JWT_JWKS_ENABLED"] = "false"
	testapp.New(t, nil, laraveltest.Env(env)).Get("/.well-known/sp-jwt-auth/jwks.json").AssertStatus(404)
}

func TestJWKSRouteHonoursConfiguredPath(t *testing.T) {
	env := testapp.WriteKeys(t, t.TempDir(), "EdDSA", "k")
	env["SP_JWT_JWKS_ROUTE"] = "/keys/jwks.json"
	c := testapp.New(t, nil, laraveltest.Env(env))
	c.Get("/keys/jwks.json").AssertOK().AssertHeader("Cache-Control", "no-store")
	c.Get("/.well-known/sp-jwt-auth/jwks.json").AssertStatus(404)
}

func TestJWKSRouteFailsClosedWithoutLeakingPathsOrKeys(t *testing.T) {
	env := testapp.WriteKeys(t, t.TempDir(), "ES256", "k")
	env["SP_JWT_PRIVATE_KEY_PATH"] = "/nonexistent/secret-dir/private.pem"
	env["SP_JWT_PUBLIC_KEY_PATH"] = ""
	res := testapp.New(t, nil, laraveltest.Env(env)).Get("/.well-known/sp-jwt-auth/jwks.json").
		AssertStatus(500).AssertHeader("Cache-Control", "no-store")
	if strings.Contains(res.Body, "secret-dir") || strings.Contains(res.Body, "private.pem") {
		t.Fatalf("500 leaks a path: %s", res.Body)
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(res.Body), &m)
}
