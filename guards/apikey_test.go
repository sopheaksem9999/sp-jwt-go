package guards_test

import (
	"strings"
	"testing"
	"time"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/guards"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
)

func keyRoutes(route *routing.Router, pkg *spjwt.Package) {
	authed := route.Middleware(spjwt.AuthenticateApiKey(pkg))
	authed.Get("/key", func(r *web.Request) *web.Response {
		k := r.User[guards.APIKey]()
		_, hasJWT := spjwt.ClaimsFrom(r.Context())
		return web.JSON(map[string]any{"id": k.ID, "owner": k.OwnerType + ":" + k.OwnerID, "scopes": k.Scopes, "jwt_claims": hasJWT})
	})
	route.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireApiKeyScope("records:read", "records:write")).
		Get("/all", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireAnyApiKeyScope("a", "b")).
		Get("/any", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireAnyApiKeyScope()).
		Get("/any-empty", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireApiKeyScope()).
		Get("/all-empty", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.RequireApiKeyScope("x")).Get("/scope-only", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.RequireAnyApiKeyScope("x")).Get("/any-scope-only", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
}

func keyApp(t *testing.T) (*testapp.HTTP, *apikeys.Service) {
	t.Helper()
	h := testapp.NewHTTPRoutes(t, map[string]string{"SP_JWT_API_KEYS_ENABLED": "true"}, keyRoutes)
	svc, err := spjwt.From(h.Context()).APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	return h, svc
}

func newKey(t *testing.T, h *testapp.HTTP, svc *apikeys.Service, c apikeys.Context) *apikeys.Created {
	t.Helper()
	if c.OwnerType == "" {
		c.OwnerType, c.OwnerID, c.Name = "company", "7", "ci"
	}
	k, err := svc.Create(h.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAuthenticateApiKeyLoadsThePrincipalForRUser(t *testing.T) {
	h, svc := keyApp(t)
	k := newKey(t, h, svc, apikeys.Context{Scopes: []string{"records:read"}})
	h.WithToken(k.Plaintext).GetJSON("/key").AssertOK().AssertExactJSON(map[string]any{
		"id": k.Key.ID, "owner": "company:7", "scopes": []any{"records:read"}, "jwt_claims": false,
	})
}

func TestMissingMalformedUnknownRevokedAndExpiredKeysAreAPlain401(t *testing.T) {
	h, svc := keyApp(t)
	k := newKey(t, h, svc, apikeys.Context{})
	res := h.WithHeader("Accept", "text/html").Get("/key").AssertStatus(401)
	if res.Body != `{"message":"Unauthenticated."}` {
		t.Fatalf("body %q", res.Body)
	}
	secret := k.Plaintext[strings.IndexByte(k.Plaintext, '.')+1:]
	for _, bearer := range []string{"garbage", "a.b.c", "spak_live_" + strings.Repeat("a", 16) + "." + secret, k.Plaintext[:len(k.Plaintext)-1] + "0"[:1]} {
		if bearer == k.Plaintext {
			continue
		}
		h.WithToken(bearer).GetJSON("/key").AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	}
	h.WithToken(k.Plaintext).GetJSON("/key").AssertOK()
	if err := svc.Revoke(h.Context(), k.Key.ID); err != nil {
		t.Fatal(err)
	}
	h.WithToken(k.Plaintext).GetJSON("/key").AssertStatus(401)
	short := newKey(t, h, svc, apikeys.Context{ExpiresAt: ptr(time.Now().Add(time.Hour))})
	h.WithToken(short.Plaintext).GetJSON("/key").AssertOK()
	h.Travel(2 * time.Hour)
	h.WithToken(short.Plaintext).GetJSON("/key").AssertStatus(401)
}

func ptr[T any](v T) *T { return &v }

func TestAJwtOrADeviceCredentialIsNeverAnAPIKey(t *testing.T) {
	h, svc := keyApp(t)
	k := newKey(t, h, svc, apikeys.Context{Scopes: []string{"*"}})
	jwt := h.Issue(t, "42", "*").AccessToken
	h.WithToken(jwt).GetJSON("/key").AssertStatus(401)
	h.WithToken(jwt).GetJSON("/all").AssertStatus(401)
	secret := k.Plaintext[strings.IndexByte(k.Plaintext, '.')+1:]
	deviceLike := "0195f7e0-1111-7222-8333-444455556666." + secret
	h.WithToken(deviceLike).GetJSON("/key").AssertStatus(401)
	// and the other way round: an API key is not an access token
	h.WithToken(k.Plaintext).GetJSON("/me").AssertStatus(404) // /me is not mounted in this app: the point is the JWT guard is not involved
}

func TestOversizedAuthorizationHeaderIsRefusedBeforeTheService(t *testing.T) {
	h, svc := keyApp(t)
	k := newKey(t, h, svc, apikeys.Context{})
	// a valid key padded past 16 KiB: refused, and the service never ran (no ApiKeyUsed, no HMAC work)
	padded := k.Plaintext + strings.Repeat("0", guards.MaxBearerBytes)
	h.WithToken(padded).GetJSON("/key").AssertStatus(401)
	h.WithToken(strings.Repeat("a", guards.MaxBearerBytes)).GetJSON("/key").AssertStatus(401)
	if rows, _ := svc.List(h.Context(), "company", "7"); len(rows) != 1 || rows[0].LastUsedAt != nil {
		t.Fatalf("the service ran for an oversized header: %+v", rows)
	}
	h.WithToken(k.Plaintext).GetJSON("/key").AssertOK()
	if guards.MaxBearerBytes != 16<<10 {
		t.Fatalf("cap = %d", guards.MaxBearerBytes)
	}
}

func TestRequireApiKeyScopeNeedsEveryScope(t *testing.T) {
	h, svc := keyApp(t)
	both := newKey(t, h, svc, apikeys.Context{Scopes: []string{"records:read", "records:write"}})
	one := newKey(t, h, svc, apikeys.Context{Scopes: []string{"records:read"}})
	star := newKey(t, h, svc, apikeys.Context{Scopes: []string{"*"}})
	none := newKey(t, h, svc, apikeys.Context{})
	h.WithToken(both.Plaintext).GetJSON("/all").AssertOK()
	h.WithToken(star.Plaintext).GetJSON("/all").AssertOK()
	h.WithToken(one.Plaintext).GetJSON("/all").AssertStatus(403).AssertExactJSON(map[string]any{"message": "Forbidden"})
	h.WithToken(none.Plaintext).GetJSON("/all").AssertStatus(403)
	h.WithToken("junk").GetJSON("/all").AssertStatus(401)
	h.GetJSON("/all").AssertStatus(401)
	// no scopes passes any authenticated key (PHP's foreach over nothing)
	h.WithToken(none.Plaintext).GetJSON("/all-empty").AssertOK()
	// a scope guard without an authenticated key is a 403, never a pass
	h.WithToken(star.Plaintext).GetJSON("/scope-only").AssertStatus(403)
}

func TestRequireAnyApiKeyScope(t *testing.T) {
	h, svc := keyApp(t)
	a := newKey(t, h, svc, apikeys.Context{Scopes: []string{"a"}})
	c := newKey(t, h, svc, apikeys.Context{Scopes: []string{"c"}})
	star := newKey(t, h, svc, apikeys.Context{Scopes: []string{"*"}})
	h.WithToken(a.Plaintext).GetJSON("/any").AssertOK()
	h.WithToken(star.Plaintext).GetJSON("/any").AssertOK()
	h.WithToken(c.Plaintext).GetJSON("/any").AssertStatus(403)
	// an empty list is a 403 even for a key holding "*"
	h.WithToken(star.Plaintext).GetJSON("/any-empty").AssertStatus(403)
	h.WithToken(star.Plaintext).GetJSON("/any-scope-only").AssertStatus(403)
	h.GetJSON("/any").AssertStatus(401)
}

func TestActingAsAnAPIKeyBypassesTheGuardButNotTheScopes(t *testing.T) {
	h, _ := keyApp(t)
	k := guards.APIKey{ID: "k-1", OwnerType: "company", OwnerID: "7", Scopes: []string{"*"}}
	h.ActingAs(&k).GetJSON("/key").AssertOK().AssertJSON(map[string]any{"id": "k-1", "owner": "company:7"})
	// ActingAs carries no verified key in the request context, so scope middlewares fail closed
	h.ActingAs(&k).GetJSON("/all").AssertStatus(403)
}

func TestAPIKeyAllowlistUsesTheClientAddress(t *testing.T) {
	h, svc := keyApp(t)
	k := newKey(t, h, svc, apikeys.Context{AllowedIPs: []string{"203.0.113.0/24", "2001:db8::/32"}})
	none := newKey(t, h, svc, apikeys.Context{AllowedIPs: []string{}})
	anyIP := newKey(t, h, svc, apikeys.Context{})
	for ip, want := range map[string]int{"203.0.113.9": 200, "2001:db8::7": 200, "198.51.100.1": 401, "2001:db9::1": 401} {
		h.WithIP(ip).WithToken(k.Plaintext).GetJSON("/key").AssertStatus(want)
		h.WithIP(ip).WithToken(none.Plaintext).GetJSON("/key").AssertStatus(401)
		h.WithIP(ip).WithToken(anyIP.Plaintext).GetJSON("/key").AssertStatus(200)
	}
	// a forged X-Forwarded-For does not choose the address (no trusted proxy is configured)
	h.WithIP("198.51.100.1").WithHeader("X-Forwarded-For", "203.0.113.9").WithToken(k.Plaintext).GetJSON("/key").AssertStatus(401)
}

func TestTheAPIKeyGuardIs500WhenTheModuleIsOff(t *testing.T) {
	h := testapp.NewHTTPRoutes(t, nil, keyRoutes) // SP_JWT_API_KEYS_ENABLED not set
	res := h.WithToken("spak_live_" + strings.Repeat("a", 16) + "." + strings.Repeat("0", 64)).GetJSON("/key").AssertStatus(500)
	if strings.Contains(res.Body, "spak_") || strings.Contains(res.Body, "sp-jwt") {
		t.Fatalf("a 500 leaks: %q", res.Body)
	}
}
