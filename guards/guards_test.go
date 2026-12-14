package guards_test

import (
	"strings"
	"testing"
	"time"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func routes(route *routing.Router, pkg *spjwt.Package) {
	authed := route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg))
	authed.Get("/me", func(r *web.Request) *web.Response {
		return web.JSON(map[string]any{"id": r.User[testapp.User]().ID})
	})
	authed.Get("/claims", func(r *web.Request) *web.Response {
		c, ok := spjwt.ClaimsFrom(r.Context())
		if !ok {
			return web.JSON(map[string]any{"ok": false})
		}
		return web.JSON(map[string]any{"ok": true, "sub": c.Subject, "sid": c.SessionID, "scopes": c.Scopes})
	})
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireScope("records:read", "records:write")).
		Get("/all", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireAnyScope("a", "b")).
		Get("/any", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireAnyScope()).
		Get("/any-empty", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.AuthenticateJwt[testapp.User](pkg), spjwt.RequireScope()).
		Get("/all-empty", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
	route.Middleware(spjwt.RequireScope("x")).
		Get("/scope-only", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) })
}

func app(t *testing.T) *testapp.HTTP { t.Helper(); return testapp.NewHTTPRoutes(t, nil, routes) }

func TestAuthenticateJwtLoadsTheHostUserForRUser(t *testing.T) {
	h := app(t)
	p := h.Issue(t, "42", "records:read")
	h.WithToken(p.AccessToken).GetJSON("/me").AssertOK().AssertExactJSON(map[string]any{"id": "42"})
}

func TestMissingMalformedAndUnknownBearersAreAPlain401EvenForHTML(t *testing.T) {
	h := app(t)
	res := h.WithHeader("Accept", "text/html").Get("/me").AssertStatus(401)
	if res.Body != `{"message":"Unauthenticated."}` {
		t.Fatalf("body %q", res.Body)
	}
	for _, bearer := range []string{"garbage", "a.b.c", ""} {
		h.WithToken(bearer).GetJSON("/me").AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	}
	// a user the resolver does not know
	p := h.Issue(t, "999")
	h.WithToken(p.AccessToken).GetJSON("/me").AssertStatus(401)
}

func TestRevokedJtiIsRefused(t *testing.T) {
	h := app(t)
	p := h.Issue(t, "42")
	h.WithToken(p.AccessToken).GetJSON("/me").AssertOK()
	if err := h.Svc.RevokeAccessToken(h.Context(), p.AccessTokenID); err != nil {
		t.Fatal(err)
	}
	h.WithToken(p.AccessToken).GetJSON("/me").AssertStatus(401)
}

func TestExpiredAccessTokenIsRefused(t *testing.T) {
	h := app(t)
	p := h.Issue(t, "42")
	h.WithToken(p.AccessToken).GetJSON("/me").AssertOK()
	h.Travel(20 * time.Minute)
	h.WithToken(p.AccessToken).GetJSON("/me").AssertStatus(401)
}

func TestDeviceTokenIsRefusedByUserGuardEvenWithMatchingScopes(t *testing.T) {
	h := app(t)
	p, err := h.Svc.Issue(h.Context(), token.IssueRequest{
		UserType: "user", UserID: "42", Scopes: []string{"records:read", "records:write"},
		SubjectType: "device", SubjectID: "dev-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.WithToken(p.AccessToken).GetJSON("/me").AssertStatus(401)
	h.WithToken(p.AccessToken).GetJSON("/all").AssertStatus(401)
	// the same user as a plain user subject passes
	q, _ := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: "user", UserID: "42", Scopes: []string{"records:read", "records:write"}, SubjectType: "user", SubjectID: "42"})
	h.WithToken(q.AccessToken).GetJSON("/all").AssertOK()
}

func TestActingAsBypassesTheBearerCheck(t *testing.T) {
	h := app(t)
	u := testapp.User{ID: "7"}
	h.ActingAs(&u).GetJSON("/me").AssertOK().AssertExactJSON(map[string]any{"id": "7"})
}

func TestClaimsFromContextCarrySubjectSessionAndScopes(t *testing.T) {
	h := app(t)
	p := h.Issue(t, "42", "a", "b")
	res := h.WithToken(p.AccessToken).GetJSON("/claims").AssertOK()
	want := map[string]any{"ok": true, "sub": "42", "sid": p.SessionID, "scopes": []any{"a", "b"}}
	res.AssertExactJSON(want)
	if _, ok := spjwt.ClaimsFrom(h.Context()); ok {
		t.Fatal("claims leaked into an unrelated context")
	}
}

func TestRequireScopeNeedsEveryScopeAndHonoursWildcard(t *testing.T) {
	h := app(t)
	both := h.Issue(t, "42", "records:read", "records:write")
	h.WithToken(both.AccessToken).GetJSON("/all").AssertOK()
	one := h.Issue(t, "42", "records:read")
	r := h.WithToken(one.AccessToken).GetJSON("/all").AssertForbidden()
	if !strings.HasPrefix(r.Body, `{"message":`) {
		t.Fatalf("403 body %q", r.Body)
	}
	star := h.Issue(t, "42", "*")
	h.WithToken(star.AccessToken).GetJSON("/all").AssertOK()
}

func TestRequireAnyScopeNeedsOneAndAnEmptyListIsForbidden(t *testing.T) {
	h := app(t)
	b := h.Issue(t, "42", "b")
	h.WithToken(b.AccessToken).GetJSON("/any").AssertOK()
	c := h.Issue(t, "42", "c")
	h.WithToken(c.AccessToken).GetJSON("/any").AssertForbidden()
	h.WithToken(b.AccessToken).GetJSON("/any-empty").AssertForbidden()
	h.WithToken(c.AccessToken).GetJSON("/all-empty").AssertOK()
}

func TestScopeMiddlewareWithoutClaimsIsForbidden(t *testing.T) {
	h := app(t)
	h.GetJSON("/scope-only").AssertForbidden()
}
