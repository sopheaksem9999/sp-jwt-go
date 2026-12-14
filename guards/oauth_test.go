package guards_test

import (
	"encoding/json"
	"testing"
	"time"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/guards"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

func ok(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) }

func oauthRoutes(route *routing.Router, pkg *spjwt.Package) {
	authed := route.Middleware(spjwt.AuthenticateOAuthToken(pkg))
	authed.Get("/principal", func(r *web.Request) *web.Response {
		p := r.User[guards.OAuthPrincipal]()
		ctxP, hasCtx := spjwt.OAuthPrincipalFrom(r.Context())
		return web.JSON(map[string]any{
			"id": p.AuthIdentifier(), "client": p.ClientID, "user_type": p.UserType, "user_id": p.UserID, "grant": p.GrantType,
			"scopes": p.Scopes, "same": hasCtx && ctxP.TokenID == p.TokenID,
		})
	})
	route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthScope("a", "b")).Get("/all", ok)
	route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthScope()).Get("/all-empty", ok)
	route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireAnyOAuthScope("a", "b")).Get("/any", ok)
	route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireAnyOAuthScope()).Get("/any-empty", ok)
	route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthScope("*")).Get("/star", ok)
	route.Middleware(spjwt.RequireOAuthScope("a")).Get("/scope-only", ok)
	route.Middleware(spjwt.RequireAnyOAuthScope("a")).Get("/any-scope-only", ok)
	route.Middleware(spjwt.RequireOAuthClient("only-this-client")).Get("/client-only", ok)
}

func oauthApp(t *testing.T) (*testapp.HTTP, *oauth.Service) {
	t.Helper()
	h := testapp.NewHTTPRoutes(t, map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true"}, oauthRoutes)
	svc, err := h.Pkg.OAuth()
	if err != nil {
		t.Fatal(err)
	}
	return h, svc
}

// issue creates a client and returns it with an access token for the scopes (client credentials).
func issue(t *testing.T, h *testapp.HTTP, svc *oauth.Service, scopes ...string) (*oauth.ClientSecret, string) {
	t.Helper()
	c, err := svc.CreateClient(h.Context(), oauth.ClientData{
		Name: "c", Confidential: true, RedirectURIs: []string{"https://app.example.test/cb"},
		AllowedGrants: []string{"client_credentials"}, AllowedScopes: []string{"a", "b", "c", "*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Token(h.Context(), oauth.Credentials{ClientID: c.Client.ID, Secret: c.Secret, HasSecret: true},
		oauth.Params{"grant_type": "client_credentials", "scope": joinScopes(scopes)})
	if err != nil {
		t.Fatal(err)
	}
	return c, res.AccessToken
}

func joinScopes(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}

func TestAuthenticateOAuthTokenLoadsThePrincipalForRUser(t *testing.T) {
	h, svc := oauthApp(t)
	c, tok := issue(t, h, svc, "a", "b")
	res := h.WithToken(tok).GetJSON("/principal").AssertOK()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(res.Body), &m); err != nil {
		t.Fatal(err)
	}
	if m["client"] != c.Client.ID || m["grant"] != "client_credentials" || m["same"] != true || m["id"] == "" || m["user_type"] != "" || m["user_id"] != "" {
		t.Fatalf("%s", res.Body)
	}
	if s, _ := m["scopes"].([]any); len(s) != 2 || s[0] != "a" || s[1] != "b" {
		t.Fatalf("scopes %v", m["scopes"])
	}
}

func TestMissingMalformedUnknownRevokedAndExpiredOAuthTokensAreAPlain401(t *testing.T) {
	h, svc := oauthApp(t)
	c, tok := issue(t, h, svc, "a")
	h.GetJSON("/principal").AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	for _, bad := range []string{"garbage", "spoat_unknown.token", tok + "x", "Bearer"} {
		h.WithToken(bad).GetJSON("/principal").AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	}
	h.WithToken(tok).GetJSON("/principal").AssertOK()
	if err := svc.Revoke(h.Context(), oauth.Credentials{ClientID: c.Client.ID, Secret: c.Secret, HasSecret: true}, tok, "access_token"); err != nil {
		t.Fatal(err)
	}
	h.WithToken(tok).GetJSON("/principal").AssertStatus(401)
	_, short := issue(t, h, svc, "a")
	h.WithToken(short).GetJSON("/principal").AssertOK()
	h.Travel(2 * time.Hour) // the access token lives 60 minutes
	h.WithToken(short).GetJSON("/principal").AssertStatus(401)
}

func TestAJwtOrAnAPIKeyShapeIsNeverAnOAuthToken(t *testing.T) {
	h, svc := oauthApp(t)
	_, tok := issue(t, h, svc, "a")
	jwt := h.Issue(t, "42", "*").AccessToken
	h.WithToken(jwt).GetJSON("/principal").AssertStatus(401)
	h.WithToken(jwt).GetJSON("/all").AssertStatus(401)
	// and an OAuth token is not a JWT
	h.WithToken(tok).GetJSON("/me").AssertStatus(404) // not mounted here: only the JWT guard is not involved
}

func TestRequireOAuthScopeNeedsEveryScopeAndHasNoWildcard(t *testing.T) {
	h, svc := oauthApp(t)
	_, both := issue(t, h, svc, "a", "b")
	_, one := issue(t, h, svc, "a")
	_, star := issue(t, h, svc, "*")
	_, none := issue(t, h, svc)
	h.WithToken(both).GetJSON("/all").AssertOK()
	h.WithToken(one).GetJSON("/all").AssertStatus(403).AssertExactJSON(map[string]any{"message": "Forbidden"})
	// unlike a JWT or an API key, "*" is an ordinary scope string here (PHP OAuthPrincipal::can is in_array)
	h.WithToken(star).GetJSON("/all").AssertStatus(403)
	h.WithToken(star).GetJSON("/star").AssertOK()
	h.WithToken(both).GetJSON("/star").AssertStatus(403)
	h.WithToken("junk").GetJSON("/all").AssertStatus(401)
	h.GetJSON("/all").AssertStatus(401)
	// no scopes passes any authenticated token, as PHP's foreach over nothing
	h.WithToken(none).GetJSON("/all-empty").AssertOK()
	// a scope guard without an authenticated token is a 403, never a pass
	h.WithToken(both).GetJSON("/scope-only").AssertStatus(403)
}

func TestRequireAnyOAuthScope(t *testing.T) {
	h, svc := oauthApp(t)
	_, b := issue(t, h, svc, "b")
	_, c := issue(t, h, svc, "c")
	h.WithToken(b).GetJSON("/any").AssertOK()
	h.WithToken(c).GetJSON("/any").AssertStatus(403)
	h.WithToken(b).GetJSON("/any-empty").AssertStatus(403) // an empty list refuses everyone
	h.WithToken(b).GetJSON("/any-scope-only").AssertStatus(403)
	h.GetJSON("/any").AssertStatus(401)
}

func TestRequireOAuthClientMatchesTheTokensClient(t *testing.T) {
	var mine string // known only once the client exists
	lazy := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return spjwt.RequireOAuthClient("someone-else", mine).Handle(r, next)
	})
	h := testapp.NewHTTPRoutes(t, map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true"}, func(route *routing.Router, pkg *spjwt.Package) {
		route.Middleware(spjwt.AuthenticateOAuthToken(pkg), lazy).Get("/mine", ok)
		route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthClient("someone-else")).Get("/other", ok)
		route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthClient()).Get("/any-client", ok)
		route.Middleware(spjwt.AuthenticateOAuthToken(pkg), spjwt.RequireOAuthClient("")).Get("/blank-client", ok)
		route.Middleware(spjwt.RequireOAuthClient()).Get("/no-principal", ok)
	})
	svc, err := h.Pkg.OAuth()
	if err != nil {
		t.Fatal(err)
	}
	c, tok := issue(t, h, svc, "a")
	mine = c.Client.ID
	h.WithToken(tok).GetJSON("/mine").AssertOK()
	h.WithToken(tok).GetJSON("/other").AssertStatus(403)
	h.WithToken(tok).GetJSON("/any-client").AssertOK()
	h.WithToken(tok).GetJSON("/blank-client").AssertOK()
	// without an authenticated principal even the empty list is a 403
	h.WithToken(tok).GetJSON("/no-principal").AssertStatus(403)
}

func TestOAuthGuardsAnswerAPlain500WhenTheServerIsOff(t *testing.T) {
	h := testapp.NewHTTPRoutes(t, nil, oauthRoutes)
	res := h.WithToken("spoat_a.b").GetJSON("/principal").AssertStatus(500)
	if res.Body != `{"message":"Server Error"}` {
		t.Fatalf("body %q", res.Body)
	}
}
