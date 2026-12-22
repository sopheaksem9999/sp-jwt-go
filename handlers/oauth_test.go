package handlers_test

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/webtest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

const (
	oaRedirect = "https://app.example.test/callback"
	oaVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	oaDevice   = "urn:ietf:params:oauth:grant-type:device_code"
	oaExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	oaAccess   = "urn:ietf:params:oauth:token-type:access_token"
)

func oaEnv(kv ...string) map[string]string {
	env := map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true"}
	for i := 0; i+1 < len(kv); i += 2 {
		env[kv[i]] = kv[i+1]
	}
	return env
}

func oaApp(t *testing.T, env map[string]string) (*testapp.HTTP, *oauth.Service) {
	t.Helper()
	h := testapp.NewHTTP(t, env, spjwt.WithOAuthServer())
	svc, err := h.Pkg.OAuth()
	if err != nil {
		t.Fatal(err)
	}
	return h, svc
}

func oaClient(t *testing.T, h *testapp.HTTP, svc *oauth.Service, confidential bool, grants ...string) *oauth.ClientSecret {
	t.Helper()
	c, err := svc.CreateClient(h.Context(), oauth.ClientData{
		Name: "c", Confidential: confidential, RedirectURIs: []string{oaRedirect}, AllowedGrants: grants, AllowedScopes: []string{"a", "b"},
		ExchangeSubjectClients: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func basic(c *oauth.ClientSecret) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Client.ID+":"+c.Secret))
}

func oaForm(h *testapp.HTTP, path string, c *oauth.ClientSecret, kv ...string) *webtest.Response {
	form := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	cl := h.Client
	if c != nil {
		cl = cl.WithHeader("Authorization", basic(c))
	}
	return cl.Post(path, form)
}

func oaStore(t *testing.T, res *webtest.Response) {
	t.Helper()
	if cc := res.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control %q", cc)
	}
}

func TestOAuthRoutesAreOffByDefaultAndDeviceRouteNeedsItsFlag(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	h.Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}}).AssertStatus(404)
	h.Post("/oauth/introspect", url.Values{}).AssertStatus(404)

	h2, _ := oaApp(t, oaEnv())
	h2.Post("/oauth/device_authorization", url.Values{}).AssertStatus(404)
	h2.Post("/oauth/token", url.Values{"grant_type": {"nope"}}).AssertStatus(400)

	h3, _ := oaApp(t, oaEnv("SP_JWT_OAUTH_DEVICE_ENABLED", "true", "SP_JWT_OAUTH_ROUTE_PREFIX", "/sso/"))
	h3.Post("/sso/device_authorization", url.Values{}).AssertStatus(401)
	h3.Post("/oauth/token", url.Values{}).AssertStatus(404)
}

func TestClientCredentialsOverBasicFormBodyAndJSON(t *testing.T) {
	h, svc := oaApp(t, oaEnv())
	c := oaClient(t, h, svc, true, "client_credentials")
	res := oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "a b").AssertOK()
	oaStore(t, res)
	if res.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("Pragma %q", res.Header.Get("Pragma"))
	}
	orderOf(t, res.Body, "access_token", "token_type", "expires_in", "scope")
	m := body(res)
	if !strings.HasPrefix(str(m, "access_token"), "spoat_") || m["token_type"] != "Bearer" || m["scope"] != "a b" || m["refresh_token"] != nil {
		t.Fatalf("%v", m)
	}
	if exp, _ := m["expires_in"].(float64); exp < 3590 || exp > 3600 {
		t.Fatalf("expires_in %v", m["expires_in"])
	}
	// client_id / client_secret in the form body
	oaForm(h, "/oauth/token", nil, "grant_type", "client_credentials", "client_id", c.Client.ID, "client_secret", c.Secret).AssertOK()
	// the same in a JSON body (Laravel reads both)
	h.PostJSON("/oauth/token", map[string]any{"grant_type": "client_credentials", "client_id": c.Client.ID, "client_secret": c.Secret, "scope": "a"}).AssertOK()
	// Basic wins over the body, like Laravel's getUser()
	oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "client_id", "other", "client_secret", "other").AssertOK()
}

func TestOAuthErrorsAreRFC6749JSONWithNoStore(t *testing.T) {
	h, svc := oaApp(t, oaEnv())
	c := oaClient(t, h, svc, true, "client_credentials")
	for name, tc := range map[string]struct {
		res    *webtest.Response
		status int
		code   string
	}{
		"unsupported grant": {oaForm(h, "/oauth/token", c, "grant_type", "password"), 400, "unsupported_grant_type"},
		"missing grant":     {oaForm(h, "/oauth/token", c), 400, "unsupported_grant_type"},
		"bad scope":         {oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "zzz"), 400, "invalid_scope"},
		"no client":         {oaForm(h, "/oauth/token", nil, "grant_type", "client_credentials"), 401, "invalid_client"},
		"wrong secret": {h.Client.WithHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.Client.ID+":wrong"))).
			Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}}), 401, "invalid_client"},
		"secret in query": {oaForm(h, "/oauth/token?client_secret=x", c, "grant_type", "client_credentials"), 401, "invalid_client"},
	} {
		tc.res.AssertStatus(tc.status)
		oaStore(t, tc.res)
		m := body(tc.res)
		if m["error"] != tc.code || str(m, "error_description") == "" || m["message"] != nil || len(m) != 2 {
			t.Fatalf("%s: %v", name, m)
		}
		orderOf(t, tc.res.Body, "error", "error_description")
		if tc.status == 401 && tc.res.Header.Get("WWW-Authenticate") != `Basic realm="oauth"` {
			t.Fatalf("%s: WWW-Authenticate %q", name, tc.res.Header.Get("WWW-Authenticate"))
		}
		if tc.status == 400 && tc.res.Header.Get("WWW-Authenticate") != "" {
			t.Fatalf("%s: unexpected WWW-Authenticate", name)
		}
	}
}

func TestIntrospectAndRevokeShapes(t *testing.T) {
	h, svc := oaApp(t, oaEnv())
	c := oaClient(t, h, svc, true, "client_credentials")
	tok := str(body(oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "a b").AssertOK()), "access_token")

	res := oaForm(h, "/oauth/introspect", c, "token", tok).AssertOK()
	oaStore(t, res)
	orderOf(t, res.Body, "active", "scope", "client_id", "token_type", "exp", "jti")
	m := body(res)
	if m["active"] != true || m["scope"] != "a b" || m["client_id"] != c.Client.ID || m["token_type"] != "Bearer" || m["sub"] != nil || m["exp"] == nil || m["jti"] == nil || len(m) != 6 {
		t.Fatalf("%v", m)
	}
	for _, tk := range []string{"spoat_unknown.token", "garbage", ""} {
		r := oaForm(h, "/oauth/introspect", c, "token", tk).AssertOK()
		if strings.ReplaceAll(r.Body, " ", "") != `{"active":false}` {
			t.Fatalf("%q: %s", tk, r.Body)
		}
	}
	oaForm(h, "/oauth/introspect", nil, "token", tok).AssertStatus(401)

	rv := oaForm(h, "/oauth/revoke", c, "token", tok, "token_type_hint", "access_token").AssertOK()
	oaStore(t, rv)
	if strings.TrimSpace(rv.Body) != "[]" {
		t.Fatalf("revoke body %q", rv.Body)
	}
	oaForm(h, "/oauth/revoke", c, "token", "never-issued").AssertOK()
	oaForm(h, "/oauth/revoke", c).AssertOK()
	oaForm(h, "/oauth/revoke", nil, "token", tok).AssertStatus(401)
	if r := oaForm(h, "/oauth/introspect", c, "token", tok).AssertOK(); strings.ReplaceAll(r.Body, " ", "") != `{"active":false}` {
		t.Fatalf("revoked token must be inactive: %s", r.Body)
	}
}

func TestAuthorizationCodePKCEAndRefreshOverHTTP(t *testing.T) {
	h, svc := oaApp(t, oaEnv())
	c := oaClient(t, h, svc, false, "authorization_code", "refresh_token")
	req, err := svc.ValidateAuthorizationRequest(h.Context(), oauth.AuthorizationParams{
		ResponseType: "code", ClientID: c.Client.ID, RedirectURI: oaRedirect, Scope: "a", CodeChallenge: oauth.S256Challenge(oaVerifier), CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	code, err := svc.ApproveAuthorizationRequest(h.Context(), req, oauth.User{Type: "App\\Models\\User", ID: "42"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := func(kv ...string) *webtest.Response {
		return oaForm(h, "/oauth/token", nil, append(kv, "client_id", c.Client.ID)...)
	}
	pub("grant_type", "authorization_code", "code", code.Code, "redirect_uri", oaRedirect, "code_verifier", "wrongwrongwrongwrongwrongwrongwrongwrongwrong").AssertStatus(400)
	res := pub("grant_type", "authorization_code", "code", code.Code, "redirect_uri", oaRedirect, "code_verifier", oaVerifier).AssertOK()
	orderOf(t, res.Body, "access_token", "token_type", "expires_in", "scope", "refresh_token")
	rt := str(body(res), "refresh_token")
	if !strings.HasPrefix(rt, "sport_") {
		t.Fatalf("%v", body(res))
	}
	pub("grant_type", "authorization_code", "code", code.Code, "redirect_uri", oaRedirect, "code_verifier", oaVerifier).AssertStatus(400)
	second := pub("grant_type", "refresh_token", "refresh_token", rt).AssertOK()
	if str(body(second), "refresh_token") == rt {
		t.Fatal("rotated")
	}
	if b := body(pub("grant_type", "refresh_token", "refresh_token", rt).AssertStatus(400)); b["error"] != "invalid_grant" {
		t.Fatalf("%v", b)
	}
}

func TestDeviceFlowOverHTTP(t *testing.T) {
	h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_DEVICE_ENABLED", "true", "SP_JWT_OAUTH_DEVICE_VERIFICATION_URI", "https://app.example.test/device"))
	c := oaClient(t, h, svc, false, oaDevice)
	h.Freeze()
	res := oaForm(h, "/oauth/device_authorization", nil, "client_id", c.Client.ID, "scope", "a").AssertOK()
	oaStore(t, res)
	orderOf(t, res.Body, "device_code", "user_code", "verification_uri", "verification_uri_complete", "expires_in", "interval")
	d := body(res)
	if !strings.HasPrefix(str(d, "device_code"), "spdc_") || d["expires_in"] != float64(900) || d["interval"] != float64(5) || d["verification_uri"] != "https://app.example.test/device" {
		t.Fatalf("%v", d)
	}
	poll := func() *webtest.Response {
		return oaForm(h, "/oauth/token", nil, "grant_type", oaDevice, "device_code", str(d, "device_code"), "client_id", c.Client.ID)
	}
	if b := body(poll().AssertStatus(400)); b["error"] != "authorization_pending" {
		t.Fatalf("%v", b)
	}
	if b := body(poll().AssertStatus(400)); b["error"] != "slow_down" {
		t.Fatalf("%v", b)
	}
	if err := svc.ApproveDeviceCode(h.Context(), str(d, "user_code"), oauth.User{Type: "App\\Models\\User", ID: "42"}, nil, "u"); err != nil {
		t.Fatal(err)
	}
	h.Travel(20 * time.Second)
	if tok := str(body(poll().AssertOK()), "access_token"); !strings.HasPrefix(tok, "spoat_") {
		t.Fatal("no token")
	}
}

func TestTokenExchangeOverHTTP(t *testing.T) {
	h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED", "true"))
	c := oaClient(t, h, svc, true, "client_credentials", oaExchange)
	subj := str(body(oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "a b").AssertOK()), "access_token")
	res := oaForm(h, "/oauth/token", c, "grant_type", oaExchange, "subject_token", subj, "subject_token_type", oaAccess, "scope", "a").AssertOK()
	m := body(res)
	if m["scope"] != "a" || m["refresh_token"] != nil || !strings.HasPrefix(str(m, "access_token"), "spoat_") {
		t.Fatalf("%v", m)
	}
	if b := body(oaForm(h, "/oauth/token", c, "grant_type", oaExchange, "subject_token_type", oaAccess).AssertStatus(400)); b["error"] != "invalid_request" || b["error_description"] != "subject_token is required." {
		t.Fatalf("%v", b)
	}
	if b := body(oaForm(h, "/oauth/token", c, "grant_type", oaExchange, "subject_token", "x", "subject_token_type", oaAccess).AssertStatus(400)); b["error"] != "invalid_grant" {
		t.Fatalf("%v", b)
	}
}

func TestOAuthAccessTokenIsNeverAJWT(t *testing.T) {
	h, svc := oaApp(t, oaEnv())
	c := oaClient(t, h, svc, true, "client_credentials")
	tok := str(body(oaForm(h, "/oauth/token", c, "grant_type", "client_credentials").AssertOK()), "access_token")
	// an OAuth access token is opaque: the JWT verifier never accepts it
	if _, err := h.Svc.ValidateAccess(h.Context(), tok); err == nil {
		t.Fatal("an OAuth token must not validate as a JWT")
	}
}

var carbonISO = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$`)

func TestOAuthLegacyResponsesAreOffByDefaultAndTheEnvIsThePHPName(t *testing.T) {
	h, _ := oaApp(t, oaEnv())
	if h.Pkg.Config().OAuthLegacyResponses {
		t.Fatal("SP_JWT_OAUTH_LEGACY_RESPONSES is on by default")
	}
	h2, _ := oaApp(t, oaEnv("SP_JWT_OAUTH_LEGACY_RESPONSES", "true"))
	if !h2.Pkg.Config().OAuthLegacyResponses {
		t.Fatal("SP_JWT_OAUTH_LEGACY_RESPONSES=true is not read")
	}
}

// With the flag, PHP's OAuthHttp rethrows and Laravel renders the exception: an
// AuthenticationException is a 401 {"message"}, an InvalidArgumentException (or any other
// throwable) is a 500 {"message":"Server Error"}; none of them carries WWW-Authenticate.
func TestOAuthLegacyErrorsAreFrameworkBodies(t *testing.T) {
	h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_LEGACY_RESPONSES", "true", "SP_JWT_OAUTH_DEVICE_ENABLED", "true"))
	c := oaClient(t, h, svc, true, "client_credentials")
	pc := oaClient(t, h, svc, false, "refresh_token", oaDevice, oaExchange)
	wrong := h.Client.WithHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.Client.ID+":wrong")))
	for name, tc := range map[string]struct {
		res     *webtest.Response
		status  int
		message string
	}{
		"wrong secret":          {wrong.Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}}), 401, "OAuth client is invalid."},
		"no client":             {oaForm(h, "/oauth/token", nil, "grant_type", "client_credentials"), 401, "OAuth client is invalid."},
		"unsupported grant":     {oaForm(h, "/oauth/token", c, "grant_type", "password"), 500, "Server Error"},
		"bad scope":             {oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "zzz"), 500, "Server Error"},
		"unknown refresh":       {oaForm(h, "/oauth/token", nil, "grant_type", "refresh_token", "client_id", pc.Client.ID, "refresh_token", "sport_aaaa.bbbb"), 401, "OAuth refresh token is invalid."},
		"malformed refresh":     {oaForm(h, "/oauth/token", nil, "grant_type", "refresh_token", "client_id", pc.Client.ID, "refresh_token", "garbage"), 500, "Server Error"},
		"pending device":        {oaForm(h, "/oauth/token", nil, "grant_type", oaDevice, "client_id", pc.Client.ID, "device_code", "spdc_aaaa.bbbb"), 401, "The device code is invalid."},
		"missing subject":       {oaForm(h, "/oauth/token", c, "grant_type", oaExchange, "subject_token_type", oaAccess), 500, "Server Error"},
		"introspect, no client": {oaForm(h, "/oauth/introspect", nil, "token", "x"), 401, "OAuth client is invalid."},
		"revoke, no client":     {oaForm(h, "/oauth/revoke", nil, "token", "x"), 401, "OAuth client is invalid."},
	} {
		tc.res.AssertStatus(tc.status)
		m := body(tc.res)
		if m["message"] != tc.message || len(m) != 1 || m["error"] != nil {
			t.Fatalf("%s: %s", name, tc.res.Body)
		}
		if tc.res.Header.Get("WWW-Authenticate") != "" {
			t.Fatalf("%s: unexpected WWW-Authenticate", name)
		}
	}
}

// PHP's OAuthInvalidTargetException is an InvalidArgumentException.
func TestOAuthLegacyInvalidTargetIsAServerError(t *testing.T) {
	h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_LEGACY_RESPONSES", "true", "SP_JWT_OAUTH_REQUIRE_RESOURCE", "true"))
	c := oaClient(t, h, svc, true, "client_credentials")
	res := oaForm(h, "/oauth/token", c, "grant_type", "client_credentials").AssertStatus(500)
	if body(res)["message"] != "Server Error" {
		t.Fatalf("%s", res.Body)
	}
}

func TestOAuthLegacyIntrospectionIsThePHPDTOArray(t *testing.T) {
	h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_LEGACY_RESPONSES", "true"))
	c := oaClient(t, h, svc, true, "client_credentials")
	tok := str(body(oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "a b").AssertOK()), "access_token")

	res := oaForm(h, "/oauth/introspect", c, "token", tok).AssertOK()
	oaStore(t, res)
	orderOf(t, res.Body, "active", "clientId", "userType", "userId", "grantType", "scopes", "claims", "tokenId", "expiresAt")
	m := body(res)
	scopes, _ := m["scopes"].([]any)
	claims, _ := m["claims"].([]any) // PHP encodes an empty array as []
	if m["active"] != true || m["clientId"] != c.Client.ID || m["userType"] != nil || m["userId"] != nil || m["grantType"] != "client_credentials" ||
		len(scopes) != 2 || scopes[0] != "a" || scopes[1] != "b" || claims == nil || len(claims) != 0 || str(m, "tokenId") == "" ||
		!carbonISO.MatchString(str(m, "expiresAt")) || len(m) != 9 {
		t.Fatalf("%s", res.Body)
	}
	for _, tk := range []string{"spoat_unknown.token", "garbage", ""} {
		r := oaForm(h, "/oauth/introspect", c, "token", tk).AssertOK()
		want := `{"active":false,"clientId":null,"userType":null,"userId":null,"grantType":null,"scopes":[],"claims":[],"tokenId":null,"expiresAt":null}`
		if strings.ReplaceAll(r.Body, " ", "") != want {
			t.Fatalf("%q: %s", tk, r.Body)
		}
	}
}

// What the flag does not touch: the success bodies of token and revoke, and the RFC 7662 body
// when it is off.
func TestOAuthLegacyFlagLeavesSuccessBodiesAlone(t *testing.T) {
	for _, legacy := range []string{"true", "false"} {
		h, svc := oaApp(t, oaEnv("SP_JWT_OAUTH_LEGACY_RESPONSES", legacy))
		c := oaClient(t, h, svc, true, "client_credentials")
		res := oaForm(h, "/oauth/token", c, "grant_type", "client_credentials", "scope", "a").AssertOK()
		orderOf(t, res.Body, "access_token", "token_type", "expires_in", "scope")
		tok := str(body(res), "access_token")
		if strings.TrimSpace(oaForm(h, "/oauth/revoke", c, "token", "x").AssertOK().Body) != "[]" {
			t.Fatalf("legacy=%s: revoke body", legacy)
		}
		if legacy == "false" {
			orderOf(t, oaForm(h, "/oauth/introspect", c, "token", tok).AssertOK().Body, "active", "scope", "client_id", "token_type", "exp", "jti")
		}
	}
}
