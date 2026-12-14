package handlers_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/webtest"

	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

// setCookies returns the raw Set-Cookie header lines.
func setCookies(res *webtest.Response) []string { return res.Header.Values("Set-Cookie") }

func rawCookie(t *testing.T, res *webtest.Response, name string) string {
	t.Helper()
	for _, line := range setCookies(res) {
		if strings.HasPrefix(line, name+"=") {
			return line
		}
	}
	t.Fatalf("no %s cookie in %v", name, setCookies(res))
	return ""
}

func attr(line, a string) bool {
	for _, part := range strings.Split(line, ";")[1:] {
		if strings.EqualFold(strings.TrimSpace(part), a) {
			return true
		}
	}
	return false
}

func hasPrefixAttr(line, prefix string) string {
	for _, part := range strings.Split(line, ";")[1:] {
		if p := strings.TrimSpace(part); strings.HasPrefix(strings.ToLower(p), strings.ToLower(prefix)) {
			return p
		}
	}
	return ""
}

func cookieValue(line string) string {
	v, _, _ := strings.Cut(line, ";")
	_, val, _ := strings.Cut(v, "=")
	return val
}

func expired(line string) bool {
	return cookieValue(line) == "" && attr(line, "Max-Age=0") && strings.Contains(line, "Expires=Thu, 01 Jan 1970 00:00:01 GMT")
}

func body(res *webtest.Response) map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(res.Body), &m)
	return m
}

func noStore(t *testing.T, res *webtest.Response) {
	t.Helper()
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control %q on %d %s", got, res.Status, res.Body)
	}
}

func cookieEnv() map[string]string { return map[string]string{"SP_JWT_REFRESH_TRANSPORT": "cookie"} }

// withCookies sends the named cookies plain (the way a browser would).
func withCookies(c *testapp.HTTP, kv ...string) *webtest.Client {
	cl := c.Client.Client
	for i := 0; i < len(kv); i += 2 {
		cl = cl.WithCookie(kv[i], kv[i+1])
	}
	return cl
}

func TestTokenEndpointsAreOffByDefault(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_TOKEN_ENDPOINTS_ENABLED": "false"})
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "x"}).AssertStatus(404)
	h.PostJSON("/auth/token/revoke", map[string]any{}).AssertStatus(404)
}

func TestBodyTransportRefreshReturnsTheWireShapeNoCookiesNoCSRFHeader(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42", "a")
	res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	noStore(t, res)
	if !strings.HasPrefix(res.Body, `{"access_token":"`) {
		t.Fatalf("key order: %.60s", res.Body)
	}
	m := body(res)
	if m["token_type"] != "Bearer" || m["refresh_token"] == nil || m["refresh_token"] == p.RefreshToken {
		t.Fatalf("payload %v", m)
	}
	if exp, _ := m["expires_in"].(float64); exp < 890 || exp > 900 {
		t.Fatalf("expires_in %v", m["expires_in"])
	}
	// key order: access_token, refresh_token, token_type, expires_in
	order := []string{`"access_token"`, `"refresh_token"`, `"token_type"`, `"expires_in"`}
	last := -1
	for _, k := range order {
		i := strings.Index(res.Body, k)
		if i <= last {
			t.Fatalf("key %s out of order in %.200s", k, res.Body)
		}
		last = i
	}
	if len(setCookies(res)) != 0 || res.Header.Get("X-SP-CSRF") != "" {
		t.Fatalf("cookies/csrf on body transport: %v", setCookies(res))
	}
}

func TestBodyTransportMissingOrNonStringRefreshTokenIs422NotInEvery401(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	for name, payload := range map[string]any{"missing": map[string]any{}, "number": map[string]any{"refresh_token": 123}, "null": map[string]any{"refresh_token": nil}, "empty": map[string]any{"refresh_token": ""}} {
		res := h.PostJSON("/auth/token/refresh", payload).AssertStatus(422)
		noStore(t, res)
		m := body(res)
		errs, _ := m["errors"].(map[string]any)
		if m["message"] == nil || errs["refresh_token"] == nil {
			t.Fatalf("%s: %s", name, res.Body)
		}
	}
	h.Post("/auth/token/refresh", nil).AssertStatus(422)
}

func TestFailedBodyBorneRefreshIs401WithNoCookieHeaders(t *testing.T) {
	for _, transport := range []string{"body", "both"} {
		h := testapp.NewHTTP(t, map[string]string{"SP_JWT_REFRESH_TRANSPORT": transport})
		res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "not-a-token"}).AssertStatus(401)
		noStore(t, res)
		if res.Body != `{"message":"Unauthenticated."}` || len(setCookies(res)) != 0 {
			t.Fatalf("%s: %s cookies=%v", transport, res.Body, setCookies(res))
		}
	}
}

func TestCookieRefreshWithoutOrWithWrongCSRFIs403AndKeepsTheCookies(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	for name, c := range map[string]*webtest.Client{
		"no header":      withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "abc"),
		"wrong header":   withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "abc").WithHeader("X-SP-CSRF", "zzz"),
		"no csrf cookie": withCookies(h, "sp_refresh_token", p.RefreshToken).WithHeader("X-SP-CSRF", "abc"),
	} {
		res := c.PostJSON("/auth/token/refresh", nil).AssertStatus(403)
		noStore(t, res)
		if res.Body != `{"message":"CSRF token mismatch."}` {
			t.Fatalf("%s: %q", name, res.Body)
		}
		if len(setCookies(res)) != 0 {
			t.Fatalf("%s: cookies expired on 403: %v", name, setCookies(res))
		}
	}
	// the refresh token was not consumed by the refused attempts
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "abc").WithHeader("X-SP-CSRF", "abc")
	c.PostJSON("/auth/token/refresh", nil).AssertOK()
}

func TestCookieRefreshSuccessSetsBothCookiesAndTheCSRFHeaderAsPlainBytes(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "abc").WithHeader("X-SP-CSRF", "abc")
	res := c.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "ignored-in-cookie-mode"}).AssertOK()
	noStore(t, res)
	if _, ok := body(res)["refresh_token"]; ok {
		t.Fatalf("refresh_token left in the cookie-transport body: %s", res.Body)
	}
	if !strings.HasPrefix(res.Body, `{"access_token":"`) || !strings.Contains(res.Body, `"token_type":"Bearer","expires_in":`) {
		t.Fatalf("body %s", res.Body)
	}
	rc, cc := rawCookie(t, res, "sp_refresh_token"), rawCookie(t, res, "sp_csrf")
	// plain bytes: the raw value is "<uuid>.<64 hex>", not an encrypted payload
	val := cookieValue(rc)
	if len(val) != 36+1+64 || val[36] != '.' || val == p.RefreshToken {
		t.Fatalf("refresh cookie value %q", val)
	}
	if !attr(rc, "HttpOnly") || !attr(rc, "Secure") || hasPrefixAttr(rc, "Path=") != "Path=/auth/token" || hasPrefixAttr(rc, "SameSite=") != "SameSite=Strict" || hasPrefixAttr(rc, "Expires=") == "" {
		t.Fatalf("refresh cookie attributes: %s", rc)
	}
	if attr(cc, "HttpOnly") || !attr(cc, "Secure") || hasPrefixAttr(cc, "Path=") != "Path=/" || hasPrefixAttr(cc, "SameSite=") != "SameSite=Strict" || hasPrefixAttr(cc, "Expires=") == "" {
		t.Fatalf("csrf cookie attributes: %s", cc)
	}
	csrf := res.Header.Get("X-SP-CSRF")
	if len(csrf) != 64 || cookieValue(cc) != csrf {
		t.Fatalf("csrf header %q vs cookie %q", csrf, cookieValue(cc))
	}
	// the cookie value is the new, working refresh token
	again := withCookies(h, "sp_refresh_token", val, "sp_csrf", csrf).WithHeader("X-SP-CSRF", csrf)
	again.PostJSON("/auth/token/refresh", nil).AssertOK()
}

func TestRefreshCookieAttributesFollowTheSettings(t *testing.T) {
	env := cookieEnv()
	env["SP_JWT_REFRESH_COOKIE_SAME_SITE"] = "lax"
	env["SP_JWT_REFRESH_COOKIE_SECURE"] = "false"
	env["SP_JWT_REFRESH_COOKIE_DOMAIN"] = "example.test"
	env["SP_JWT_REFRESH_COOKIE_PATH"] = "/custom"
	env["SP_JWT_REFRESH_COOKIE_NAME"] = "rt"
	env["SP_JWT_REFRESH_CSRF_COOKIE"] = "xc"
	env["SP_JWT_REFRESH_CSRF_HEADER"] = "X-Other"
	h := testapp.NewHTTP(t, env)
	p := h.Issue(t, "42")
	c := withCookies(h, "rt", p.RefreshToken, "xc", "k").WithHeader("X-Other", "k")
	res := c.PostJSON("/auth/token/refresh", nil).AssertOK()
	rc, cc := rawCookie(t, res, "rt"), rawCookie(t, res, "xc")
	for _, l := range []string{rc, cc} {
		if attr(l, "Secure") || hasPrefixAttr(l, "SameSite=") != "SameSite=Lax" || hasPrefixAttr(l, "Domain=") != "Domain=example.test" {
			t.Fatalf("attributes: %s", l)
		}
	}
	if hasPrefixAttr(rc, "Path=") != "Path=/custom" || hasPrefixAttr(cc, "Path=") != "Path=/" {
		t.Fatalf("paths: %s | %s", rc, cc)
	}
	if res.Header.Get("X-Other") == "" || res.Header.Get("X-SP-CSRF") != "" {
		t.Fatal("csrf header name not honoured")
	}
}

func TestSameSiteNoneForcesSecureOnTheWire(t *testing.T) {
	env := cookieEnv()
	env["SP_JWT_REFRESH_COOKIE_SAME_SITE"] = "none"
	h := testapp.NewHTTP(t, env)
	p := h.Issue(t, "42")
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/auth/token/refresh", nil).AssertOK()
	for _, l := range setCookies(res) {
		if !attr(l, "Secure") || hasPrefixAttr(l, "SameSite=") != "SameSite=None" {
			t.Fatalf("not Secure+None: %s", l)
		}
	}
}

func TestCSRFDisabledIssuesNeitherCookieNorHeaderAndSkipsTheCheck(t *testing.T) {
	env := cookieEnv()
	env["SP_JWT_REFRESH_CSRF_ENABLED"] = "false"
	h := testapp.NewHTTP(t, env)
	p := h.Issue(t, "42")
	res := withCookies(h, "sp_refresh_token", p.RefreshToken).PostJSON("/auth/token/refresh", nil).AssertOK()
	if len(setCookies(res)) != 1 || res.Header.Get("X-SP-CSRF") != "" {
		t.Fatalf("cookies %v", setCookies(res))
	}
}

func TestBothTransportPrefersANonEmptyBodyTokenAndSkipsCSRF(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_REFRESH_TRANSPORT": "both"})
	p, q := h.Issue(t, "42"), h.Issue(t, "42")
	// body token wins over the cookie and needs no CSRF header
	c := withCookies(h, "sp_refresh_token", q.RefreshToken)
	res := c.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	m := body(res)
	if m["refresh_token"] == nil || len(setCookies(res)) != 2 || res.Header.Get("X-SP-CSRF") == "" {
		t.Fatalf("both: %s %v", res.Body, setCookies(res))
	}
	// no token anywhere: 401, never 422
	h2 := testapp.NewHTTP(t, map[string]string{"SP_JWT_REFRESH_TRANSPORT": "both"})
	r := h2.PostJSON("/auth/token/refresh", map[string]any{}).AssertStatus(401)
	if r.Body != `{"message":"Unauthenticated."}` || len(setCookies(r)) != 0 {
		t.Fatalf("%s", r.Body)
	}
	// an empty body token falls back to the cookie (which then needs CSRF)
	cc := withCookies(h, "sp_refresh_token", q.RefreshToken)
	cc.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": ""}).AssertStatus(403)
}

func TestCookieTransportWithoutACookieIs401AndIgnoresTheBody(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertStatus(401)
	if res.Body != `{"message":"Unauthenticated."}` || len(setCookies(res)) != 0 {
		t.Fatalf("%s %v", res.Body, setCookies(res))
	}
}

func TestFailedCookieBorneRefreshIs401AndExpiresBothCookies(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	c := withCookies(h, "sp_refresh_token", "bad.token", "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/auth/token/refresh", nil).AssertStatus(401)
	noStore(t, res)
	if res.Body != `{"message":"Unauthenticated."}` {
		t.Fatalf("%s", res.Body)
	}
	rc, cc := rawCookie(t, res, "sp_refresh_token"), rawCookie(t, res, "sp_csrf")
	if !expired(rc) || !expired(cc) || hasPrefixAttr(rc, "Path=") != "Path=/auth/token" || hasPrefixAttr(cc, "Path=") != "Path=/" {
		t.Fatalf("not expired at their paths: %s | %s", rc, cc)
	}
	if !attr(rc, "HttpOnly") || attr(cc, "HttpOnly") {
		t.Fatalf("httponly: %s | %s", rc, cc)
	}
}

func TestDuplicateRefreshCookiesCountAsAbsent(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	req := httptest.NewRequest(http.MethodPost, "/auth/token/refresh", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-SP-CSRF", "k")
	for _, v := range []string{p.RefreshToken, p.RefreshToken} {
		req.AddCookie(&http.Cookie{Name: "sp_refresh_token", Value: v})
	}
	req.AddCookie(&http.Cookie{Name: "sp_csrf", Value: "k"})
	res := h.Do(req).AssertStatus(401)
	if res.Body != `{"message":"Unauthenticated."}` || len(setCookies(res)) != 0 {
		t.Fatalf("%s %v", res.Body, setCookies(res))
	}
	// oversize value is ignored too
	big := withCookies(h, "sp_refresh_token", p.RefreshToken+strings.Repeat("a", 600), "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	big.PostJSON("/auth/token/refresh", nil).AssertStatus(401)
}

func TestRefreshBodyIsNotAlteredByTheGlobalInputMiddleware(t *testing.T) {
	// TrimStrings/ConvertEmptyStrings are Global on Bare routes (compat item 11).
	// They match Laravel's own global middleware, so a token padded with
	// whitespace is trimmed as in PHP, "" is null (422 in body mode), and the
	// token bytes themselves are untouched.
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "  " + p.RefreshToken + "\n"}).AssertOK()
	if body(res)["refresh_token"] == nil {
		t.Fatalf("%s", res.Body)
	}
	q := h.Issue(t, "42")
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": q.RefreshToken, "password": "  keep spaces  "}).AssertOK()
}

func TestRoutePrefixMovesTheRoutesAndTheDefaultCookiePath(t *testing.T) {
	env := cookieEnv()
	env["SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX"] = "/api/v1/auth/"
	h := testapp.NewHTTP(t, env)
	p := h.Issue(t, "42")
	h.PostJSON("/auth/token/refresh", nil).AssertStatus(404)
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/api/v1/auth/token/refresh", nil).AssertOK()
	if hasPrefixAttr(rawCookie(t, res, "sp_refresh_token"), "Path=") != "Path=/api/v1/auth/token" {
		t.Fatalf("path: %s", rawCookie(t, res, "sp_refresh_token"))
	}
}

func TestEnvelopeWrapsSuccessOnlyFailuresStayPlain(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE": "laravel"})
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	data, _ := body(res)["data"].(map[string]any)
	if data == nil || data["access_token"] == nil || !strings.HasPrefix(res.Body, `{"data":{"access_token":"`) {
		t.Fatalf("laravel envelope: %s", res.Body)
	}
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "x.y"}).AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
	r := h.PostJSON("/auth/token/refresh", map[string]any{}).AssertStatus(422)
	if _, wrapped := body(r)["data"]; wrapped || body(r)["errors"] == nil {
		t.Fatalf("422 wrapped: %s", r.Body)
	}
	c := testapp.NewHTTP(t, map[string]string{"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE": "laravel", "SP_JWT_REFRESH_TRANSPORT": "cookie"})
	cr := c.PostJSON("/auth/token/refresh", nil).AssertStatus(401)
	if cr.Body != `{"message":"Unauthenticated."}` {
		t.Fatal(cr.Body)
	}
	f := withCookies(c, "sp_refresh_token", "a.b", "sp_csrf", "k")
	f.PostJSON("/auth/token/refresh", nil).AssertStatus(403).AssertExactJSON(map[string]any{"message": "CSRF token mismatch."})
}

func TestSpLaravelAPIEnvelopeIsTheOnlyModeThatWrapsFailures(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE": "sp-laravel-api"})
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	m := body(res)
	if m["success"] != true || m["error_code"] != float64(0) || m["data"] == nil {
		t.Fatalf("%s", res.Body)
	}
	fail := h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "x.y"}).AssertStatus(401)
	fm := body(fail)
	if fm["success"] != false || fm["error_code"] != float64(10002) || fm["message"] != "Unauthenticated." {
		t.Fatalf("%s", fail.Body)
	}
}

func TestEveryResponseIsNoStore(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42")
	for _, res := range []*webtest.Response{
		h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}),
		h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": "a.b"}),
		h.PostJSON("/auth/token/refresh", map[string]any{}),
		h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": "a.b"}),
	} {
		noStore(t, res)
	}
}

// --- revoke ---------------------------------------------------------------

func TestRevokeByBodyRefreshTokenReturnsAnEmptyObjectThen401WhenNothingIsLeft(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	noStore(t, res)
	if res.Body != `{}` {
		t.Fatalf("raw success body %q, want {}", res.Body)
	}
	// the session is dead: its refresh token no longer rotates
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": p.RefreshToken}).AssertStatus(401)
	// unknown / malformed / wrong secret
	for _, tok := range []string{"nope", "00000000-0000-7000-8000-000000000000." + strings.Repeat("a", 64), p.RefreshToken[:36] + "." + strings.Repeat("b", 64)} {
		r := h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": tok}).AssertStatus(401)
		if r.Body != `{"message":"Unauthenticated."}` {
			t.Fatalf("%s", r.Body)
		}
	}
	// nothing to revoke with: 401
	h.PostJSON("/auth/token/revoke", map[string]any{}).AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestRevokingAnAlreadyRevokedTokenStillSucceeds(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42")
	h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
}

func TestRevokeLaravelEnvelopeIsDataEmptyList(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE": "laravel"})
	p := h.Issue(t, "42")
	res := h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	if res.Body != `{"data":[]}` {
		t.Fatalf("laravel revoke body %q", res.Body)
	}
	h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": "a.b"}).AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestRevokePrefersTheBearerSessionOverTheBody(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	mine, other := h.Issue(t, "42"), h.Issue(t, "42")
	res := h.WithToken(mine.AccessToken).PostJSON("/auth/token/revoke", map[string]any{"refresh_token": other.RefreshToken}).AssertOK()
	if res.Body != `{}` {
		t.Fatal(res.Body)
	}
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": mine.RefreshToken}).AssertStatus(401)
	// the body token's session was not the one revoked
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": other.RefreshToken}).AssertOK()
	// the bearer's access token is dead too
	h.WithToken(mine.AccessToken).PostJSON("/auth/token/revoke", map[string]any{}).AssertStatus(401)
}

func TestRevokeWithABearerAndNoOtherTokenWorks(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	h.WithToken(p.AccessToken).PostJSON("/auth/token/revoke", nil).AssertOK()
	h.PostJSON("/auth/token/revoke", nil).AssertStatus(401)
}

func TestCookieRevokeNeedsCSRFAndExpiresBothCookies(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	denied := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "k").PostJSON("/auth/token/revoke", nil).AssertStatus(403)
	if denied.Body != `{"message":"CSRF token mismatch."}` || len(setCookies(denied)) != 0 {
		t.Fatalf("%s %v", denied.Body, setCookies(denied))
	}
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/auth/token/revoke", nil).AssertOK()
	if res.Body != `{}` || !expired(rawCookie(t, res, "sp_refresh_token")) || !expired(rawCookie(t, res, "sp_csrf")) {
		t.Fatalf("%s %v", res.Body, setCookies(res))
	}
	// already revoked, cookie sent again: still success and cookies still expired
	again := c.PostJSON("/auth/token/revoke", nil).AssertOK()
	if !expired(rawCookie(t, again, "sp_refresh_token")) {
		t.Fatal("cookie not expired for an already-revoked token")
	}
}

func TestCookieRevokeOfABadTokenIs401ButStillExpiresTheCookies(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	c := withCookies(h, "sp_refresh_token", "bad.token", "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/auth/token/revoke", nil).AssertStatus(401)
	if res.Body != `{"message":"Unauthenticated."}` || !expired(rawCookie(t, res, "sp_refresh_token")) || !expired(rawCookie(t, res, "sp_csrf")) {
		t.Fatalf("%s %v", res.Body, setCookies(res))
	}
}

func TestCookieRevokeFallsBackFromAnEmptyBodyToTheCookieInBothMode(t *testing.T) {
	h := testapp.NewHTTP(t, map[string]string{"SP_JWT_REFRESH_TRANSPORT": "both"})
	p := h.Issue(t, "42")
	c := withCookies(h, "sp_refresh_token", p.RefreshToken, "sp_csrf", "k").WithHeader("X-SP-CSRF", "k")
	res := c.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": ""}).AssertOK()
	if !expired(rawCookie(t, res, "sp_refresh_token")) {
		t.Fatalf("%v", setCookies(res))
	}
	// a body token in both mode needs no CSRF and still clears a sent cookie
	q := h.Issue(t, "42")
	r2 := withCookies(h, "sp_refresh_token", "whatever").PostJSON("/auth/token/revoke", map[string]any{"refresh_token": q.RefreshToken}).AssertOK()
	if !expired(rawCookie(t, r2, "sp_refresh_token")) {
		t.Fatalf("%v", setCookies(r2))
	}
}

func TestBodyTransportRevokeIgnoresTheCookieAndNeverTouchesCookies(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := h.Issue(t, "42")
	c := withCookies(h, "sp_refresh_token", p.RefreshToken)
	res := c.PostJSON("/auth/token/revoke", map[string]any{}).AssertStatus(401)
	if len(setCookies(res)) != 0 {
		t.Fatalf("%v", setCookies(res))
	}
	ok := c.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertOK()
	if len(setCookies(ok)) != 0 {
		t.Fatalf("%v", setCookies(ok))
	}
}

func TestCookieTransportRevokeIgnoresTheBodyToken(t *testing.T) {
	h := testapp.NewHTTP(t, cookieEnv())
	p := h.Issue(t, "42")
	h.PostJSON("/auth/token/revoke", map[string]any{"refresh_token": p.RefreshToken}).AssertStatus(401)
}
