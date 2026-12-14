package handlers_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"go.laravel.com/web"
	"go.laravel.com/webtest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func sessionsEnv(extra ...string) map[string]string {
	env := map[string]string{"SP_JWT_SESSION_ROUTES_ENABLED": "true"}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return env
}

func login(t *testing.T, h *testapp.HTTP, user, device string) *token.TokenPair {
	t.Helper()
	p, err := h.Svc.Issue(h.Context(), token.IssueRequest{
		UserType: "user", UserID: user, Scopes: []string{"a"}, DeviceID: device, DeviceName: "Phone " + device,
		IPAddress: "10.0.0.1", UserAgent: "UA/1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func notFound(t *testing.T, res *webtest.Response) {
	t.Helper()
	res.AssertStatus(404)
	if res.Body != `{"message":"Not found."}` {
		t.Fatalf("body %q", res.Body)
	}
	noStore(t, res)
}

func TestSessionRoutesAreOffByDefault(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	p := login(t, h, "42", "d1")
	h.WithToken(p.AccessToken).GetJSON("/auth/sessions").AssertStatus(404)
	h.WithToken(p.AccessToken).DeleteJSON("/auth/sessions").AssertStatus(404)
}

func TestListReturnsTheContractShapeNewestFirstAndMarksTheCurrentSession(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv())
	first := login(t, h, "42", "d1")
	second := login(t, h, "42", "d2")
	login(t, h, "43", "d9")

	res := h.WithToken(second.AccessToken).GetJSON("/auth/sessions").AssertOK()
	noStore(t, res)
	var out struct {
		Sessions []map[string]any `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(res.Body), &out); err != nil || len(out.Sessions) != 2 {
		t.Fatalf("body %s (%v)", res.Body, err)
	}
	currents := 0
	for _, s := range out.Sessions {
		if s["current"] == true {
			currents++
			if s["id"] != second.SessionID {
				t.Fatalf("wrong current: %v", s)
			}
		}
	}
	if currents != 1 {
		t.Fatalf("want exactly one current: %s", res.Body)
	}
	// the keys of every entry, in PHP's order
	if !strings.HasPrefix(res.Body, `{"sessions":[{"id":"`) {
		t.Fatalf("envelope: %.60s", res.Body)
	}
	order := []string{`"id"`, `"current"`, `"device_id"`, `"device_name"`, `"ip_address"`, `"user_agent"`, `"last_used_at"`, `"created_at"`}
	entry := res.Body[strings.Index(res.Body, "[{")+1:]
	entry = entry[:strings.Index(entry, "}")]
	last := -1
	for _, k := range order {
		i := strings.Index(entry, k)
		if i <= last {
			t.Fatalf("key %s out of order in %s", k, entry)
		}
		last = i
	}
	s := out.Sessions[0]
	if s["ip_address"] != "10.0.0.1" || s["user_agent"] != "UA/1.0" || s["device_name"] == nil {
		t.Fatalf("fields: %v", s)
	}
	// Carbon toIso8601String: +00:00, never Z, whole seconds
	if re := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$`); !re.MatchString(s["created_at"].(string)) {
		t.Fatalf("created_at %v", s["created_at"])
	}
	// the token that was just used has a last_used_at, the other has null
	used, unused := 0, 0
	for _, e := range out.Sessions {
		if e["last_used_at"] == nil {
			unused++
		} else {
			used++
		}
	}
	if used != 1 || unused != 1 || out.Sessions[0]["id"] != second.SessionID {
		t.Fatalf("last_used_at ordering: %s (first=%s)", res.Body, first.SessionID)
	}
}

func TestDeleteSessionsRevokesOthersAndKeepsTheCallers(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv())
	mine := login(t, h, "42", "d1")
	other := login(t, h, "42", "d2")
	foreign := login(t, h, "43", "d3")

	res := h.WithToken(mine.AccessToken).DeleteJSON("/auth/sessions").AssertOK()
	noStore(t, res)
	if res.Body != `{"revoked":true}` {
		t.Fatalf("body %q", res.Body)
	}
	h.WithToken(mine.AccessToken).GetJSON("/auth/sessions").AssertOK()
	h.WithToken(other.AccessToken).GetJSON("/auth/sessions").AssertStatus(401)
	h.WithToken(foreign.AccessToken).GetJSON("/auth/sessions").AssertOK()
}

func TestDeleteOneSessionAndEveryNotFoundCase(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv())
	mine := login(t, h, "42", "d1")
	other := login(t, h, "42", "d2")
	theirs := login(t, h, "43", "d3")
	c := h.WithToken(mine.AccessToken)

	for name, id := range map[string]string{
		"foreign": theirs.SessionID, "unknown": token.NewUUID(), "malformed": "not-a-session", "upper": strings.ToUpper(other.SessionID),
		"sql": "1%20OR%201=1",
	} {
		t.Run(name, func(t *testing.T) { notFound(t, c.DeleteJSON("/auth/sessions/"+id)) })
	}
	h.WithToken(theirs.AccessToken).GetJSON("/auth/sessions").AssertOK() // untouched

	res := c.DeleteJSON("/auth/sessions/" + other.SessionID).AssertOK()
	noStore(t, res)
	if res.Body != `{"revoked":true}` {
		t.Fatalf("body %q", res.Body)
	}
	h.WithToken(other.AccessToken).GetJSON("/auth/sessions").AssertStatus(401)
	// PHP answers 200 again for an already revoked session of the caller (it only checks that the
	// access row exists), so a retried DELETE stays idempotent for the clients.
	again := c.DeleteJSON("/auth/sessions/" + other.SessionID).AssertOK()
	if again.Body != `{"revoked":true}` {
		t.Fatalf("body %q", again.Body)
	}

	// a caller may sign out its own session; then its token is dead
	c.DeleteJSON("/auth/sessions/" + mine.SessionID).AssertOK()
	h.WithToken(mine.AccessToken).GetJSON("/auth/sessions").AssertStatus(401)
}

func TestDeleteDeviceRoutesBeatTheSessionIdRoute(t *testing.T) {
	// "devices/{deviceId}" and "{sessionId}" are both DELETE routes under the prefix; the fixed
	// segment must win, and a lone "devices" is a (malformed) session id.
	h := testapp.NewHTTP(t, sessionsEnv())
	keep := login(t, h, "42", "d-keep")
	a1 := login(t, h, "42", "d-a")
	a2 := login(t, h, "42", "d-a")
	foreign := login(t, h, "43", "d-a")
	c := h.WithToken(keep.AccessToken)

	notFound(t, c.DeleteJSON("/auth/sessions/devices"))
	notFound(t, c.DeleteJSON("/auth/sessions/devices/nope"))
	notFound(t, c.DeleteJSON("/auth/sessions/devices/D-A")) // exact match only

	res := c.DeleteJSON("/auth/sessions/devices/d-a").AssertOK()
	noStore(t, res)
	if res.Body != `{"revoked":true}` {
		t.Fatalf("body %q", res.Body)
	}
	for _, p := range []*token.TokenPair{a1, a2} {
		h.WithToken(p.AccessToken).GetJSON("/auth/sessions").AssertStatus(401)
	}
	h.WithToken(keep.AccessToken).GetJSON("/auth/sessions").AssertOK()
	h.WithToken(foreign.AccessToken).GetJSON("/auth/sessions").AssertOK()
	// PHP: a device that has any session of the caller answers 200 again once they are revoked.
	again := c.DeleteJSON("/auth/sessions/devices/d-a").AssertOK()
	if again.Body != `{"revoked":true}` {
		t.Fatalf("body %q", again.Body)
	}
}

func TestDeviceTokensAreRefusedOnAllFourRoutes(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv())
	user := login(t, h, "42", "d1")
	dev, err := h.Svc.Issue(h.Context(), token.IssueRequest{
		UserType: "user", UserID: "42", SubjectType: "device", SubjectID: "dev-1", DeviceID: "d1",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := h.WithToken(dev.AccessToken)
	for name, res := range map[string]*webtest.Response{
		"list":    c.GetJSON("/auth/sessions"),
		"others":  c.DeleteJSON("/auth/sessions"),
		"one":     c.DeleteJSON("/auth/sessions/" + user.SessionID),
		"devices": c.DeleteJSON("/auth/sessions/devices/d1"),
	} {
		res.AssertStatus(401)
		if res.Body != `{"message":"Unauthenticated."}` {
			t.Fatalf("%s: body %q", name, res.Body)
		}
		noStore(t, res)
	}
	h.WithToken(user.AccessToken).GetJSON("/auth/sessions").AssertOK() // nothing was revoked
}

func TestUnauthenticatedRequestsAreRefused(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv())
	p := login(t, h, "42", "d1")
	for _, bearer := range []string{"", "garbage"} {
		c := h.WithToken(bearer)
		c.GetJSON("/auth/sessions").AssertStatus(401)
		c.DeleteJSON("/auth/sessions").AssertStatus(401)
		c.DeleteJSON("/auth/sessions/" + p.SessionID).AssertStatus(401)
	}
	// a user the resolver does not know
	h.WithToken(login(t, h, "999", "d").AccessToken).GetJSON("/auth/sessions").AssertStatus(401)
}

func TestCustomPrefixAndEnvelope(t *testing.T) {
	h := testapp.NewHTTP(t, sessionsEnv(
		"SP_JWT_SESSION_ROUTES_PREFIX", "/me/sessions/",
		"SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "laravel"))
	p := login(t, h, "42", "d1")
	h.WithToken(p.AccessToken).GetJSON("/auth/sessions").AssertStatus(404)
	res := h.WithToken(p.AccessToken).GetJSON("/me/sessions").AssertOK()
	if !strings.HasPrefix(res.Body, `{"data":{"sessions":[`) {
		t.Fatalf("laravel envelope: %.120s", res.Body)
	}
	notFound(t, h.WithToken(p.AccessToken).DeleteJSON("/me/sessions/"+token.NewUUID()))
}

func TestSessionRouteMiddlewareRunsAfterTheGuard(t *testing.T) {
	var seen []string
	mw := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		c, ok := spjwt.ClaimsFrom(r.Context())
		seen = append(seen, c.Subject+":"+map[bool]string{true: "claims", false: "none"}[ok])
		if r.Method == "DELETE" {
			return web.JSON(map[string]string{"message": "slow down"}).WithStatus(429)
		}
		return next(r)
	})
	h := testapp.NewHTTP(t, sessionsEnv(), spjwt.WithSessionMiddleware(mw))
	p := login(t, h, "42", "d1")
	h.WithToken(p.AccessToken).GetJSON("/auth/sessions").AssertOK()
	h.WithToken(p.AccessToken).DeleteJSON("/auth/sessions").AssertStatus(429)
	h.WithToken("garbage").GetJSON("/auth/sessions").AssertStatus(401) // the guard runs first
	if strings.Join(seen, ",") != "42:claims,42:claims" {
		t.Fatalf("middleware saw %v", seen)
	}
}
