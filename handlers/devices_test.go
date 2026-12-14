package handlers_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/webtest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/token"

	"context"
)

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func errsOf(m map[string]any) map[string]any { e, _ := m["errors"].(map[string]any); return e }

func devEnv(kv ...string) map[string]string {
	env := map[string]string{"SP_JWT_DEVICES_ENABLED": "true"}
	for i := 0; i+1 < len(kv); i += 2 {
		env[kv[i]] = kv[i+1]
	}
	return env
}

func devApp(t *testing.T, env map[string]string, opts ...spjwt.Option) *testapp.HTTP {
	t.Helper()
	return testapp.NewHTTP(t, env, opts...)
}

func regDevice(t *testing.T, h *testapp.HTTP) map[string]any {
	t.Helper()
	return body(h.PostJSON("/auth/devices", map[string]any{"platform": "ios", "name": "iPhone"}).AssertStatus(201))
}

func orderOf(t *testing.T, raw string, keys ...string) {
	t.Helper()
	last := -1
	for _, k := range keys {
		i := strings.Index(raw, `"`+k+`"`)
		if i <= last {
			t.Fatalf("key %s out of order in %.300s", k, raw)
		}
		last = i
	}
}

func TestDeviceRoutesAreOffByDefault(t *testing.T) {
	h := devApp(t, nil)
	h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(404)
	h.PostJSON("/auth/devices/token", map[string]any{"credential": "x"}).AssertStatus(404)
}

func TestRegisterReturns201WithTheContractShapeKeyOrderAndNoStore(t *testing.T) {
	h := devApp(t, devEnv())
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "web", "name": "Chrome", "client_version": "1.2.3"}).AssertStatus(201)
	noStore(t, res)
	orderOf(t, res.Body, "device_id", "device_credential", "access_token", "refresh_token", "token_type", "expires_in")
	m := body(res)
	id := str(m, "device_id")
	cred := str(m, "device_credential")
	if !token.IsUUID(id) || !strings.HasPrefix(cred, id+".") || len(cred) != len(id)+1+64 {
		t.Fatalf("device_id %q credential %q", id, cred)
	}
	if m["token_type"] != "Bearer" || m["access_token"] == "" || m["refresh_token"] == "" {
		t.Fatalf("payload %v", m)
	}
	if exp, _ := m["expires_in"].(float64); exp < 890 || exp > 900 {
		t.Fatalf("expires_in %v", m["expires_in"])
	}
	if len(setCookies(res)) != 0 {
		t.Fatalf("cookies on the body transport: %v", setCookies(res))
	}
}

func TestTheAccessTokenOfARegistrationIsADeviceToken(t *testing.T) {
	h := devApp(t, devEnv())
	m := body(h.PostJSON("/auth/devices", map[string]any{"platform": "android"}).AssertStatus(201))
	v, err := h.Svc.ValidateAccess(h.Context(), str(m, "access_token"))
	if err != nil {
		t.Fatal(err)
	}
	if !token.IsDeviceToken(v) || v.Claims.SubjectRef == nil || v.Claims.SubjectRef.Type != "device" || v.Claims.SubjectRef.ID != m["device_id"] {
		t.Fatalf("claims %+v", v.Claims)
	}
	if v.Record.UserType != token.DeviceUserType || v.Record.DeviceID != m["device_id"] {
		t.Fatalf("row %+v", v.Record)
	}
	if v.Record.IPAddress == "" {
		t.Fatalf("the client address was not recorded: %+v", v.Record)
	}
}

func TestEveryPlatformIsAcceptedAndAnythingElseIs422(t *testing.T) {
	h := devApp(t, devEnv())
	for _, p := range []string{"web", "ios", "android", "desktop"} {
		h.PostJSON("/auth/devices", map[string]any{"platform": p}).AssertStatus(201)
	}
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "toaster"}).AssertStatus(422)
	noStore(t, res)
	if res.Body != `{"message":"The selected platform is invalid.","errors":{"platform":["The selected platform is invalid."]}}` {
		t.Fatalf("body %s", res.Body)
	}
	for name, payload := range map[string]map[string]any{
		"missing": {}, "null": {"platform": nil}, "number": {"platform": 5},
	} {
		if res := h.PostJSON("/auth/devices", payload); res.Status != 422 {
			t.Fatalf("%s: %d %s", name, res.Status, res.Body)
		}
	}
}

func TestRegisterValidatesNameClientVersionAndAttestationLikeLaravel(t *testing.T) {
	h := devApp(t, devEnv())
	h.PostJSON("/auth/devices", map[string]any{"platform": "web", "name": strings.Repeat("n", 255), "client_version": strings.Repeat("v", 50)}).AssertStatus(201)
	h.PostJSON("/auth/devices", map[string]any{"platform": "web", "name": nil, "client_version": nil, "attestation": nil}).AssertStatus(201)
	cases := []struct {
		name    string
		payload map[string]any
		field   string
		message string
	}{
		{"name too long", map[string]any{"platform": "web", "name": strings.Repeat("n", 256)}, "name", "The name field must not be greater than 255 characters."},
		{"version too long", map[string]any{"platform": "web", "client_version": strings.Repeat("v", 51)}, "client_version", "The client version field must not be greater than 50 characters."},
		{"name not a string", map[string]any{"platform": "web", "name": 7}, "name", "The name field must be a string."},
		{"attestation not an array", map[string]any{"platform": "web", "attestation": "x"}, "attestation", "The attestation field must be an array."},
	}
	for _, c := range cases {
		res := h.PostJSON("/auth/devices", c.payload).AssertStatus(422)
		m := body(res)
		errs, _ := m["errors"].(map[string]any)
		if m["message"] != c.message || errs[c.field] == nil {
			t.Fatalf("%s: %s", c.name, res.Body)
		}
	}
	// several failures: the first message plus "(and N more errors)"
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "toaster", "name": strings.Repeat("n", 256), "client_version": strings.Repeat("v", 51)}).AssertStatus(422)
	if m := body(res); m["message"] != "The selected platform is invalid. (and 2 more errors)" {
		t.Fatalf("%s", res.Body)
	}
}

func TestAnAttestationOver8KiBIs422AndABodyOver16KiBIs413(t *testing.T) {
	h := devApp(t, devEnv(), spjwt.WithDevices(spjwt.WithAttestation(devices.VerifierFunc(func(context.Context, devices.AttestationRequest) (bool, error) { return true, nil }))))
	big := map[string]any{"platform": "ios", "attestation": map[string]any{"blob": strings.Repeat("x", 9<<10)}}
	res := h.PostJSON("/auth/devices", big).AssertStatus(422)
	if m := body(res); errsOf(m)["attestation"] == nil {
		t.Fatalf("%s", res.Body)
	}
	h.PostJSON("/auth/devices", map[string]any{"platform": "ios", "attestation": map[string]any{"blob": strings.Repeat("x", 4<<10)}}).AssertStatus(201)
	huge, _ := json.Marshal(map[string]any{"platform": "ios", "name": strings.Repeat("x", 17<<10)})
	h.PostBody("/auth/devices", "application/json", huge).AssertStatus(413)
	h.PostBody("/auth/devices/token", "application/json", huge).AssertStatus(413)
}

func TestCredentialExchangeIs200WithAFreshPairAndNoCredentialInTheBody(t *testing.T) {
	h := devApp(t, devEnv())
	reg := regDevice(t, h)
	res := h.PostJSON("/auth/devices/token", map[string]any{"credential": reg["device_credential"]}).AssertOK()
	noStore(t, res)
	orderOf(t, res.Body, "device_id", "access_token", "refresh_token", "token_type", "expires_in")
	if strings.Contains(res.Body, "device_credential") {
		t.Fatalf("the credential must not be echoed: %s", res.Body)
	}
	m := body(res)
	if m["device_id"] != reg["device_id"] || m["access_token"] == reg["access_token"] {
		t.Fatalf("payload %v", m)
	}
	v, err := h.Svc.ValidateAccess(h.Context(), str(m, "access_token"))
	if err != nil || !token.IsDeviceToken(v) {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestBadCredentialsAre401WithTheSameMessageAndMissingOnesAre422(t *testing.T) {
	h := devApp(t, devEnv())
	reg := regDevice(t, h)
	id := str(reg, "device_id")
	for _, c := range []string{id + "." + strings.Repeat("0", 64), "nonsense", "00000000-0000-4000-8000-000000000000." + strings.Repeat("a", 64), id + "."} {
		res := h.PostJSON("/auth/devices/token", map[string]any{"credential": c}).AssertStatus(401)
		noStore(t, res)
		if res.Body != `{"message":"Device credential is invalid."}` {
			t.Fatalf("body %s", res.Body)
		}
	}
	res := h.PostJSON("/auth/devices/token", map[string]any{}).AssertStatus(422)
	if m := body(res); m["message"] != "The credential field is required." {
		t.Fatalf("%s", res.Body)
	}
	h.PostJSON("/auth/devices/token", map[string]any{"credential": 5}).AssertStatus(422)
	h.PostJSON("/auth/devices/token", map[string]any{"credential": reg["device_credential"], "attestation": "x"}).AssertStatus(422)
}

func TestARevokedDeviceCannotExchangeItsCredential(t *testing.T) {
	h := devApp(t, devEnv())
	reg := regDevice(t, h)
	svc, err := h.Pkg.Devices()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.Revoke(h.Context(), str(reg, "device_id")); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	h.PostJSON("/auth/devices/token", map[string]any{"credential": reg["device_credential"]}).AssertStatus(401)
	// its tokens died with it, also at the core refresh endpoint
	h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": reg["refresh_token"]}).AssertStatus(401)
}

func TestARegisteredDeviceRefreshesThroughTheCoreEndpointAndStaysADevice(t *testing.T) {
	h := devApp(t, devEnv())
	reg := regDevice(t, h)
	m := body(h.PostJSON("/auth/token/refresh", map[string]any{"refresh_token": reg["refresh_token"]}).AssertOK())
	v, err := h.Svc.ValidateAccess(h.Context(), str(m, "access_token"))
	if err != nil || !token.IsDeviceToken(v) || v.Record.DeviceID != reg["device_id"] {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestAttestationFailuresAreAPlain401(t *testing.T) {
	good := devices.VerifierFunc(func(_ context.Context, r devices.AttestationRequest) (bool, error) {
		return r.Data["token"] == "good", nil
	})
	t.Run("required without a verifier", func(t *testing.T) {
		h := devApp(t, devEnv("SP_JWT_DEVICES_ATTESTATION_REQUIRED", "true"))
		res := h.PostJSON("/auth/devices", map[string]any{"platform": "ios", "attestation": map[string]any{"token": "good"}}).AssertStatus(401)
		noStore(t, res)
		if res.Body != `{"message":"Device attestation is required but no verifier is bound."}` {
			t.Fatalf("%s", res.Body)
		}
	})
	t.Run("required and missing", func(t *testing.T) {
		h := devApp(t, devEnv("SP_JWT_DEVICES_ATTESTATION_REQUIRED", "true"), spjwt.WithDevices(spjwt.WithAttestation(good)))
		res := h.PostJSON("/auth/devices", map[string]any{"platform": "ios"}).AssertStatus(401)
		if res.Body != `{"message":"Device attestation is required."}` {
			t.Fatalf("%s", res.Body)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		h := devApp(t, devEnv("SP_JWT_DEVICES_ATTESTATION_REQUIRED", "true"), spjwt.WithDevices(spjwt.WithAttestation(good)))
		res := h.PostJSON("/auth/devices", map[string]any{"platform": "ios", "attestation": map[string]any{"token": "bad"}}).AssertStatus(401)
		if res.Body != `{"message":"Device attestation failed."}` {
			t.Fatalf("%s", res.Body)
		}
		h.PostJSON("/auth/devices", map[string]any{"platform": "ios", "attestation": map[string]any{"token": "good"}}).AssertStatus(201)
	})
}

func TestRegistrationIsRateLimitedPerClientWithRetryAfter(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_DEVICES_RATE_LIMIT", "2"))
	h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(429)
	noStore(t, res)
	if ra, err := strconv.Atoi(res.Header.Get("Retry-After")); err != nil || ra < 1 || ra > 60 {
		t.Fatalf("Retry-After %q", res.Header.Get("Retry-After"))
	}
	if res.Body != `{"message":"Too Many Attempts."}` {
		t.Fatalf("body %s", res.Body)
	}
	// both routes share the limiter, like PHP's throttle on the whole group
	h.PostJSON("/auth/devices/token", map[string]any{"credential": "x"}).AssertStatus(429)
	// another client address has its own bucket
	h.WithIP("198.51.100.7").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
}

func TestTheDeviceLimiterKeysIPv6ClientsByTheirSlash64(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_DEVICES_RATE_LIMIT", "1"))
	h.WithIP("2001:db8:1:2::1").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	// same /64, another host part: the same bucket
	h.WithIP("2001:db8:1:2:ffff:eeee:dddd:cccc").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(429)
	// another /64: its own bucket
	h.WithIP("2001:db8:1:3::1").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	// IPv4 is keyed by the full address
	h.WithIP("203.0.113.5").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	h.WithIP("203.0.113.6").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	h.WithIP("203.0.113.5").PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(429)
}

func TestTheRoutePrefixIsConfigurable(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_DEVICES_ROUTE_PREFIX", "/api/v1/"))
	h.PostJSON("/api/v1/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(404)
}

func TestTheCookieTransportSetsTheRefreshCookieAndOmitsTheTokenFromTheBody(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_REFRESH_TRANSPORT", "cookie"))
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	if strings.Contains(res.Body, "refresh_token") {
		t.Fatalf("refresh token in the body: %s", res.Body)
	}
	orderOf(t, res.Body, "device_id", "device_credential", "access_token", "token_type", "expires_in")
	line := rawCookie(t, res, "sp_refresh_token")
	if cookieValue(line) == "" || res.Header.Get("X-SP-CSRF") == "" {
		t.Fatalf("cookie %q csrf %q", line, res.Header.Get("X-SP-CSRF"))
	}
}

func TestTheSpLaravelAPIEnvelopeWrapsSuccessOnly(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api"))
	res := h.PostJSON("/auth/devices", map[string]any{"platform": "web"}).AssertStatus(201)
	m := body(res)
	data, _ := m["data"].(map[string]any)
	if m["success"] != true || data["device_credential"] == nil || data["access_token"] == nil {
		t.Fatalf("envelope %s", res.Body)
	}
}

func TestADeviceTokenNeverOpensTheSessionRoutes(t *testing.T) {
	h := devApp(t, devEnv("SP_JWT_SESSION_ROUTES_ENABLED", "true"))
	reg := regDevice(t, h)
	tok := str(reg, "access_token")
	for _, c := range []struct{ method, path string }{
		{"GET", "/auth/sessions"}, {"DELETE", "/auth/sessions"},
		{"DELETE", "/auth/sessions/" + token.NewUUID()}, {"DELETE", "/auth/sessions/devices/" + fmt.Sprint(reg["device_id"])},
	} {
		var res *webtest.Response
		if c.method == "GET" {
			res = h.WithToken(tok).GetJSON(c.path)
		} else {
			res = h.WithToken(tok).DeleteJSON(c.path)
		}
		res.AssertStatus(401)
	}
	// the same holds for a PHP-minted device token: the stored user type is the Device class, no subject claim
	row, err := h.Svc.Issue(h.Context(), token.IssueRequest{UserType: token.DeviceUserType, UserID: "42", Scopes: []string{"device"}})
	if err != nil {
		t.Fatal(err)
	}
	h.WithToken(row.AccessToken).GetJSON("/auth/sessions").AssertStatus(401) // "42" is a known user id of the resolver
	// and a device token cannot revoke its session through the user path of /auth/token/revoke
	h.WithToken(tok).PostJSON("/auth/token/revoke", map[string]any{}).AssertStatus(401)
}
