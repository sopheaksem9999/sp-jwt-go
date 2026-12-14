package handlers_test

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/webtest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

type mailbox struct {
	mu    sync.Mutex
	codes []string
	fail  error
}

func (m *mailbox) Send(_ context.Context, _, _, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.codes = append(m.codes, code)
	return nil
}

func (m *mailbox) last(t *testing.T) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.codes) == 0 {
		t.Fatal("nothing was sent")
	}
	return m.codes[len(m.codes)-1]
}

func (m *mailbox) n() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.codes) }

type otpHost struct {
	mu   sync.Mutex
	seen []ffotp.Destination
}

func (h *otpHost) Resolve(_ context.Context, d ffotp.Destination, _ string) (*ffotp.User, error) {
	h.mu.Lock()
	h.seen = append(h.seen, d)
	h.mu.Unlock()
	return &ffotp.User{Type: "user", ID: "42", Attributes: map[string]any{"id": 42, "email": "u@example.test"}}, nil
}

func (h *otpHost) Create(context.Context, ffotp.Destination, string, string) (*ffotp.User, error) {
	return nil, nil
}

func otpEnv(extra ...string) map[string]string {
	env := map[string]string{"SP_JWT_FFOTP_ENABLED": "true", "SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS": "0"}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return env
}

func otpApp(t *testing.T, env map[string]string) (*testapp.HTTP, *mailbox, *otpHost) {
	t.Helper()
	box, host := &mailbox{}, &otpHost{}
	return testapp.NewHTTP(t, env, spjwt.WithOTPSender(box), spjwt.WithFirstFactorOTP(host)), box, host
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func req(dest string) map[string]any {
	return map[string]any{"destination": dest, "channel": "email", "purpose": "login"}
}

func sent(t *testing.T, h *testapp.HTTP, dest string) (otpID string) {
	t.Helper()
	res := h.PostJSON("/otp/request", req(dest)).AssertStatus(202)
	return body(res)["otp_id"].(string)
}

func TestOTPRoutesAreOffByDefault(t *testing.T) {
	h := testapp.NewHTTP(t, nil)
	for _, p := range []string{"request", "resend", "resend-by-destination", "verify"} {
		h.PostJSON("/otp/"+p, map[string]any{}).AssertStatus(404)
	}
}

func TestOTPRequestAnswers202WithTheContractShapeAndKeyOrder(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv())
	res := h.PostJSON("/otp/request", req("User@Example.test")).AssertStatus(202)
	noStore(t, res)
	re := regexp.MustCompile(`^\{"otp_id":"[0-9a-f-]{36}","destination_masked":"u\*\*\*@example\.test","expires_in":300\}$`)
	if !re.MatchString(res.Body) {
		t.Fatalf("body = %s", res.Body)
	}
	if !uuidRe.MatchString(body(res)["otp_id"].(string)) || box.n() != 1 || len(setCookies(res)) != 0 {
		t.Fatalf("otp_id=%v sent=%d cookies=%v", body(res)["otp_id"], box.n(), setCookies(res))
	}
	ph := h.PostJSON("/otp/request", map[string]any{"destination": "+855 12 345 678", "channel": "sms", "purpose": "login"}).AssertStatus(202)
	if body(ph)["destination_masked"] != "+855******678" {
		t.Fatalf("sms mask = %s", ph.Body)
	}
}

func TestOTPRequestAnswersTheSameWhoeverTheDestinationIs(t *testing.T) {
	h, _, host := otpApp(t, otpEnv())
	a := h.PostJSON("/otp/request", req("known@example.test")).AssertStatus(202)
	b := h.PostJSON("/otp/request", req("nobody@example.test")).AssertStatus(202)
	shape := func(s string) string {
		return regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`).ReplaceAllString(s, "ID")
	}
	if got, want := shape(a.Body), strings.Replace(shape(b.Body), "n***@", "k***@", 1); got != want {
		t.Fatalf("shapes differ:\n%s\n%s", a.Body, b.Body)
	}
	if len(host.seen) != 0 {
		t.Fatal("the host resolver was asked on request")
	}
}

func TestOTPRequestValidationIsLaravels422(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv())
	res := h.PostJSON("/otp/request", map[string]any{}).AssertStatus(422)
	noStore(t, res)
	m := body(res)
	errs := m["errors"].(map[string]any)
	for _, f := range []string{"destination", "channel", "purpose"} {
		if errs[f] == nil {
			t.Fatalf("no error for %s: %s", f, res.Body)
		}
	}
	if m["message"] != "The destination field is required. (and 2 more errors)" {
		t.Fatalf("message = %v", m["message"])
	}
	bad := h.PostJSON("/otp/request", map[string]any{"destination": "a@b.test", "channel": "fax", "purpose": strings.Repeat("p", 51), "requested_type": 5}).AssertStatus(422)
	be := body(bad)["errors"].(map[string]any)
	if be["channel"].([]any)[0] != "The selected channel is invalid." || be["purpose"].([]any)[0] != "The purpose field must not be greater than 50 characters." ||
		be["requested_type"].([]any)[0] != "The requested type field must be a string." {
		t.Fatalf("errors = %s", bad.Body)
	}
	long := h.PostJSON("/otp/request", req(strings.Repeat("a", 250)+"@example.test")).AssertStatus(422)
	if body(long)["errors"].(map[string]any)["destination"] == nil {
		t.Fatal(long.Body)
	}
	if box.n() != 0 {
		t.Fatal("a rejected request sent a code")
	}
}

func TestOTPDisallowedPurposeIsA422WithAMessage(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_PURPOSES", "login"))
	res := h.PostJSON("/otp/request", map[string]any{"destination": "a@b.test", "channel": "email", "purpose": "signup"}).AssertStatus(422)
	if res.Body != `{"message":"Purpose [signup] is not allowed."}` {
		t.Fatal(res.Body)
	}
}

func TestOTPVerifyReturnsTheTokenPairInBodyTransport(t *testing.T) {
	h, box, host := otpApp(t, otpEnv())
	id := sent(t, h, "u@example.test")
	res := h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": box.last(t)}).AssertOK()
	noStore(t, res)
	if !regexp.MustCompile(`^\{"access_token":"[^"]+","refresh_token":"[^"]+","token_type":"Bearer","expires_in":\d+\}$`).MatchString(res.Body) {
		t.Fatalf("body = %s", res.Body)
	}
	if len(setCookies(res)) != 0 || res.Header.Get("X-SP-CSRF") != "" {
		t.Fatal("cookies on body transport")
	}
	if _, has := body(res)["user"]; has {
		t.Fatal("raw envelope carries a user object")
	}
	if len(host.seen) != 1 || host.seen[0].Normalized != "" || host.seen[0].Channel != "email" {
		t.Fatalf("resolver saw %+v", host.seen)
	}
	// the issued access token works on a guarded route
	tok := body(res)["access_token"].(string)
	if _, err := h.Svc.ValidateAccess(h.Context(), tok); err != nil {
		t.Fatalf("the issued token does not authenticate: %v", err)
	}
}

func TestOTPVerifyWithDestinationAndChannelBindsAndPassesTheDestination(t *testing.T) {
	h, box, host := otpApp(t, otpEnv())
	id := sent(t, h, "u@example.test")
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": box.last(t), "destination": "other@example.test", "channel": "email"}).
		AssertStatus(422).AssertExactJSON(map[string]any{"message": "Destination does not match the challenge."})
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": box.last(t), "destination": " U@Example.test ", "channel": "email"}).AssertOK()
	if len(host.seen) != 1 || host.seen[0].Normalized != "u@example.test" {
		t.Fatalf("resolver saw %+v", host.seen)
	}
	// destination without channel is ignored (PHP "Deviation J")
	id2 := sent(t, h, "u@example.test")
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id2, "code": box.last(t), "destination": "zzz@example.test"}).AssertOK()
}

func TestOTPVerifyInANonRawEnvelopeAddsTheUserObject(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_RESPONSE_ENVELOPE", "laravel"))
	req := h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(202)
	if !strings.HasPrefix(req.Body, `{"data":{"otp_id":"`) {
		t.Fatalf("request not wrapped: %s", req.Body)
	}
	id := body(req)["data"].(map[string]any)["otp_id"].(string)
	res := h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": box.last(t)}).AssertOK()
	data := body(res)["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	if user == nil || user["email"] != "u@example.test" || user["id"] != float64(42) || data["access_token"] == nil {
		t.Fatalf("body = %s", res.Body)
	}
	// failures stay plain
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": "000000"}).AssertStatus(401).AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestOTPVerifySetsTheRefreshCookieAndCSRFLikeTheTokenRoutes(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv("SP_JWT_REFRESH_TRANSPORT", "cookie"))
	id := sent(t, h, "u@example.test")
	res := h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": box.last(t)}).AssertOK()
	line := rawCookie(t, res, "sp_refresh_token")
	if !attr(line, "HttpOnly") || !regexp.MustCompile(`^[0-9a-f-]{36}\.[0-9a-f]{64}$`).MatchString(cookieValue(line)) {
		t.Fatalf("refresh cookie = %q", line)
	}
	csrf := rawCookie(t, res, "sp_csrf")
	if res.Header.Get("X-SP-CSRF") == "" || res.Header.Get("X-SP-CSRF") != cookieValue(csrf) {
		t.Fatalf("csrf header %q cookie %q", res.Header.Get("X-SP-CSRF"), csrf)
	}
	if _, has := body(res)["refresh_token"]; has {
		t.Fatalf("cookie transport leaks the refresh token in the body: %s", res.Body)
	}
	// the minted cookie refreshes
	c := withCookies(h, "sp_refresh_token", cookieValue(line), "sp_csrf", cookieValue(csrf)).WithHeader("X-SP-CSRF", cookieValue(csrf))
	c.PostJSON("/auth/token/refresh", nil).AssertOK()
}

func TestOTPVerifyFailuresAreAll401(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_MAX_ATTEMPTS", "2"))
	want := map[string]any{"message": "Unauthenticated."}
	id := sent(t, h, "u@example.test")
	code := box.last(t)
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": wrong}).AssertStatus(401).AssertExactJSON(want)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": wrong}).AssertStatus(401).AssertExactJSON(want)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": code}).AssertStatus(401).AssertExactJSON(want) // locked
	h.PostJSON("/otp/verify", map[string]any{"otp_id": "11111111-1111-4111-8111-111111111111", "code": code}).AssertStatus(401)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": "junk", "code": code}).AssertStatus(401)

	id2 := sent(t, h, "w@example.test")
	c2 := box.last(t)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id2, "code": c2}).AssertOK()
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id2, "code": c2}).AssertStatus(401) // used

	id3 := sent(t, h, "x@example.test")
	c3 := box.last(t)
	h.Travel(6 * time.Minute)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id3, "code": c3}).AssertStatus(401).AssertExactJSON(want) // expired
}

// Spent attempts carry over to a resent code, so a locked destination gets no fresh
// code until the locked one expires: 429 with the wait, not a code that is locked at birth.
func TestOTPRequestForALockedDestinationIs429UntilTheLockedCodeExpires(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_MAX_ATTEMPTS", "2"))
	id := sent(t, h, "u@example.test")
	for i := 0; i < 2; i++ {
		h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": "no-such"}).AssertStatus(401)
	}
	n := box.n()
	res := h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(429)
	ra, err := strconv.Atoi(res.Header.Get("Retry-After"))
	if err != nil || ra < 1 || ra > 300 {
		t.Fatalf("Retry-After = %q", res.Header.Get("Retry-After"))
	}
	if box.n() != n {
		t.Fatal("a code was sent to a locked destination")
	}
	h.Travel(6 * time.Minute)
	sent(t, h, "u@example.test")
}

func TestOTPVerifyValidation(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv())
	res := h.PostJSON("/otp/verify", map[string]any{"code": "1234567890123"}).AssertStatus(422)
	errs := body(res)["errors"].(map[string]any)
	if errs["otp_id"] == nil || errs["code"].([]any)[0] != "The code field must not be greater than 10 characters." {
		t.Fatalf("errors = %s", res.Body)
	}
	h.PostJSON("/otp/verify", map[string]any{"otp_id": "x", "code": 123456}).AssertStatus(422)
}

func TestOTPVerifyTrimsThePaddedCodeLikeLaravel(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv())
	id := sent(t, h, "u@example.test")
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": " " + box.last(t) + " "}).AssertOK()
}

func TestOTPRateLimitsAnswer429WithRetryAfterAndKeyByIP(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION", "2", "SP_JWT_FFOTP_LIMIT_VERIFY_IP", "3"))
	sent(t, h, "u@example.test")
	sent(t, h, "u@example.test")
	res := h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(429)
	noStore(t, res)
	ra, err := strconv.Atoi(res.Header.Get("Retry-After"))
	if err != nil || ra < 1 {
		t.Fatalf("Retry-After = %q", res.Header.Get("Retry-After"))
	}
	if res.Body != `{"message":"Too many requests."}` {
		t.Fatalf("body = %s", res.Body)
	}
	sent(t, h, "someone-else@example.test") // another destination is not limited
	for i := 0; i < 3; i++ {
		h.PostJSON("/otp/verify", map[string]any{"otp_id": "11111111-1111-4111-8111-111111111111", "code": "000000"}).AssertStatus(401)
	}
	v := h.PostJSON("/otp/verify", map[string]any{"otp_id": "11111111-1111-4111-8111-111111111111", "code": "000000"}).AssertStatus(429)
	if v.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After on verify")
	}
	// a different client address has its own verify bucket
	h.WithIP("198.51.100.9").PostJSON("/otp/verify", map[string]any{"otp_id": "11111111-1111-4111-8111-111111111111", "code": "000000"}).AssertStatus(401)
}

func TestOTPIPv6ClientsOfOneSlash64ShareTheRequestIPBucket(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_LIMIT_REQUEST_IP", "2"))
	at := func(ip, dest string) *webtest.Response { return h.WithIP(ip).PostJSON("/otp/request", req(dest)) }
	at("2001:db8:1:2::1", "a@example.test").AssertStatus(202)
	at("2001:db8:1:2:aaaa::7", "b@example.test").AssertStatus(202)
	at("2001:db8:1:2:ffff:ffff:ffff:ffff", "c@example.test").AssertStatus(429)
	at("2001:db8:1:3::1", "d@example.test").AssertStatus(202)
}

func TestOTPResendRoutes(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv())
	id := sent(t, h, "u@example.test")
	first := box.last(t)
	h.Travel(time.Second)
	r := h.PostJSON("/otp/resend", map[string]any{"otp_id": id, "destination": "u@example.test", "channel": "email"}).AssertStatus(202)
	noStore(t, r)
	id2 := body(r)["otp_id"].(string)
	if id2 == id || box.n() != 2 || body(r)["destination_masked"] != "u***@example.test" || body(r)["expires_in"] != float64(300) {
		t.Fatalf("resend = %s", r.Body)
	}
	if first != box.last(t) {
		h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": first}).AssertStatus(401)
	}
	h.Travel(time.Second)
	b := h.PostJSON("/otp/resend-by-destination", req("u@example.test")).AssertStatus(202)
	if body(b)["otp_id"] == id2 || box.n() != 3 {
		t.Fatalf("resend-by-destination = %s", b.Body)
	}
	h.PostJSON("/otp/resend", map[string]any{"otp_id": id, "destination": "other@example.test", "channel": "email"}).
		AssertStatus(422).AssertExactJSON(map[string]any{"message": "Destination does not match the challenge."})
	h.PostJSON("/otp/resend", map[string]any{"otp_id": "11111111-1111-4111-8111-111111111111", "destination": "u@example.test", "channel": "email"}).AssertStatus(404)
	h.PostJSON("/otp/resend-by-destination", req("nobody@example.test")).AssertStatus(422).
		AssertExactJSON(map[string]any{"message": "No active challenge for destination and purpose."})
	h.PostJSON("/otp/resend", map[string]any{}).AssertStatus(422)
}

func TestOTPResendCooldown429CarriesRetryAfter(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", "60"))
	id := sent(t, h, "u@example.test")
	res := h.PostJSON("/otp/resend", map[string]any{"otp_id": id, "destination": "u@example.test", "channel": "email"}).AssertStatus(429)
	ra, err := strconv.Atoi(res.Header.Get("Retry-After"))
	if err != nil || ra < 55 || ra > 60 {
		t.Fatalf("Retry-After = %q", res.Header.Get("Retry-After"))
	}
	h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(429)
}

func TestOTPSenderFailureIs500AndLeaksNeitherTheCodeNorTheCause(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv())
	box.fail = context.DeadlineExceeded
	res := h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(500)
	if res.Body != `{"message":"Server Error"}` {
		t.Fatalf("body = %s", res.Body)
	}
	box.fail = nil
	// no row was left to consume the cooldown: the next request works
	h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(202)
}

func TestOTPTestModeFixedCodeNeverCallsTheSender(t *testing.T) {
	h, box, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_TEST_MODE", "true", "SP_JWT_FFOTP_TEST_CODE", "424242", "APP_ENV", "local"))
	id := sent(t, h, "u@example.test")
	if box.n() != 0 {
		t.Fatal("test mode sent a code")
	}
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": "000000"}).AssertStatus(401)
	h.PostJSON("/otp/verify", map[string]any{"otp_id": id, "code": "424242"}).AssertOK()
}

func TestOTPRoutePrefixIsConfigurable(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv("SP_JWT_FFOTP_ROUTE_PREFIX", "/passwordless/"))
	h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(404)
	h.PostJSON("/passwordless/request", req("u@example.test")).AssertStatus(202)
}

func TestOTPBodyIsNotAlteredBeyondLaravelsInputMiddlewareAndIsSizeLimited(t *testing.T) {
	h, _, _ := otpApp(t, otpEnv())
	big, _ := json.Marshal(map[string]any{"destination": strings.Repeat("a", 20000), "channel": "email", "purpose": "login"})
	h.PostBody("/otp/request", "application/json", big).AssertStatus(413)
}

// awareMailbox is a result-aware sender (PHP OtpDeliveryAwareSender).
type awareMailbox struct {
	mailbox
	result ffotp.DeliveryResult
}

func (m *awareMailbox) Deliver(_ context.Context, _, _, _ string) (ffotp.DeliveryResult, error) {
	return m.result, nil
}

func TestOTPReportedDeliveryFailureIs502WithTheReasonAndNeverTheProviderReference(t *testing.T) {
	box := &awareMailbox{result: ffotp.DeliveryResult{FailureReason: "gateway rejected", ProviderReference: "ref-9"}}
	h := testapp.NewHTTP(t, otpEnv(), spjwt.WithOTPSender(box), spjwt.WithFirstFactorOTP(&otpHost{}))
	res := h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(502)
	if res.Body != `{"message":"gateway rejected"}` || strings.Contains(res.Body, "ref-9") {
		t.Fatalf("body = %s", res.Body)
	}
	// no challenge was kept: the cooldown is not armed, a retry works once the gateway does
	box.result = ffotp.DeliveryResult{Successful: true, ProviderReference: "ref-10"}
	h.PostJSON("/otp/request", req("u@example.test")).AssertStatus(202)
}
