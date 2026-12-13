package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRefusesProductionAndNonLoopback(t *testing.T) {
	for _, env := range []string{"production", "Production", "prod", "live"} {
		if err := refuse(env); err == nil {
			t.Fatalf("APP_ENV=%q must be refused", env)
		}
	}
	for _, env := range []string{"", "local", "testing", "dev", "development"} {
		if err := refuse(env); err != nil {
			t.Fatalf("APP_ENV=%q: %v", env, err)
		}
	}
	for _, bind := range []string{"0.0.0.0", "10.0.0.5", "::", "example.com"} {
		if _, err := parseBind(bind, 8000); err == nil {
			t.Fatalf("bind %q must be refused", bind)
		}
	}
	for _, bind := range []string{"127.0.0.1", "127.0.0.2"} {
		if _, err := parseBind(bind, 8000); err != nil {
			t.Fatalf("bind %q: %v", bind, err)
		}
	}
}

func TestServerServesTheHostRoutesAndPrintsTheEnvLines(t *testing.T) {
	t.Setenv("APP_ENV", "testing")
	var env bytes.Buffer
	srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	vars := map[string]string{}
	sc := bufio.NewScanner(&env)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		vars[k] = v
	}
	for _, k := range []string{"SP_CONTRACT_URL", "SP_CONTRACT_TOKEN", "SP_CONTRACT_ISSUER", "SP_CONTRACT_USER_EMAIL", "SP_CONTRACT_USER_PASSWORD", "SP_CONTRACT_END"} {
		if vars[k] == "" {
			t.Fatalf("env line %s missing: %v", k, vars)
		}
	}
	if vars["SP_CONTRACT_URL"] != vars["SP_CONTRACT_ISSUER"] || !strings.HasPrefix(vars["SP_CONTRACT_URL"], "http://127.0.0.1:") {
		t.Fatalf("url %q issuer %q", vars["SP_CONTRACT_URL"], vars["SP_CONTRACT_ISSUER"])
	}
	base := vars["SP_CONTRACT_URL"]

	post := func(path string, body any, hdr ...string) (*http.Response, map[string]any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		return res, m
	}

	res, m := post("/auth/login", map[string]any{"email": vars["SP_CONTRACT_USER_EMAIL"], "password": vars["SP_CONTRACT_USER_PASSWORD"]})
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login %d %v", res.StatusCode, m)
	}
	tok, _ := m["token"].(map[string]any)
	user, _ := m["user"].(map[string]any)
	if tok["access_token"] == nil || tok["refresh_token"] == nil || user["email"] != vars["SP_CONTRACT_USER_EMAIL"] {
		t.Fatalf("login shape %v", m)
	}
	if res, _ := post("/auth/login", map[string]any{"email": vars["SP_CONTRACT_USER_EMAIL"], "password": "wrong"}); res.StatusCode != 401 {
		t.Fatalf("bad password: %d", res.StatusCode)
	}

	// the host alias of the refresh handler ignores ?case=
	res, m = post("/auth/refresh?case=x", map[string]any{"refresh_token": tok["refresh_token"]})
	if res.StatusCode != 200 || m["access_token"] == nil || m["refresh_token"] == nil || m["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh %d %v", res.StatusCode, m)
	}
	// the old one is now revoked -> 401
	if res, _ := post("/auth/refresh?case=y", map[string]any{"refresh_token": tok["refresh_token"]}); res.StatusCode != 401 {
		t.Fatalf("reuse: %d", res.StatusCode)
	}
	// logout alias
	res, _ = post("/auth/logout", map[string]any{"refresh_token": m["refresh_token"]})
	if res.StatusCode != 200 {
		t.Fatalf("logout %d", res.StatusCode)
	}

	// /me with the seeded access token; the JWKS verifies it exists
	req, _ := http.NewRequest(http.MethodGet, base+"/me", nil)
	req.Header.Set("Authorization", "Bearer "+vars["SP_CONTRACT_TOKEN"])
	meRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	meRes.Body.Close()
	if meRes.StatusCode != 200 {
		t.Fatalf("/me %d", meRes.StatusCode)
	}
	jw, err := http.Get(base + "/.well-known/sp-jwt-auth/jwks.json")
	if err != nil || jw.StatusCode != 200 {
		t.Fatalf("jwks %v %v", err, jw)
	}
	jw.Body.Close()
}

func TestSessionsAreOffUnlessAskedAndThenListTheLoginSession(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Setenv("APP_ENV", "testing")
		if on {
			t.Setenv("CONTRACT_SESSIONS", "1")
		} else {
			t.Setenv("CONTRACT_SESSIONS", "")
		}
		var env bytes.Buffer
		srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
		if err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{}
		sc := bufio.NewScanner(&env)
		for sc.Scan() {
			k, v, _ := strings.Cut(sc.Text(), "=")
			vars[k] = v
		}
		if (vars["SP_CONTRACT_SESSIONS"] == "1") != on {
			t.Fatalf("SP_CONTRACT_SESSIONS printed=%q with sessions %v", vars["SP_CONTRACT_SESSIONS"], on)
		}
		req, _ := http.NewRequest(http.MethodGet, vars["SP_CONTRACT_URL"]+"/auth/sessions", nil)
		req.Header.Set("Authorization", "Bearer "+vars["SP_CONTRACT_TOKEN"])
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if on && (res.StatusCode != 200 || !strings.Contains(string(raw), `"current":true`)) {
			t.Fatalf("sessions on: %d %s", res.StatusCode, raw)
		}
		if !on && res.StatusCode != 404 {
			t.Fatalf("sessions off: %d", res.StatusCode)
		}
		srv.Close()
	}
}

func envLines(t *testing.T, env *bytes.Buffer) map[string]string {
	t.Helper()
	vars := map[string]string{}
	sc := bufio.NewScanner(env)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		vars[k] = v
	}
	return vars
}

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m
}

// The MFA routes are host code (like the PHP package): the harness mounts a thin
// handler over the brokers, and only when CONTRACT_MFA=1.
func TestMFARoutesAreOffUnlessAskedAndThenRunTheSecondFactorFlow(t *testing.T) {
	t.Setenv("APP_ENV", "testing")
	t.Setenv("CONTRACT_MFA", "")
	var off bytes.Buffer
	srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &off})
	if err != nil {
		t.Fatal(err)
	}
	vars := envLines(t, &off)
	if vars["SP_CONTRACT_MFA_EMAIL"] != "" {
		t.Fatalf("MFA credentials printed with MFA off: %v", vars)
	}
	if code, _ := doJSON(t, http.MethodPost, vars["SP_CONTRACT_URL"]+"/auth/login/2fa", map[string]any{}); code != 404 {
		t.Fatalf("/auth/login/2fa with MFA off: %d", code)
	}
	srv.Close()

	t.Setenv("CONTRACT_MFA", "1")
	var env bytes.Buffer
	srv, err = start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	vars = envLines(t, &env)
	base := vars["SP_CONTRACT_URL"]
	if vars["SP_CONTRACT_MFA_EMAIL"] == "" || vars["SP_CONTRACT_MFA_PASSWORD"] == "" || vars["SP_CONTRACT_MFA_EMAIL"] == vars["SP_CONTRACT_USER_EMAIL"] {
		t.Fatalf("MFA credentials missing: %v", vars)
	}
	// the ordinary user still logs in without a second factor
	if code, m := doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": vars["SP_CONTRACT_USER_EMAIL"], "password": vars["SP_CONTRACT_USER_PASSWORD"]}); code != 200 || m["token"] == nil {
		t.Fatalf("plain login %d %v", code, m)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": vars["SP_CONTRACT_MFA_EMAIL"], "password": "wrong"}); code != 401 {
		t.Fatalf("wrong MFA password: %d", code)
	}
	code, m := doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": vars["SP_CONTRACT_MFA_EMAIL"], "password": vars["SP_CONTRACT_MFA_PASSWORD"]})
	challenge, _ := m["challenge_id"].(string)
	if code != 200 || challenge == "" || m["mfa_required"] != true || m["token"] != nil {
		t.Fatalf("MFA login %d %v", code, m)
	}
	lastOTP := func() string {
		code, m := doJSON(t, http.MethodGet, base+"/__contract/last-otp", nil)
		c, _ := m["code"].(string)
		if code != 200 || c == "" {
			t.Fatalf("last-otp %d %v", code, m)
		}
		return c
	}
	first := lastOTP()
	if code, m := doJSON(t, http.MethodPost, base+"/auth/login/2fa/resend", map[string]any{"challenge_id": challenge}); code != 202 || m["message"] == nil {
		t.Fatalf("resend %d %v", code, m)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/auth/login/2fa/resend", map[string]any{"challenge_id": "00000000-0000-4000-8000-000000000000"}); code != 401 {
		t.Fatalf("resend of an unknown challenge: %d", code)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/auth/login/2fa", map[string]any{"challenge_id": challenge, "code": "not-a-code"}); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	time.Sleep(1100 * time.Millisecond) // the resent code is the newest by created_at (second resolution)
	_ = first
	code, m = doJSON(t, http.MethodPost, base+"/auth/login/2fa/resend", map[string]any{"challenge_id": challenge})
	if code != 202 {
		t.Fatalf("second resend %d %v", code, m)
	}
	code, m = doJSON(t, http.MethodPost, base+"/auth/login/2fa", map[string]any{"challenge_id": challenge, "code": lastOTP()})
	tok, _ := m["token"].(map[string]any)
	if code != 200 || tok["access_token"] == nil || tok["refresh_token"] == nil {
		t.Fatalf("2fa %d %v", code, m)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/auth/login/2fa", map[string]any{"challenge_id": challenge, "code": lastOTP()}); code != 401 {
		t.Fatalf("a completed challenge verifies again: %d", code)
	}
}

// First-factor OTP is mounted only when CONTRACT_OTP=1, in test mode: the printed
// code is the one a verify must carry, and nothing is delivered.
func TestOTPRoutesAreOffUnlessAskedAndThenRunTheFirstFactorFlow(t *testing.T) {
	t.Setenv("APP_ENV", "testing")
	t.Setenv("CONTRACT_OTP", "")
	var off bytes.Buffer
	srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &off})
	if err != nil {
		t.Fatal(err)
	}
	vars := envLines(t, &off)
	if vars["SP_CONTRACT_OTP_DESTINATION"] != "" || vars["SP_CONTRACT_OTP_CODE"] != "" {
		t.Fatalf("OTP seeds printed with OTP off: %v", vars)
	}
	if code, _ := doJSON(t, http.MethodPost, vars["SP_CONTRACT_URL"]+"/otp/request", map[string]any{}); code != 404 {
		t.Fatalf("/otp/request with OTP off: %d", code)
	}
	srv.Close()

	t.Setenv("CONTRACT_OTP", "1")
	var env bytes.Buffer
	srv, err = start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	vars = envLines(t, &env)
	base, dest, fixed := vars["SP_CONTRACT_URL"], vars["SP_CONTRACT_OTP_DESTINATION"], vars["SP_CONTRACT_OTP_CODE"]
	if dest == "" || len(fixed) != 6 {
		t.Fatalf("OTP seeds missing: %v", vars)
	}
	code, m := doJSON(t, http.MethodPost, base+"/otp/request", map[string]any{"destination": dest, "channel": "email", "purpose": "login"})
	id, _ := m["otp_id"].(string)
	if code != 202 || id == "" || m["destination_masked"] == nil || m["expires_in"] == nil {
		t.Fatalf("request %d %v", code, m)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/otp/verify", map[string]any{"otp_id": id, "code": "bad"}); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	code, m = doJSON(t, http.MethodPost, base+"/otp/verify", map[string]any{"otp_id": id, "code": fixed})
	if code != 200 || m["access_token"] == nil || m["refresh_token"] == nil || m["token_type"] != "Bearer" {
		t.Fatalf("verify %d %v", code, m)
	}
	if code, _ := doJSON(t, http.MethodPost, base+"/otp/verify", map[string]any{"otp_id": id, "code": fixed}); code != 401 {
		t.Fatalf("a used code verifies again: %d", code)
	}
}

// The account routes are host code (the package ships brokers only): the harness mounts thin
// handlers over the brokers, only when CONTRACT_ACCOUNT=1; CONTRACT_API_KEYS=1 seeds an API key.
func TestAccountAndAPIKeyRoutesAreOffUnlessAskedAndThenRunTheFlows(t *testing.T) {
	t.Setenv("APP_ENV", "testing")
	t.Setenv("CONTRACT_ACCOUNT", "")
	t.Setenv("CONTRACT_API_KEYS", "")
	var off bytes.Buffer
	srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &off})
	if err != nil {
		t.Fatal(err)
	}
	vars := envLines(t, &off)
	if vars["SP_CONTRACT_API_KEY"] != "" {
		t.Fatalf("an API key printed with the module off: %v", vars)
	}
	if code, _ := doJSON(t, http.MethodPost, vars["SP_CONTRACT_URL"]+"/auth/forgot-password", map[string]any{"email": "x@example.test"}); code != 404 {
		t.Fatalf("/auth/forgot-password with the module off: %d", code)
	}
	srv.Close()

	t.Setenv("CONTRACT_ACCOUNT", "1")
	t.Setenv("CONTRACT_API_KEYS", "1")
	var env bytes.Buffer
	srv, err = start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	vars = envLines(t, &env)
	base, email := vars["SP_CONTRACT_URL"], vars["SP_CONTRACT_USER_EMAIL"]
	if !strings.HasPrefix(vars["SP_CONTRACT_API_KEY"], "spak_live_") {
		t.Fatalf("SP_CONTRACT_API_KEY not printed: %v", vars)
	}

	// forgot password answers the same for a known and an unknown address
	code, m := doJSON(t, http.MethodPost, base+"/auth/forgot-password", map[string]any{"email": email})
	if code != 200 || m["message"] == nil {
		t.Fatalf("forgot (known) %d %v", code, m)
	}
	known := m["message"]
	if code, m = doJSON(t, http.MethodPost, base+"/auth/forgot-password", map[string]any{"email": "nobody@example.test"}); code != 200 || m["message"] != known {
		t.Fatalf("forgot (unknown) %d %v", code, m)
	}
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/forgot-password", map[string]any{}); code != 422 {
		t.Fatalf("forgot without an e-mail: %d", code)
	}
	code, m = doJSON(t, http.MethodGet, base+"/__contract/last-account-token?kind=reset", nil)
	tok, _ := m["token"].(string)
	if code != 200 || tok == "" {
		t.Fatalf("last reset token %d %v", code, m)
	}
	// a wrong address and a short password are 422 and spend nothing
	body := map[string]any{"token": tok, "email": "mallory@example.test", "password": "a-new-password-1", "password_confirmation": "a-new-password-1"}
	if code, m = doJSON(t, http.MethodPost, base+"/auth/reset-password", body); code != 422 || m["errors"] == nil {
		t.Fatalf("reset for another address: %d %v", code, m)
	}
	body["email"], body["password_confirmation"] = email, "different"
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/reset-password", body); code != 422 {
		t.Fatalf("reset with a mismatched confirmation: %d", code)
	}
	body["password_confirmation"] = "a-new-password-1"
	if code, m = doJSON(t, http.MethodPost, base+"/auth/reset-password", body); code != 200 || m["message"] == nil {
		t.Fatalf("reset %d %v", code, m)
	}
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/reset-password", body); code != 422 {
		t.Fatalf("a used token resets again: %d", code)
	}
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": email, "password": vars["SP_CONTRACT_USER_PASSWORD"]}); code != 401 {
		t.Fatalf("the old password still logs in: %d", code)
	}
	if code, m = doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": email, "password": "a-new-password-1"}); code != 200 || m["token"] == nil {
		t.Fatalf("login with the new password %d %v", code, m)
	}
	// the reset revoked every earlier session of the user
	req, _ := http.NewRequest(http.MethodGet, base+"/me", nil)
	req.Header.Set("Authorization", "Bearer "+vars["SP_CONTRACT_TOKEN"])
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("a session survived the reset: %d", res.StatusCode)
	}

	// e-mail verification: resend needs a bearer; verify takes the token
	tokenOf := func() string {
		code, m := doJSON(t, http.MethodGet, base+"/__contract/last-account-token?kind=verify", nil)
		s, _ := m["token"].(string)
		if code != 200 || s == "" {
			t.Fatalf("last verify token %d %v", code, m)
		}
		return s
	}
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/resend-email-verification", nil); code != 401 {
		t.Fatalf("resend without a bearer: %d", code)
	}
	_, login := doJSON(t, http.MethodPost, base+"/auth/login", map[string]any{"email": email, "password": "a-new-password-1"})
	access, _ := login["token"].(map[string]any)["access_token"].(string)
	req, _ = http.NewRequest(http.MethodPost, base+"/auth/resend-email-verification", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	if res, err = http.DefaultClient.Do(req); err != nil || res.StatusCode != 202 {
		t.Fatalf("resend: %v %v", res, err)
	}
	res.Body.Close()
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/verify-email", map[string]any{"token": "nope"}); code != 422 {
		t.Fatalf("verify with a bad token: %d", code)
	}
	if code, m = doJSON(t, http.MethodPost, base+"/auth/verify-email", map[string]any{"token": tokenOf()}); code != 200 {
		t.Fatalf("verify %d %v", code, m)
	}
	if code, _ = doJSON(t, http.MethodPost, base+"/auth/verify-email", map[string]any{"token": tokenOf()}); code != 422 {
		t.Fatalf("a used verification token: %d", code)
	}

	// the seeded API key
	get := func(path, bearer string) int {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := get("/__contract/api-key", vars["SP_CONTRACT_API_KEY"]); c != 200 {
		t.Fatalf("api key: %d", c)
	}
	if c := get("/__contract/api-key", ""); c != 401 {
		t.Fatalf("no api key: %d", c)
	}
	if c := get("/__contract/api-key", vars["SP_CONTRACT_TOKEN"]); c != 401 {
		t.Fatalf("a JWT as an api key: %d", c)
	}
	if c := get("/__contract/api-key/write", vars["SP_CONTRACT_API_KEY"]); c != 403 {
		t.Fatalf("a missing scope: %d", c)
	}
}

func TestOAuthModePrintsSeededClientsAndServesTheEndpoints(t *testing.T) {
	t.Setenv("APP_ENV", "testing")
	t.Setenv("CONTRACT_OAUTH", "1")
	var env bytes.Buffer
	srv, err := start(context.Background(), options{bind: "127.0.0.1", port: 0, printEnv: true, out: &env})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	vars := map[string]string{}
	sc := bufio.NewScanner(&env)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		vars[k] = v
	}
	for _, k := range []string{"SP_CONTRACT_OAUTH_CLIENT_ID", "SP_CONTRACT_OAUTH_CLIENT_SECRET", "SP_CONTRACT_OAUTH_PUBLIC_CLIENT_ID", "SP_CONTRACT_OAUTH_DEVICE_CLIENT_ID"} {
		if vars[k] == "" {
			t.Fatalf("%s missing", k)
		}
	}
	body := strings.NewReader("grant_type=client_credentials&scope=records:read")
	req, _ := http.NewRequest(http.MethodPost, vars["SP_CONTRACT_URL"]+"/oauth/token", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(vars["SP_CONTRACT_OAUTH_CLIENT_ID"], vars["SP_CONTRACT_OAUTH_CLIENT_SECRET"])
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(raw), "access_token") {
		t.Fatalf("token: %d %s", res.StatusCode, raw)
	}
}
