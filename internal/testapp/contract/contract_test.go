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
