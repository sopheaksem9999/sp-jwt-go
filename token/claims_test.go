package token_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func payload(t testing.TB, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAccessClaimsAreTheExactContractSet(t *testing.T) {
	e := newEnv(t, func(o *token.Options) { o.Audience = "https://app.example.com" })
	r := req("42")
	r.SubjectType, r.SubjectID = "user", "42"
	r.Claims = map[string]any{"tenant": "acme"}
	pair, err := e.svc.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	m := payload(t, pair.AccessToken)
	want := []string{"aud", "exp", "iat", "iss", "jti", "nbf", "scopes", "sid", "sub", "subject", "tenant"}
	var got []string
	for k := range m {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("claims %v want %v", got, want)
	}
	if m["sub"] != "42" || m["iss"] != "https://api.example.com" || m["aud"] != "https://app.example.com" {
		t.Fatalf("claims %v", m)
	}
	if m["jti"] != pair.AccessTokenID || m["sid"] != pair.SessionID {
		t.Fatalf("jti/sid %v", m)
	}
	if iat, exp := m["iat"].(float64), m["exp"].(float64); exp != iat+900 || m["nbf"] != m["iat"] || int64(iat) != t0.Unix() {
		t.Fatalf("times %v", m)
	}
	if s := m["subject"].(map[string]any); s["type"] != "user" || s["id"] != "42" {
		t.Fatalf("subject %v", s)
	}
	header := strings.Split(pair.AccessToken, ".")[0]
	raw, _ := base64.RawURLEncoding.DecodeString(header)
	if string(raw) != `{"alg":"ES256","typ":"JWT","kid":"unit-kid"}` {
		t.Fatalf("header %s", raw)
	}
}

func TestAudienceAndSubjectAreOmittedWhenUnset(t *testing.T) {
	e := newEnv(t)
	m := payload(t, e.issue(t, "7").AccessToken)
	if _, ok := m["aud"]; ok {
		t.Fatal("aud must be omitted when unconfigured")
	}
	if _, ok := m["subject"]; ok {
		t.Fatal("subject must be omitted when unset")
	}
	if m["sub"] != "7" {
		t.Fatalf("sub must be the string 7, got %#v", m["sub"])
	}
}

func TestReservedClaimNamesAreRefusedAtIssueAndStoreNothing(t *testing.T) {
	for _, name := range []string{"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "sid", "scopes", "subject"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := req("1")
			r.Claims = map[string]any{name: "x"}
			if _, err := e.svc.Issue(context.Background(), r); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("want a reserved-claim error naming %s, got %v", name, err)
			}
			if n := liveRefresh(t, e.store, "App\\Models\\User", "1"); n != 0 {
				t.Fatalf("a refused issue stored %d rows", n)
			}
		})
	}
}

func TestParseAccessClaimsIsTyped(t *testing.T) {
	good := map[string]any{
		"iss": "i", "sub": "42", "iat": float64(1), "nbf": float64(1), "exp": float64(2),
		"jti": "01941f00-1234-7000-8000-000000000001", "sid": "01941f00-1234-7000-8000-000000000002",
		"scopes": []any{"a", "b"}, "subject": map[string]any{"type": "user", "id": "42"}, "tenant": "acme",
	}
	c, err := token.ParseAccessClaims(good)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "42" || c.ID != good["jti"] || c.SessionID != good["sid"] || !slices.Equal(c.Scopes, []string{"a", "b"}) ||
		c.SubjectRef == nil || c.SubjectRef.Type != "user" || c.Extra["tenant"] != "acme" {
		t.Fatalf("claims %+v", c)
	}
	for name, mutate := range map[string]func(m map[string]any){
		"numeric sub": func(m map[string]any) { m["sub"] = float64(42) },
		"bad jti":     func(m map[string]any) { m["jti"] = "nope" },
		"bad sid":     func(m map[string]any) { m["sid"] = 5 },
		"bad scopes":  func(m map[string]any) { m["scopes"] = "records:read" },
		"missing sid": func(m map[string]any) { delete(m, "sid") },
	} {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		mutate(m)
		if _, err := token.ParseAccessClaims(m); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

func TestTokenPairNeverPrintsTheTokens(t *testing.T) {
	e := newEnv(t)
	p := e.issue(t, "9")
	secret := strings.SplitN(p.RefreshToken, ".", 2)[1]
	for _, out := range []string{fmt.Sprint(p), fmt.Sprintf("%v|%+v|%#v|%s", p, *p, *p, p)} {
		if strings.Contains(out, secret) || strings.Contains(out, p.AccessToken) {
			t.Fatalf("pair output leaks a token: %s", out)
		}
	}
}

func TestExpiresAtMatchesTTLs(t *testing.T) {
	e := newEnv(t)
	p := e.issue(t, "9")
	if !p.AccessExpiresAt.Equal(t0.Add(15*time.Minute)) || !p.RefreshExpiresAt.Equal(t0.Add(60*24*time.Hour)) {
		t.Fatalf("expiries %v %v", p.AccessExpiresAt, p.RefreshExpiresAt)
	}
}
