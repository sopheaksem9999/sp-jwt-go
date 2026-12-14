package oauth_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

func exchangeRig(t *testing.T, env map[string]string) (*rig, *oauth.ClientSecret, *oauth.ClientSecret) {
	t.Helper()
	all := map[string]string{"SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED": "true"}
	for k, v := range env {
		all[k] = v
	}
	r := newRig(t, engines()[0], all)
	src := r.client(true, []string{"client_credentials", exchangeGrant}, []string{"a", "b", "c"})
	return r, src, src
}

func exch(r *rig, c *oauth.ClientSecret, subject, scope string) (*oauth.TokenResponse, error) {
	p := oauth.Params{"grant_type": exchangeGrant, "subject_token": subject, "subject_token_type": accessType}
	if scope != "" {
		p["scope"] = scope
	}
	return r.token(c, p)
}

func TestTokenExchangeNarrowsScopeKeepsTheSubjectAndRecordsTheChain(t *testing.T) {
	r, c, _ := exchangeRig(t, nil)
	subject := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a b c"})
	res, err := exch(r, c, subject.AccessToken, "a b")
	if err != nil {
		t.Fatal(err)
	}
	if !accessRe.MatchString(res.AccessToken) || res.RefreshToken != "" || strings.Join(res.Scopes, " ") != "a b" || res.ExpiresIn > 3600 {
		t.Fatalf("%+v", res)
	}
	p, err := r.svc.ValidateResourceToken(r.ctx, res.AccessToken)
	if err != nil || p.GrantType != exchangeGrant {
		t.Fatalf("%+v %v", p, err)
	}
	sp, _ := r.svc.ValidateResourceToken(r.ctx, subject.AccessToken)
	act, _ := p.Claims["act"].(map[string]any)
	if act["client_id"] != c.Client.ID || p.Claims["exchanged_from"] != sp.TokenID || p.Claims["exchange_depth"] != float64(1) && p.Claims["exchange_depth"] != 1 {
		t.Fatalf("claims %+v", p.Claims)
	}
	// no scope asked for: everything the subject and the client allow
	all, err := exch(r, c, subject.AccessToken, "")
	if err != nil || strings.Join(all.Scopes, " ") != "a b c" {
		t.Fatalf("%+v %v", all, err)
	}
}

func TestTokenExchangeRefusals(t *testing.T) {
	r, c, _ := exchangeRig(t, nil)
	subject := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a"})
	_, err := exch(r, c, subject.AccessToken, "a b")
	wantErr(t, err, "invalid_scope", 400) // b is the client's but not the subject's
	_, err = exch(r, c, subject.AccessToken, "a zz")
	wantErr(t, err, "invalid_scope", 400)
	_, err = r.token(c, oauth.Params{"grant_type": exchangeGrant})
	wantErr(t, err, "invalid_request", 400)
	_, err = r.token(c, oauth.Params{"grant_type": exchangeGrant, "subject_token": subject.AccessToken, "subject_token_type": "urn:ietf:params:oauth:token-type:refresh_token"})
	wantErr(t, err, "invalid_request", 400)
	_, err = r.token(c, oauth.Params{"grant_type": exchangeGrant, "subject_token": subject.AccessToken, "subject_token_type": accessType, "requested_token_type": "urn:ietf:params:oauth:token-type:jwt"})
	if err != nil { // PHP ignores requested_token_type, so does this port
		t.Fatalf("requested_token_type must be ignored: %v", err)
	}
	_, err = exch(r, c, "garbage", "")
	wantErr(t, err, "invalid_grant", 400)
	_, err = exch(r, c, strings.Split(subject.AccessToken, ".")[0]+"."+strings.Repeat("0", 64), "")
	wantErr(t, err, "invalid_grant", 400)

	// a client may only exchange tokens it is allowed to
	other := r.client(true, []string{exchangeGrant}, []string{"a"})
	_, err = exch(r, other, subject.AccessToken, "a")
	wantErr(t, err, "invalid_grant", 400)
	allowed, _ := r.svc.CreateClient(r.ctx, oauth.ClientData{Name: "x", Confidential: true, AllowedGrants: []string{exchangeGrant}, AllowedScopes: []string{"a"}, ExchangeSubjectClients: []string{c.Client.ID}})
	if _, err := exch(r, allowed, subject.AccessToken, "a"); err != nil {
		t.Fatalf("listed in exchange_subject_clients: %v", err)
	}
	noGrant := r.client(true, []string{"client_credentials"}, []string{"a"})
	_, err = exch(r, noGrant, subject.AccessToken, "a")
	wantErr(t, err, "invalid_client", 401)
	// the exchanged token never outlives its subject
	r.app.Travel(30 * time.Minute)
	short := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a"})
	r.app.Travel(40 * time.Minute) // `subject` (1h) is about to expire; short is fresh
	if _, err := exch(r, c, subject.AccessToken, "a"); err == nil {
		t.Fatal("an expired subject token cannot be exchanged")
	}
	if res, err := exch(r, c, short.AccessToken, "a"); err != nil || res.ExpiresIn > 3600-40*60+5 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestTokenExchangeIsOffByDefault(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(true, []string{"client_credentials", exchangeGrant}, []string{"a"})
	s := r.mustToken(c, oauth.Params{"grant_type": "client_credentials"})
	_, err := exch(r, c, s.AccessToken, "")
	wantErr(t, err, "unsupported_grant_type", 400)
}

func TestTokenExchangeDepthIsLimited(t *testing.T) {
	for _, depth := range []int{1, 2, 5} {
		r, c, _ := exchangeRig(t, map[string]string{"SP_JWT_OAUTH_TOKEN_EXCHANGE_MAX_DEPTH": string(rune('0' + depth))})
		cur := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a"}).AccessToken
		for i := 1; i <= depth; i++ {
			res, err := exch(r, c, cur, "a")
			if err != nil {
				t.Fatalf("depth %d step %d: %v", depth, i, err)
			}
			cur = res.AccessToken
		}
		_, err := exch(r, c, cur, "a")
		wantErr(t, err, "invalid_grant", 400)
		p, _ := r.svc.ValidateResourceToken(r.ctx, cur)
		act, _ := p.Claims["act"].(map[string]any)
		if depth >= 2 && act["act"] == nil {
			t.Fatalf("nested act chain expected at depth %d: %+v", depth, p.Claims)
		}
	}
}
