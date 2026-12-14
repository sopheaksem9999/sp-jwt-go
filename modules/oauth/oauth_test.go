package oauth_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

var (
	accessRe  = regexp.MustCompile(`^spoat_[a-z0-9]{24}\.[0-9a-f]{64}$`)
	refreshRe = regexp.MustCompile(`^sport_[a-z0-9]{24}\.[0-9a-f]{64}$`)
)

func TestPKCEChallengeMatchesTheRFC7636Example(t *testing.T) {
	if got := oauth.S256Challenge(verifier); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge %q", got)
	}
}

func TestClientCredentialsIssuesAnOpaqueTokenAndOnlyHashesAreStored(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"client_credentials"}, []string{"a", "b"})
		if len(c.Secret) != 64 || !strings.HasPrefix(c.Client.SecretPreview, c.Secret[:8]+"...") {
			t.Fatalf("secret %q preview %q", c.Secret, c.Client.SecretPreview)
		}
		res := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a b a"})
		if !accessRe.MatchString(res.AccessToken) || res.TokenType != "Bearer" || res.ExpiresIn < 3590 || res.ExpiresIn > 3600 {
			t.Fatalf("%+v", res)
		}
		if res.RefreshToken != "" || strings.Join(res.Scopes, " ") != "a b" {
			t.Fatalf("no refresh token and deduplicated scopes expected: %+v", res)
		}
		if e.name == "sqlite" {
			hash, _ := db.Table("sp_oauth_clients").WhereEq("id", c.Client.ID).Value[string](r.ctx, "secret_hash")
			tokenHash, _ := db.Table("sp_oauth_access_tokens").Value[string](r.ctx, "secret_hash")
			secret := strings.SplitN(res.AccessToken, ".", 2)[1]
			if len(hash) != 64 || hash == c.Secret || len(tokenHash) != 64 || tokenHash == secret {
				t.Fatalf("secrets must be HMACs at rest: %q %q", hash, tokenHash)
			}
		}
		_, err := r.token(c, oauth.Params{"grant_type": "client_credentials", "scope": "a z"})
		wantErr(t, err, "invalid_scope", 400)
	})
}

func TestClientAuthenticationFailuresAreOneInvalidClient(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(true, []string{"client_credentials"}, []string{"a"})
	other := r.client(true, []string{"authorization_code"}, []string{"a"})
	p := oauth.Params{"grant_type": "client_credentials"}
	for name, cr := range map[string]oauth.Credentials{
		"wrong secret":  {ClientID: c.Client.ID, Secret: "nope", HasSecret: true},
		"no secret":     {ClientID: c.Client.ID},
		"unknown":       {ClientID: "00000000-0000-4000-8000-000000000000", Secret: c.Secret, HasSecret: true},
		"not a uuid":    {ClientID: "x' OR '1'='1", Secret: c.Secret, HasSecret: true},
		"grant refused": {ClientID: other.Client.ID, Secret: other.Secret, HasSecret: true},
		"query secret":  {ClientID: c.Client.ID, Secret: c.Secret, HasSecret: true, SecretInQuery: true},
	} {
		_, err := r.svc.Token(r.ctx, cr, p)
		oe := wantErr(t, err, "invalid_client", 401)
		if strings.Contains(oe.Description, c.Secret) {
			t.Fatalf("%s leaks the secret", name)
		}
	}
	if _, err := r.svc.Token(r.ctx, creds(c), p); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RevokeClient(r.ctx, c.Client.ID); err != nil {
		t.Fatal(err)
	}
	_, err := r.svc.Token(r.ctx, creds(c), p)
	wantErr(t, err, "invalid_client", 401)
}

func TestUnsupportedGrantTypeAndRotatedClientSecret(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(true, []string{"client_credentials"}, []string{"a"})
	for _, g := range []string{"", "password", "implicit"} {
		_, err := r.token(c, oauth.Params{"grant_type": g})
		wantErr(t, err, "unsupported_grant_type", 400)
	}
	old := c.Secret
	n, err := r.svc.RotateClientSecret(r.ctx, c.Client.ID)
	if err != nil || n.Secret == old || len(n.Secret) != 64 {
		t.Fatalf("%v", err)
	}
	_, err = r.svc.Token(r.ctx, oauth.Credentials{ClientID: c.Client.ID, Secret: old, HasSecret: true}, oauth.Params{"grant_type": "client_credentials"})
	wantErr(t, err, "invalid_client", 401)
	if _, err := r.token(n, oauth.Params{"grant_type": "client_credentials"}); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizationCodeWithPKCEIssuesAPairAndIsSingleUse(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(false, []string{"authorization_code", "refresh_token"}, []string{"a", "b"})
		code := r.code(c, "a b", oauth.S256Challenge(verifier), "S256")
		exch := oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier}
		res := r.mustToken(c, exch)
		if !accessRe.MatchString(res.AccessToken) || !refreshRe.MatchString(res.RefreshToken) || strings.Join(res.Scopes, " ") != "a b" {
			t.Fatalf("%+v", res)
		}
		_, err := r.token(c, exch)
		wantErr(t, err, "invalid_grant", 400)
		in, err := r.svc.Introspect(r.ctx, creds(c), res.AccessToken)
		if err != nil || !in.Active || in.Subject != "42" || in.ClientID != c.Client.ID || in.Scope != "a b" || in.TokenID == "" || in.ExpiresAt.IsZero() {
			t.Fatalf("%+v %v", in, err)
		}
	})
}

func TestPKCEFailuresAreInvalidGrantAndDoNotBurnTheCode(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(false, []string{"authorization_code"}, []string{"a"})
	code := r.code(c, "a", oauth.S256Challenge(verifier), "S256")
	base := func(v string) oauth.Params {
		return oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": v}
	}
	for name, v := range map[string]string{"missing": "", "wrong": "wrong-verifier-wrong-verifier-wrong-verifier-1234"} {
		_, err := r.token(c, base(v))
		wantErr(t, err, "invalid_grant", 400)
		_ = name
	}
	bad := base(verifier)
	bad["redirect_uri"] = "https://evil.example.test/cb"
	_, err := r.token(c, bad)
	wantErr(t, err, "invalid_grant", 400)
	if _, err := r.token(c, base(verifier)); err != nil {
		t.Fatalf("the right verifier must still work: %v", err)
	}
}

func TestPublicClientsMustUsePKCEAndPlainIsAcceptedOutsideStrictMode(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	pub := r.client(false, []string{"authorization_code"}, []string{"a"})
	req := func(c *oauth.ClientSecret, ch, m string) error {
		_, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{
			ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, Scope: "a", CodeChallenge: ch, CodeChallengeMethod: m,
		})
		return err
	}
	for name, err := range map[string]error{
		"no challenge": req(pub, "", ""), "bad method": req(pub, "x", "S512"),
	} {
		if err == nil {
			t.Fatalf("%s: a public client must send a valid PKCE challenge", name)
		}
		wantErr(t, err, "invalid_request", 400)
	}
	if err := req(pub, oauth.S256Challenge(verifier), "S256"); err != nil {
		t.Fatal(err)
	}
	// PHP parity: plain is allowed outside strict mode, and a challenge with no method means plain
	if err := req(pub, verifier, "plain"); err != nil {
		t.Fatalf("plain must be accepted for a public client outside strict mode: %v", err)
	}
	rq0, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{ResponseType: "code", ClientID: pub.Client.ID, RedirectURI: redirect, Scope: "a", CodeChallenge: verifier})
	if err != nil {
		t.Fatalf("an omitted method must default to plain: %v", err)
	}
	if rq0.CodeChallengeMethod != "plain" {
		t.Fatalf("method %q, want plain", rq0.CodeChallengeMethod)
	}
	conf := r.client(true, []string{"authorization_code"}, []string{"a"})
	if err := req(conf, "", ""); err != nil {
		t.Fatalf("a confidential client may skip PKCE: %v", err)
	}
	if err := req(conf, verifier, "plain"); err != nil {
		t.Fatalf("a confidential client may use plain outside strict mode: %v", err)
	}
	// a code minted without a challenge exchanges without a verifier, as in PHP
	rq, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{ResponseType: "code", ClientID: pub.Client.ID, RedirectURI: redirect, Scope: "a", CodeChallenge: oauth.S256Challenge(verifier), CodeChallengeMethod: "S256"})
	if err != nil {
		t.Fatal(err)
	}
	rq.CodeChallenge, rq.CodeChallengeMethod = "", ""
	code, err := r.svc.ApproveAuthorizationRequest(r.ctx, rq, oauth.User{Type: userType, ID: "42"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// PHP parity: a code carrying no challenge exchanges without a verifier
	if _, err = r.token(pub, oauth.Params{"grant_type": "authorization_code", "code": code.Code, "redirect_uri": redirect}); err != nil {
		t.Fatalf("an unbound code exchanges as in PHP: %v", err)
	}
}

func TestPlainPKCEVerifierIsCheckedInConstantTimeAndMismatchRejected(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	pub := r.client(false, []string{"authorization_code"}, []string{"a"})
	exch := func(code, v string) error {
		_, err := r.token(pub, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": v})
		return err
	}
	wantErr(t, exch(r.code(pub, "a", verifier, "plain"), "wrong-"+verifier), "invalid_grant", 400)
	wantErr(t, exch(r.code(pub, "a", verifier, "plain"), ""), "invalid_grant", 400)
	if err := exch(r.code(pub, "a", verifier, "plain"), verifier); err != nil {
		t.Fatalf("matching plain verifier: %v", err)
	}
	if err := exch(r.code(pub, "a", verifier, ""), verifier); err != nil {
		t.Fatalf("omitted method is plain: %v", err)
	}
}

func TestStrictPKCERequiresS256ForEveryClientAndAVerifierOfTheRFCShape(t *testing.T) {
	r := newRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_PKCE_STRICT": "true"})
	conf := r.client(true, []string{"authorization_code"}, []string{"a"})
	req := func(ch, m string) error {
		_, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{
			ResponseType: "code", ClientID: conf.Client.ID, RedirectURI: redirect, Scope: "a", CodeChallenge: ch, CodeChallengeMethod: m,
		})
		return err
	}
	wantErr(t, req("", ""), "invalid_request", 400)
	wantErr(t, req(verifier, "plain"), "invalid_request", 400)
	if err := req(oauth.S256Challenge(verifier), "S256"); err != nil {
		t.Fatal(err)
	}
	short := "short-verifier"
	code := r.code(conf, "a", oauth.S256Challenge(short), "S256")
	_, err := r.token(conf, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": short})
	wantErr(t, err, "invalid_grant", 400)
	if _, err := r.token(conf, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": short + strings.Repeat("x", 40)}); err == nil {
		t.Fatal("a different verifier must not pass")
	}
}

func TestAuthorizationRequestValidation(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(true, []string{"authorization_code"}, []string{"a"})
	ok := oauth.AuthorizationParams{ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, Scope: "a"}
	mut := func(f func(p *oauth.AuthorizationParams)) error {
		p := ok
		f(&p)
		_, err := r.svc.ValidateAuthorizationRequest(r.ctx, p)
		return err
	}
	if err := mut(func(*oauth.AuthorizationParams) {}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, mut(func(p *oauth.AuthorizationParams) { p.ResponseType = "token" }), "invalid_request", 400)
	wantErr(t, mut(func(p *oauth.AuthorizationParams) { p.RedirectURI = redirect + "/x" }), "invalid_request", 400)
	wantErr(t, mut(func(p *oauth.AuthorizationParams) { p.ClientID = "nope" }), "invalid_request", 400)
	wantErr(t, mut(func(p *oauth.AuthorizationParams) { p.Scope = "a z" }), "invalid_scope", 400)
	cc := r.client(true, []string{"client_credentials"}, []string{"a"})
	wantErr(t, mut(func(p *oauth.AuthorizationParams) { p.ClientID = cc.Client.ID }), "invalid_request", 400)
	// a device subject can never own an authorization
	req, _ := r.svc.ValidateAuthorizationRequest(r.ctx, ok)
	if _, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, oauth.User{Type: "device", ID: "1"}, nil); err == nil {
		t.Fatal("device subjects are refused")
	}
	// consent may narrow the scope, never widen it
	if _, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, oauth.User{Type: userType, ID: "42"}, &oauth.Consent{Scopes: []string{"a", "zz"}}); err == nil {
		t.Fatal("widening must fail")
	}
	denied := r.svc.DenyAuthorizationRequest(req)
	if !strings.HasPrefix(denied, redirect+"?error=access_denied") {
		t.Fatalf("%s", denied)
	}
}

func TestExpiredAuthorizationCodeIsInvalidGrant(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(true, []string{"authorization_code"}, []string{"a"})
	code := r.code(c, "a", "", "")
	r.app.Travel(11 * time.Minute)
	_, err := r.token(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
	wantErr(t, err, "invalid_grant", 400)
}

func TestAuthorizationCodeIsBoundToItsClient(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	a := r.client(true, []string{"authorization_code"}, []string{"a"})
	b := r.client(true, []string{"authorization_code"}, []string{"a"})
	code := r.code(a, "a", "", "")
	_, err := r.token(b, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
	wantErr(t, err, "invalid_grant", 400)
	if _, err := r.token(a, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect}); err != nil {
		t.Fatalf("the owner still redeems it: %v", err)
	}
}

func TestRefreshRotationReuseRevokesTheFamilyOnlyWhenOptedIn(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY": "true"})
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		other := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		grant := func(cl *oauth.ClientSecret) *oauth.TokenResponse {
			code := r.code(cl, "a", "", "")
			return r.mustToken(cl, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
		}
		first, sibling, foreign := grant(c), grant(c), grant(other)
		rot := func(cl *oauth.ClientSecret, rt string) (*oauth.TokenResponse, error) {
			return r.token(cl, oauth.Params{"grant_type": "refresh_token", "refresh_token": rt})
		}
		second, err := rot(c, first.RefreshToken)
		if err != nil || second.RefreshToken == first.RefreshToken || !refreshRe.MatchString(second.RefreshToken) || !accessRe.MatchString(second.AccessToken) {
			t.Fatalf("%+v %v", second, err)
		}
		// a foreign client and a wrong secret change nothing
		_, err = rot(other, second.RefreshToken)
		wantErr(t, err, "invalid_grant", 400)
		wrong := first.RefreshToken[:strings.Index(first.RefreshToken, ".")+1] + strings.Repeat("0", 64)
		_, err = rot(c, wrong)
		wantErr(t, err, "invalid_grant", 400)
		if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); !in.Active {
			t.Fatal("a wrong-secret replay must revoke nothing")
		}
		// reuse of the rotated token with its real secret kills the whole family...
		_, err = rot(c, first.RefreshToken)
		wantErr(t, err, "invalid_grant", 400)
		if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); in.Active {
			t.Fatal("the successor access token must be revoked")
		}
		_, err = rot(c, second.RefreshToken)
		wantErr(t, err, "invalid_grant", 400)
		// ... and nothing else: another grant of the same user and client, and another client
		if _, err := rot(c, sibling.RefreshToken); err != nil {
			t.Fatalf("a sibling grant must survive: %v", err)
		}
		if _, err := rot(other, foreign.RefreshToken); err != nil {
			t.Fatalf("another client must survive: %v", err)
		}
	})
}

// PHP rotates by retiring the one row and issuing a fresh pair; a retired token is just invalid_grant.
func TestRefreshReuseMatchesPHPByDefault(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		code := r.code(c, "a", "", "")
		first := r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
		rot := func(rt string) (*oauth.TokenResponse, error) {
			return r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": rt})
		}
		second, err := rot(first.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		if in, _ := r.svc.Introspect(r.ctx, creds(c), first.AccessToken); !in.Active {
			t.Fatal("rotation retires the refresh row only; the old access token lives to its expiry, as PHP")
		}
		_, err = rot(first.RefreshToken)
		wantErr(t, err, "invalid_grant", 400)
		if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); !in.Active {
			t.Fatal("replaying a retired refresh token must not revoke the successor access token")
		}
		if _, err := rot(second.RefreshToken); err != nil {
			t.Fatalf("replaying a retired refresh token must not revoke the successor refresh token: %v", err)
		}
	})
}

func TestRevokingARefreshTokenRevokesOneRowByDefault(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
		code := r.code(c, "a", "", "")
		first := r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
		second := r.mustToken(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken})
		if err := r.svc.Revoke(r.ctx, creds(c), second.RefreshToken, "refresh_token"); err != nil {
			t.Fatal(err)
		}
		_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": second.RefreshToken})
		wantErr(t, err, "invalid_grant", 400)
		if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); !in.Active {
			t.Fatal("the paired access token is untouched, as PHP")
		}
		if n := r.counts(c); n.Refresh != 0 || n.Access != 2 {
			t.Fatalf("one refresh row revoked, nothing else: %+v", n)
		}
		// without a hint the access row with that public id goes too, as PHP
		if err := r.svc.Revoke(r.ctx, creds(c), second.AccessToken, ""); err != nil {
			t.Fatal(err)
		}
		if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); in.Active {
			t.Fatal("an access token revokes itself")
		}
	})
}

func TestRefreshTokenOfAPublicClientRotatesWithoutASecret(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	c := r.client(false, []string{"authorization_code", "refresh_token"}, []string{"a"})
	code := r.code(c, "a", oauth.S256Challenge(verifier), "S256")
	res := r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier})
	if _, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": res.RefreshToken}); err != nil {
		t.Fatal(err)
	}
	_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": "garbage"})
	wantErr(t, err, "invalid_grant", 400)
	_, err = r.token(c, oauth.Params{"grant_type": "refresh_token"})
	wantErr(t, err, "invalid_grant", 400)
}

func TestExpiredRefreshTokenIsInvalidGrant(t *testing.T) {
	r := newRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_REFRESH_TOKEN_TTL_DAYS": "1"})
	c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
	code := r.code(c, "a", "", "")
	res := r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
	r.app.Travel(25 * time.Hour)
	_, err := r.token(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": res.RefreshToken})
	wantErr(t, err, "invalid_grant", 400)
}

func TestIntrospectionAndRevocation(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, []string{"client_credentials"}, []string{"a"})
		o := r.client(true, []string{"client_credentials"}, []string{"a"})
		res := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "scope": "a"})
		in, err := r.svc.Introspect(r.ctx, creds(c), res.AccessToken)
		if err != nil || !in.Active || in.Subject != "" || in.Scope != "a" || in.ClientID != c.Client.ID || in.TokenID == "" {
			t.Fatalf("%+v %v", in, err)
		}
		for _, tk := range []string{"", "garbage", "spoat_unknown.token", strings.Split(res.AccessToken, ".")[0] + "." + strings.Repeat("0", 64)} {
			if in, err := r.svc.Introspect(r.ctx, creds(c), tk); err != nil || in.Active {
				t.Fatalf("%q must be inactive: %+v %v", tk, in, err)
			}
		}
		if in, _ := r.svc.Introspect(r.ctx, creds(o), res.AccessToken); in.Active {
			t.Fatal("another client's token is inactive")
		}
		_, err = r.svc.Introspect(r.ctx, oauth.Credentials{ClientID: c.Client.ID, Secret: "wrong", HasSecret: true}, res.AccessToken)
		wantErr(t, err, "invalid_client", 401)
		// another client cannot revoke it; garbage is not an error; the owner can
		if err := r.svc.Revoke(r.ctx, creds(o), res.AccessToken, ""); err != nil {
			t.Fatal(err)
		}
		if in, _ := r.svc.Introspect(r.ctx, creds(c), res.AccessToken); !in.Active {
			t.Fatal("a foreign revoke must not touch it")
		}
		if err := r.svc.Revoke(r.ctx, creds(c), "garbage", ""); err != nil {
			t.Fatal(err)
		}
		if err := r.svc.Revoke(r.ctx, creds(c), res.AccessToken, "access_token"); err != nil {
			t.Fatal(err)
		}
		if in, _ := r.svc.Introspect(r.ctx, creds(c), res.AccessToken); in.Active {
			t.Fatal("revoked")
		}
		wantErr(t, r.svc.Revoke(r.ctx, oauth.Credentials{ClientID: c.Client.ID, Secret: "x", HasSecret: true}, res.AccessToken, ""), "invalid_client", 401)
		r.app.Travel(61 * time.Minute)
		res2 := r.mustToken(c, oauth.Params{"grant_type": "client_credentials"})
		r.app.Travel(61 * time.Minute)
		if in, _ := r.svc.Introspect(r.ctx, creds(c), res2.AccessToken); in.Active {
			t.Fatal("expired")
		}
	})
}

func TestRevokingARefreshTokenRevokesItsFamilyAndAccessTokenWhenOptedIn(t *testing.T) {
	r := newRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY": "true"})
	c := r.client(true, []string{"authorization_code", "refresh_token"}, []string{"a"})
	code := r.code(c, "a", "", "")
	first := r.mustToken(c, oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
	second := r.mustToken(c, oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken})
	if err := r.svc.Revoke(r.ctx, creds(c), second.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if n := r.counts(c); n.Access != 0 || n.Refresh != 0 {
		t.Fatalf("%+v", n)
	}
	if in, _ := r.svc.Introspect(r.ctx, creds(c), second.AccessToken); in.Active {
		t.Fatal("the access token goes with the refresh token")
	}
}

func TestOwnerClaimsAreOptIn(t *testing.T) {
	r := newRig(t, engines()[0], map[string]string{"SP_JWT_OAUTH_OWNER_CLAIMS": "true"})
	cs, err := r.svc.CreateClient(r.ctx, oauth.ClientData{Name: "m2m", Confidential: true, OwnerType: "company", OwnerID: "7", AllowedGrants: []string{"client_credentials"}, AllowedScopes: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	res := r.mustToken(cs, oauth.Params{"grant_type": "client_credentials"})
	p, err := r.svc.ValidateResourceToken(r.ctx, res.AccessToken)
	if err != nil || p.Claims["owner_type"] != "company" || p.Claims["owner_id"] != "7" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, leaked := p.Claims["_family"]; leaked {
		t.Fatal("the family marker is internal")
	}
}

func TestClientCredentialsForAPublicClientFollowsPHP(t *testing.T) {
	r := newRig(t, engines()[0], nil)
	pub := r.client(false, []string{"client_credentials"}, []string{"a"})
	if _, err := r.svc.Token(r.ctx, oauth.Credentials{ClientID: pub.Client.ID}, oauth.Params{"grant_type": "client_credentials"}); err != nil {
		t.Fatalf("PHP lets a public client holding the grant use it: %v", err)
	}
}
