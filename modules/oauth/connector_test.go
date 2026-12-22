package oauth_test

import (
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

const (
	mcpResource  = "https://api.example.test/api/v1/mcp"
	otherURI     = "https://api.example.test/api/v2/mcp"
	mcpVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	mcpChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

var codeGrants = []string{"authorization_code", "refresh_token", "client_credentials"}

func (r *rig) boundCode(c *oauth.ClientSecret, resource string) (string, error) {
	req, err := r.svc.ValidateAuthorizationRequest(r.ctx, oauth.AuthorizationParams{
		ResponseType: "code", ClientID: c.Client.ID, RedirectURI: redirect, CodeChallenge: mcpChallenge, CodeChallengeMethod: "S256", Resource: resource,
	})
	if err != nil {
		return "", err
	}
	code, err := r.svc.ApproveAuthorizationRequest(r.ctx, req, oauth.User{Type: userType, ID: "42"}, nil)
	if err != nil {
		return "", err
	}
	return code.Code, nil
}

func exchange(code, resource string) oauth.Params {
	return oauth.Params{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": mcpVerifier, "resource": resource}
}

func (r *rig) resourceOf(token string) string {
	r.t.Helper()
	p, err := r.svc.ValidateResourceToken(r.ctx, token)
	if err != nil {
		r.t.Fatal(err)
	}
	return p.Resource
}

func TestAResourceStaysBoundToTheGrant(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_RESOURCES": mcpResource + "," + otherURI})
		c := r.client(true, codeGrants, nil)

		for _, bad := range []string{"https://evil.example.test/mcp", mcpResource + "#f", mcpResource + "/", "not-a-uri"} {
			_, err := r.boundCode(c, bad)
			wantErr(t, err, "invalid_target", 400)
		}
		code, err := r.boundCode(c, mcpResource)
		if err != nil {
			t.Fatal(err)
		}
		// A later step may not change it, and the refusal leaves the code usable.
		_, err = r.token(c, exchange(code, otherURI))
		wantErr(t, err, "invalid_target", 400)
		first := r.mustToken(c, exchange(code, ""))
		if got := r.resourceOf(first.AccessToken); got != mcpResource {
			t.Fatalf("resource = %q", got)
		}
		refresh := oauth.Params{"grant_type": "refresh_token", "refresh_token": first.RefreshToken, "resource": otherURI}
		_, err = r.token(c, refresh)
		wantErr(t, err, "invalid_target", 400)
		refresh["resource"] = mcpResource
		second := r.mustToken(c, refresh)
		if got := r.resourceOf(second.AccessToken); got != mcpResource {
			t.Fatalf("after refresh = %q", got)
		}

		// An unbound grant cannot gain one later.
		unbound, err := r.boundCode(c, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.token(c, exchange(unbound, mcpResource))
		wantErr(t, err, "invalid_target", 400)

		// Client credentials bind from the request.
		cc := r.mustToken(c, oauth.Params{"grant_type": "client_credentials", "resource": otherURI})
		if got := r.resourceOf(cc.AccessToken); got != otherURI {
			t.Fatalf("client_credentials = %q", got)
		}
	})
}

func TestResourcesAreIgnoredUntilConfigured(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, nil)
		c := r.client(true, codeGrants, nil)
		code, err := r.boundCode(c, "anything")
		if err != nil {
			t.Fatal(err)
		}
		res := r.mustToken(c, exchange(code, "other"))
		if got := r.resourceOf(res.AccessToken); got != "" {
			t.Fatalf("resource = %q", got)
		}
	})
}

func TestARequiredResource(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_REQUIRE_RESOURCE": "true"})
		c := r.client(true, codeGrants, nil)
		_, err := r.boundCode(c, "")
		wantErr(t, err, "invalid_target", 400)
		_, err = r.token(c, oauth.Params{"grant_type": "client_credentials"})
		wantErr(t, err, "invalid_target", 400)
		if _, err := r.boundCode(c, mcpResource); err != nil {
			t.Fatal(err)
		}
	})
}

func TestUnlistedScopesAreIgnoredOnlyWhenAsked(t *testing.T) {
	forEach(t, func(t *testing.T, e engine) {
		params := oauth.Params{"grant_type": "client_credentials", "scope": "openid offline_access"}

		strict := newRig(t, e, nil)
		_, err := strict.token(strict.client(true, codeGrants, nil), params)
		wantErr(t, err, "invalid_scope", 400)

		r := newRig(t, e, map[string]string{"SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES": "true"})
		if res := r.mustToken(r.client(true, codeGrants, nil), params); len(res.Scopes) != 0 {
			t.Fatalf("scopes = %v", res.Scopes)
		}
		// A client that lists scopes keeps refusing others.
		_, err = r.token(r.client(true, codeGrants, []string{"mcp:read"}), params)
		wantErr(t, err, "invalid_scope", 400)
	})
}
