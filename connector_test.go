package spjwt_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
)

func connectorApp(t *testing.T, env map[string]string) *laraveltest.Client {
	t.Helper()
	all := map[string]string{"SP_JWT_OAUTH_SERVER_ENABLED": "true", "SP_JWT_ISSUER": "https://api.example.test"}
	for k, v := range env {
		all[k] = v
	}
	return testapp.New(t, []spjwt.Option{spjwt.WithOAuthServer()}, laraveltest.Env(all))
}

const consentURL = "https://app.example.test/oauth/consent"

var dcrEnv = map[string]string{
	"SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT": consentURL,
	"SP_JWT_OAUTH_DCR_ENABLED":            "true",
	"SP_JWT_OAUTH_DCR_ALLOWED_SCOPES":     "mcp:read, mcp:write",
}

func decode(t *testing.T, body string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("not JSON: %v %s", err, body)
	}
	return out
}

func TestAuthorizationServerMetadata(t *testing.T) {
	c := connectorApp(t, dcrEnv)
	for _, doc := range []string{"oauth-authorization-server", "openid-configuration"} {
		res := c.Get("/.well-known/" + doc)
		res.AssertOK()
		got := decode(t, res.Body)
		if got["issuer"] != "https://api.example.test" || got["authorization_endpoint"] != consentURL {
			t.Fatalf("%s: %s", doc, res.Body)
		}
		for key, suffix := range map[string]string{"token_endpoint": "/oauth/token", "registration_endpoint": "/oauth/register", "revocation_endpoint": "/oauth/revoke"} {
			if v, _ := got[key].(string); !strings.HasPrefix(v, "http") || !strings.HasSuffix(v, suffix) {
				t.Errorf("%s = %v", key, got[key])
			}
		}
		if methods, _ := json.Marshal(got["token_endpoint_auth_methods_supported"]); string(methods) != `["none"]` {
			t.Errorf("auth methods = %s", methods)
		}
		if scopes, _ := json.Marshal(got["scopes_supported"]); string(scopes) != `["mcp:read","mcp:write"]` {
			t.Errorf("scopes = %s", scopes)
		}
	}

	plain := connectorApp(t, map[string]string{"SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT": consentURL})
	got := decode(t, plain.Get("/.well-known/oauth-authorization-server").Body)
	if got["registration_endpoint"] != nil || got["scopes_supported"] != nil || len(got["token_endpoint_auth_methods_supported"].([]any)) != 3 {
		t.Errorf("%v", got)
	}
	plain.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{"https://a.example.test/cb"}}).AssertNotFound()

	connectorApp(t, nil).Get("/.well-known/oauth-authorization-server").AssertNotFound()
}

func TestDynamicClientRegistration(t *testing.T) {
	c := connectorApp(t, dcrEnv)
	res := c.PostJSON("/oauth/register", map[string]any{
		"client_name": "Connector", "redirect_uris": []string{"https://claude.example.test/cb", "http://127.0.0.1:4000/cb"},
		"scope": "mcp:write admin",
	})
	res.AssertStatus(201).AssertHeader("Cache-Control", "no-store")
	got := decode(t, res.Body)
	if got["token_endpoint_auth_method"] != "none" || got["scope"] != "mcp:write" || got["client_secret"] != nil || got["client_id"] == "" {
		t.Errorf("%s", res.Body)
	}
	if grants, _ := json.Marshal(got["grant_types"]); string(grants) != `["authorization_code","refresh_token"]` {
		t.Errorf("grants = %s", grants)
	}
	// A request naming nothing inside the cap gets the cap.
	capped := decode(t, c.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{"https://a.example.test/cb"}, "scope": "openid"}).Body)
	if capped["scope"] != "mcp:read mcp:write" || capped["client_name"] != "MCP client" {
		t.Errorf("%v", capped)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	c := connectorApp(t, map[string]string{
		"SP_JWT_OAUTH_DCR_ENABLED": "true", "SP_JWT_OAUTH_DCR_RATE_LIMIT_PER_MINUTE": "100",
		"SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS": "ok.example.test,localhost",
	})
	bad := []string{
		"http://ok.example.test/cb", "https://other.example.test/cb", "https://user@ok.example.test/cb", "https://ok.example.test/cb#f",
		"https://*.example.test/cb", "https://ok.example.test\\@evil.test/cb", "https://ok.example.test/a b", "custom://ok.example.test/cb",
		"https:/ok.example.test/cb", "https:///cb", "https://ok.example.test/cb\n",
	}
	for _, uri := range bad {
		res := c.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{uri}})
		res.AssertStatus(400)
		if decode(t, res.Body)["error"] != "invalid_redirect_uri" {
			t.Errorf("%q: %s", uri, res.Body)
		}
	}
	for name, body := range map[string]map[string]any{
		"none":     {},
		"too many": {"redirect_uris": slices.Repeat([]string{"https://ok.example.test/cb"}, 11)},
	} {
		if got := decode(t, c.PostJSON("/oauth/register", body).Body)["error"]; got != "invalid_redirect_uri" {
			t.Errorf("%s: %v", name, got)
		}
	}
	ok := []string{"https://ok.example.test/cb"}
	for name, body := range map[string]map[string]any{
		"secret": {"redirect_uris": ok, "token_endpoint_auth_method": "client_secret_basic"},
		"name":   {"redirect_uris": ok, "client_name": "  "},
		"long":   {"redirect_uris": ok, "client_name": strings.Repeat("a", 256)},
	} {
		if got := decode(t, c.PostJSON("/oauth/register", body).Body)["error"]; got != "invalid_client_metadata" {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestRegistrationIsRateLimited(t *testing.T) {
	c := connectorApp(t, map[string]string{"SP_JWT_OAUTH_DCR_ENABLED": "true", "SP_JWT_OAUTH_DCR_RATE_LIMIT_PER_MINUTE": "1"})
	body := map[string]any{"redirect_uris": []string{"https://a.example.test/cb"}}
	c.PostJSON("/oauth/register", body).AssertStatus(201)
	c.PostJSON("/oauth/register", body).AssertStatus(429)
}
