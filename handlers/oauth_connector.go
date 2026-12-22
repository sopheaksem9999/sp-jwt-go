package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"go.laravel.com/rate"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// Metadata is what the RFC 8414 document is built from.
type Metadata struct {
	Issuer                string
	AuthorizationEndpoint string
	Prefix                string // the OAuth routes' prefix with a leading slash, or ""
	Registration          bool
	Scopes                []string
}

// Handler serves GET /.well-known/{oauth-authorization-server,openid-configuration}.
func (m Metadata) Handler() web.Handler {
	return func(r *web.Request) *web.Response {
		base := strings.TrimRight(r.Root(), "/") + m.Prefix
		var pairs []kv
		add := func(key, value string) {
			if value != "" {
				pairs = append(pairs, kv{key, value})
			}
		}
		add("issuer", m.Issuer)
		add("authorization_endpoint", m.AuthorizationEndpoint)
		add("token_endpoint", base+"/token")
		if m.Registration {
			add("registration_endpoint", base+"/register")
		}
		add("revocation_endpoint", base+"/revoke")
		// With registration on, offering a secret method leads connectors to ask for one and fail.
		methods := []string{"none"}
		if !m.Registration {
			methods = append(methods, "client_secret_post", "client_secret_basic")
		}
		pairs = append(pairs,
			kv{"response_types_supported", []string{"code"}},
			kv{"grant_types_supported", []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken}},
			kv{"code_challenge_methods_supported", []string{"S256"}},
			kv{"token_endpoint_auth_methods_supported", methods})
		if m.Registration && len(m.Scopes) > 0 {
			pairs = append(pairs, kv{"scopes_supported", m.Scopes})
		}
		return oauthJSON(http.StatusOK, ordered(pairs...))
	}
}

// Register handles POST {prefix}/register (RFC 7591), limited per client address.
func (o *OAuth) Register(cfg oauth.Registration, perMinute int) web.Handler {
	limit := rate.PerMinute(max(perMinute, 1))
	return func(r *web.Request) *web.Response {
		if _, err := rate.Attempt(r.Context(), "sp-jwt-oauth-dcr:"+r.IP(), limit); err != nil {
			var over *rate.TooManyAttemptsError
			if !errors.As(err, &over) {
				return o.fail(r, err)
			}
			// PHP's throttle middleware answers this one, not the OAuth error handler.
			return oauthJSON(http.StatusTooManyRequests, ordered(kv{"message", "Too Many Attempts."})).
				WithHeader("Retry-After", strconv.Itoa(int(over.RetryAfter.Seconds())+1))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return o.fail(r, err)
		}
		var metadata map[string]any
		if json.Unmarshal(body, &metadata) != nil || metadata == nil {
			return o.fail(r, &oauth.Error{Status: http.StatusBadRequest, Code: "invalid_client_metadata", Description: "The request body must be a JSON object."})
		}
		svc, err := o.Service()
		if err != nil {
			return o.fail(r, err)
		}
		res, err := svc.RegisterClient(r.Context(), cfg, metadata)
		if err != nil {
			return o.fail(r, err)
		}
		c := res.Client
		return oauthJSON(http.StatusCreated, ordered(
			kv{"client_id", c.ID}, kv{"client_id_issued_at", res.IssuedAt}, kv{"client_name", c.Name}, kv{"redirect_uris", c.RedirectURIs},
			kv{"grant_types", c.AllowedGrants}, kv{"response_types", []string{"code"}}, kv{"token_endpoint_auth_method", "none"},
			kv{"scope", strings.Join(c.AllowedScopes, " ")}))
	}
}
