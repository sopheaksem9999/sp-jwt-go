package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// OAuth serves the OAuth 2.0 routes of PHP's routes/oauth.php. Failures are RFC 6749 JSON
// ({"error", "error_description"}), never the {"message"} body of the other package routes.
type OAuth struct {
	// Service loads the OAuth service on first use.
	Service func() (*oauth.Service, error)
	// Legacy is SP_JWT_OAUTH_LEGACY_RESPONSES (PHP oauth_server.legacy_responses): the
	// pre-0.1.25 shapes. Failures become what Laravel renders for the exception PHP rethrows
	// (a 401 or 500 {"message"}), and an introspection is PHP's payload object cast to an array.
	Legacy bool
}

// OAuthNoStore sets Cache-Control: no-store and Pragma: no-cache on every OAuth answer,
// errors included (RFC 6749 5.1).
func OAuthNoStore() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r).WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
	})
}

type kv struct {
	k string
	v any
}

// ordered encodes pairs as a JSON object in the given order (PHP's array order).
func ordered(pairs ...kv) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(p.k)
		v, err := json.Marshal(p.v)
		if err != nil {
			v = []byte("null")
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes()
}

func oauthJSON(status int, raw []byte) *web.Response {
	return web.JSON(rawJSON(raw)).WithStatus(status)
}

func (o *OAuth) fail(r *web.Request, err error) *web.Response {
	if o.Legacy {
		return legacyFail(r, err)
	}
	return oauthFail(r, err)
}

// legacyFail is PHP's OAuthHttp::fail() with the flag on: it rethrows, and Laravel renders the
// exception. The OAuth exceptions that extend AuthenticationException (invalid client, invalid
// grant, access denied, pending, slow down, expired) are 401 {"message"}; InvalidArgumentException
// ones (unsupported grant, invalid scope, invalid request) and the malformed-token
// RuntimeException are 500 {"message":"Server Error"}. No WWW-Authenticate header.
func legacyFail(r *web.Request, err error) *web.Response {
	var oe *oauth.Error
	if errors.As(err, &oe) {
		switch {
		case oe.Code == "invalid_request", oe.Code == "invalid_scope", oe.Code == "invalid_target", oe.Code == "unsupported_grant_type", oe.Description == oauth.MalformedTokenMessage:
			return oauthJSON(http.StatusInternalServerError, ordered(kv{"message", "Server Error"}))
		default:
			return oauthJSON(http.StatusUnauthorized, ordered(kv{"message", oe.Description}))
		}
	}
	if web.StatusOf(err) == http.StatusRequestEntityTooLarge {
		return oauthFail(r, err)
	}
	slog.ErrorContext(r.Context(), "sp-jwt: an OAuth route failed", "error_type", fmt.Sprintf("%T", err))
	return oauthJSON(http.StatusInternalServerError, ordered(kv{"message", "Server Error"}))
}

func oauthFail(r *web.Request, err error) *web.Response {
	var oe *oauth.Error
	if errors.As(err, &oe) {
		res := oauthJSON(oe.Status, ordered(kv{"error", oe.Code}, kv{"error_description", oe.Description}))
		if oe.Status == http.StatusUnauthorized {
			res = res.WithHeader("WWW-Authenticate", `Basic realm="oauth"`)
		}
		return res
	}
	if web.StatusOf(err) == http.StatusRequestEntityTooLarge {
		return oauthJSON(http.StatusRequestEntityTooLarge, ordered(kv{"error", "invalid_request"}, kv{"error_description", "The request body is too large."}))
	}
	// only the type is logged: the text may hold SQL or a path
	slog.ErrorContext(r.Context(), "sp-jwt: an OAuth route failed", "error_type", fmt.Sprintf("%T", err))
	return oauthJSON(http.StatusInternalServerError, ordered(kv{"error", "server_error"}, kv{"error_description", "The server encountered an error."}))
}

// oauthBody is every body parameter the routes read. Laravel reads a JSON body like a form.
type oauthBody struct {
	GrantType          any `json:"grant_type"`
	ClientID           any `json:"client_id"`
	ClientSecret       any `json:"client_secret"`
	Code               any `json:"code"`
	RedirectURI        any `json:"redirect_uri"`
	CodeVerifier       any `json:"code_verifier"`
	RefreshToken       any `json:"refresh_token"`
	Scope              any `json:"scope"`
	SubjectToken       any `json:"subject_token"`
	SubjectTokenType   any `json:"subject_token_type"`
	RequestedTokenType any `json:"requested_token_type"`
	DeviceCode         any `json:"device_code"`
	Token              any `json:"token"`
	TokenTypeHint      any `json:"token_type_hint"`
	Resource           any `json:"resource"`
}

func s(v any) string { x, _ := v.(string); return x }

func readOAuth(r *web.Request) (oauth.Credentials, oauth.Params, oauthBody, error) {
	b, err := r.Bind[oauthBody]()
	if err != nil && web.StatusOf(err) == http.StatusRequestEntityTooLarge {
		return oauth.Credentials{}, nil, b, err
	}
	// an unparsable body is an empty one, as in Laravel
	secret, has := b.ClientSecret.(string)
	c := oauth.Credentials{ClientID: s(b.ClientID), Secret: secret, HasSecret: has, SecretInQuery: r.URL.Query().Has("client_secret")}
	if user, pass, ok := r.BasicAuth(); ok { // Basic wins over the body, like Symfony's getUser()
		c.ClientID, c.Secret, c.HasSecret = user, pass, true
	}
	p := oauth.Params{}
	for k, v := range map[string]any{
		"grant_type": b.GrantType, "code": b.Code, "redirect_uri": b.RedirectURI, "code_verifier": b.CodeVerifier, "refresh_token": b.RefreshToken,
		"scope": b.Scope, "subject_token": b.SubjectToken, "subject_token_type": b.SubjectTokenType, "requested_token_type": b.RequestedTokenType,
		"device_code": b.DeviceCode, "resource": b.Resource,
	} {
		p[k] = s(v)
	}
	return c, p, b, nil
}

// Token handles POST {prefix}/token.
func (o *OAuth) Token() web.Handler {
	return func(r *web.Request) *web.Response {
		c, p, _, err := readOAuth(r)
		if err != nil {
			return o.fail(r, err)
		}
		svc, err := o.Service()
		if err != nil {
			return o.fail(r, err)
		}
		res, err := svc.Token(r.Context(), c, p)
		if err != nil {
			return o.fail(r, err)
		}
		pairs := []kv{{"access_token", res.AccessToken}, {"token_type", res.TokenType}, {"expires_in", res.ExpiresIn}, {"scope", strings.Join(res.Scopes, " ")}}
		if res.RefreshToken != "" {
			pairs = append(pairs, kv{"refresh_token", res.RefreshToken})
		}
		return oauthJSON(http.StatusOK, ordered(pairs...))
	}
}

// DeviceAuthorization handles POST {prefix}/device_authorization.
func (o *OAuth) DeviceAuthorization() web.Handler {
	return func(r *web.Request) *web.Response {
		c, p, _, err := readOAuth(r)
		if err != nil {
			return o.fail(r, err)
		}
		svc, err := o.Service()
		if err != nil {
			return o.fail(r, err)
		}
		d, err := svc.DeviceAuthorization(r.Context(), c, p)
		if err != nil {
			return o.fail(r, err)
		}
		return oauthJSON(http.StatusOK, ordered(kv{"device_code", d.DeviceCode}, kv{"user_code", d.UserCode}, kv{"verification_uri", d.VerificationURI},
			kv{"verification_uri_complete", d.VerificationURIComplete}, kv{"expires_in", d.ExpiresIn}, kv{"interval", d.Interval}))
	}
}

// Revoke handles POST {prefix}/revoke (RFC 7009): 200 with an empty body whatever the token
// was; only a client that cannot authenticate is refused.
func (o *OAuth) Revoke() web.Handler {
	return func(r *web.Request) *web.Response {
		c, _, b, err := readOAuth(r)
		if err != nil {
			return o.fail(r, err)
		}
		svc, err := o.Service()
		if err != nil {
			return o.fail(r, err)
		}
		if err := svc.Revoke(r.Context(), c, s(b.Token), s(b.TokenTypeHint)); err != nil {
			return o.fail(r, err)
		}
		return oauthJSON(http.StatusOK, []byte("[]")) // PHP's response()->json([])
	}
}

// Introspect handles POST {prefix}/introspect (RFC 7662).
func (o *OAuth) Introspect() web.Handler {
	return func(r *web.Request) *web.Response {
		c, _, b, err := readOAuth(r)
		if err != nil {
			return o.fail(r, err)
		}
		svc, err := o.Service()
		if err != nil {
			return o.fail(r, err)
		}
		in, err := svc.Introspect(r.Context(), c, s(b.Token))
		if err != nil {
			return o.fail(r, err)
		}
		if o.Legacy {
			return oauthJSON(http.StatusOK, legacyIntrospection(in))
		}
		if !in.Active {
			return oauthJSON(http.StatusOK, ordered(kv{"active", false}))
		}
		pairs := []kv{{"active", true}, {"scope", in.Scope}, {"client_id", in.ClientID}}
		if in.Subject != "" {
			pairs = append(pairs, kv{"sub", in.Subject})
		}
		pairs = append(pairs, kv{"token_type", "Bearer"}, kv{"exp", in.ExpiresAt.Unix()}, kv{"jti", in.TokenID})
		return oauthJSON(http.StatusOK, ordered(pairs...))
	}
}

// legacyIntrospection is (array) OAuthIntrospectionPayload: camelCase members in property
// order, nulls kept, an empty array as [] and expiresAt as a Carbon JSON date.
func legacyIntrospection(in *oauth.Introspection) []byte {
	orNull := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	scopes := in.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	var claims any = []any{}
	if len(in.Claims) > 0 {
		claims = in.Claims
	}
	var expires any
	if !in.ExpiresAt.IsZero() {
		expires = in.ExpiresAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	return ordered(kv{"active", in.Active}, kv{"clientId", orNull(in.ClientID)}, kv{"userType", orNull(in.UserType)}, kv{"userId", orNull(in.Subject)},
		kv{"grantType", orNull(in.GrantType)}, kv{"scopes", scopes}, kv{"claims", claims}, kv{"tokenId", orNull(in.TokenID)}, kv{"expiresAt", expires})
}
