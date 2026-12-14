package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/cookie"
	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// MaxBodyBytes bounds the body of the token routes (a refresh token is ~100 bytes).
const MaxBodyBytes = 16 << 10

// Endpoints serves POST {prefix}/token/refresh and POST {prefix}/token/revoke
// exactly as PHP's routes/token.php does.
type Endpoints struct {
	// Tokens loads the token service on first use.
	Tokens func() (*token.Service, error)
	Cookie *cookie.Refresh
	// Transport is SP_JWT_REFRESH_TRANSPORT; anything but cookie or both is body.
	Transport string
	// Mode is SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE; Registry resolves host modes.
	Mode     string
	Registry *envelope.Registry
	// BearerSession returns the session of the request's bearer access token
	// ("" when the bearer is missing, invalid, a device's, or its user unknown).
	BearerSession func(r *web.Request) (string, error)
}

func (e *Endpoints) usesCookie() bool { return e.Transport == "cookie" || e.Transport == "both" }
func (e *Endpoints) usesBody() bool   { return e.Transport != "cookie" }
func (e *Endpoints) errs() Errors     { return Errors{Mode: e.Mode} }

type refreshBody struct {
	RefreshToken any `json:"refresh_token"`
}

// bodyToken reads refresh_token from the JSON body. A body that does not parse
// is an empty one (Laravel's input() is then empty too); an oversized one is
// refused by the framework limit and reported as the second result.
func bodyToken(r *web.Request) (value any, refused error) {
	b, err := r.Bind[refreshBody]()
	if err != nil {
		if web.StatusOf(err) == http.StatusRequestEntityTooLarge {
			return nil, err
		}
		return nil, nil
	}
	return b.RefreshToken, nil
}

func nonEmptyString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && s != ""
}

func (e *Endpoints) setCookies(res *web.Response, cookies []*http.Cookie) *web.Response {
	for _, c := range cookies {
		res = res.WithCookie(c)
	}
	return res
}

func (e *Endpoints) forget(res *web.Response) *web.Response {
	return e.setCookies(res, e.Cookie.Forget())
}

// Refresh handles POST {prefix}/token/refresh.
func (e *Endpoints) Refresh() web.Handler {
	return func(r *web.Request) *web.Response {
		errs := e.errs()
		raw, refused := bodyToken(r)
		if refused != nil {
			return errs.Render(r, refused)
		}
		var tok string
		fromCookie := false
		if !e.usesCookie() {
			s, ok := raw.(string)
			switch {
			case raw == nil || (ok && s == ""):
				return errs.Invalid("refresh_token", "The refresh token field is required.")
			case !ok:
				return errs.Invalid("refresh_token", "The refresh token field must be a string.")
			}
			tok = s
		} else if s, ok := nonEmptyString(raw); ok && e.usesBody() {
			tok = s
		} else {
			tok = e.Cookie.FromRequest(r.Cookies())
			fromCookie = tok != ""
		}
		if tok == "" {
			return errs.Unauthenticated()
		}
		if fromCookie && !e.Cookie.CSRFValid(r.Cookies(), r.Header.Get(e.Cookie.CSRFHeader())) {
			return errs.CSRFMismatch()
		}

		svc, err := e.Tokens()
		if err != nil {
			return errs.Render(r, err)
		}
		pair, err := svc.Rotate(r.Context(), tok, token.WithMeta(r.IP(), r.Header.Get("User-Agent")))
		if errors.Is(err, token.ErrUnauthenticated) {
			res := errs.Unauthenticated()
			if fromCookie {
				res = e.forget(res)
			}
			return res
		}
		if err != nil {
			return errs.Render(r, err)
		}

		wrapped, err := envelope.Wrap(e.Payload(r.Context(), pair), e.Mode, e.Registry)
		if err != nil {
			return errs.Render(r, err)
		}
		if !e.usesBody() {
			stripRefresh(wrapped, pair.RefreshToken)
		}
		return e.Attach(r.Context(), jsonResponse(http.StatusOK, wrapped), pair)
	}
}

// Payload is the token body of the contract: access_token, refresh_token (not
// with the cookie transport), token_type, expires_in, in that order once encoded.
func (e *Endpoints) Payload(ctx context.Context, pair *token.TokenPair) map[string]any {
	payload := map[string]any{"access_token": pair.AccessToken}
	if e.usesBody() {
		payload["refresh_token"] = pair.RefreshToken
	}
	payload["token_type"] = "Bearer"
	payload["expires_in"] = int(max(0, pair.AccessExpiresAt.Sub(date.Now(ctx)).Truncate(time.Second).Seconds()))
	return payload
}

// Attach sets the refresh cookie, the CSRF cookie and the CSRF header on a
// success response when the transport uses a cookie.
func (e *Endpoints) Attach(ctx context.Context, res *web.Response, pair *token.TokenPair) *web.Response {
	if !e.usesCookie() {
		return res
	}
	cookies, csrf := e.Cookie.Attach(pair.RefreshToken, pair.RefreshExpiresAt, date.Now(ctx))
	res = e.setCookies(res, cookies)
	if csrf != "" {
		res = res.WithHeader(e.Cookie.CSRFHeader(), csrf)
	}
	return res
}

// stripRefresh removes the refresh token from a wrapped body, recursively (PHP
// withoutRefreshToken), so a cookie-transport response never carries it.
func stripRefresh(m map[string]any, token string) {
	for k, v := range m {
		switch t := v.(type) {
		case string:
			if k == "refresh_token" && t == token {
				delete(m, k)
			}
		case map[string]any:
			stripRefresh(t, token)
		}
	}
}

// Revoke handles POST {prefix}/token/revoke: the bearer's session first, else
// the refresh token from the body, else the cookie (CSRF only for the cookie).
func (e *Endpoints) Revoke() web.Handler {
	return func(r *web.Request) *web.Response {
		errs := e.errs()
		svc, err := e.Tokens()
		if err != nil {
			return errs.Render(r, err)
		}
		revoked, usedCookie := false, false

		session, err := e.BearerSession(r)
		if err != nil {
			return errs.Render(r, err)
		}
		if session != "" {
			if err := svc.RevokeSession(r.Context(), session); err != nil {
				return errs.Render(r, err)
			}
			revoked = true
		} else {
			raw, refused := bodyToken(r)
			if refused != nil {
				return errs.Render(r, refused)
			}
			candidate := ""
			if s, ok := nonEmptyString(raw); ok && e.usesBody() {
				candidate = s
			}
			if candidate == "" && e.usesCookie() {
				candidate = e.Cookie.FromRequest(r.Cookies())
				usedCookie = candidate != ""
			}
			if candidate == "" {
				return errs.Unauthenticated()
			}
			if usedCookie && !e.Cookie.CSRFValid(r.Cookies(), r.Header.Get(e.Cookie.CSRFHeader())) {
				return errs.CSRFMismatch()
			}
			if revoked, err = svc.RevokeSessionByRefreshToken(r.Context(), candidate); err != nil {
				return errs.Render(r, err)
			}
		}

		var res *web.Response
		if revoked {
			wrapped, err := envelope.Wrap(map[string]any{}, e.Mode, e.Registry)
			if err != nil {
				slog.ErrorContext(r.Context(), "sp-jwt: the response envelope is not usable", "error", err)
				return errs.Server()
			}
			res = jsonResponse(http.StatusOK, wrapped)
		} else {
			res = errs.Unauthenticated()
		}
		// Clear even when the token was already revoked, so the browser drops it.
		if e.usesCookie() && e.Cookie.HasRefreshCookie(r.Cookies()) {
			res = e.forget(res)
		}
		return res
	}
}
