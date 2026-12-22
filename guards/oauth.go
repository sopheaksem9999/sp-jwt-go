package guards

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// OAuthPrincipal is the principal of a request authenticated by an OAuth server access token
// (PHP OAuthPrincipal). It satisfies auth.Authenticatable, so r.User[guards.OAuthPrincipal]()
// and client.ActingAs work. UserType and UserID are empty for a client-credentials token.
type OAuthPrincipal struct {
	ClientID, UserType, UserID, GrantType string
	Scopes                                []string
	Claims                                map[string]any
	TokenID                               string
	ExpiresAt                             time.Time
	// Resource is the RFC 8707 resource the token was issued for, "" when unbound.
	Resource string
}

// AuthIdentifier implements auth.Authenticatable (the access token's row id).
func (p OAuthPrincipal) AuthIdentifier() string { return p.TokenID }

// AuthPassword implements auth.Authenticatable.
func (OAuthPrincipal) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (OAuthPrincipal) AuthRememberToken() string { return "" }

// Can reports whether the token carries the scope. Like PHP's OAuthPrincipal::can it is an exact
// match: "*" is an ordinary scope string here, not a wildcard.
func (p OAuthPrincipal) Can(scope string) bool { return slices.Contains(p.Scopes, scope) }

type oauthCtxKey struct{}

// oauthHolder is filled by the guard after the request context was forked, so the scope
// middlewares further down the chain read the principal of this request.
type oauthHolder struct {
	principal *OAuthPrincipal
	err       error // a failure that is not a refusal: answered as a plain 500
}

// OAuthPrincipalFrom returns the principal that AuthenticateOAuthToken accepted for the request.
// A request authenticated another way (client.ActingAs, a JWT) has none.
func OAuthPrincipalFrom(ctx context.Context) (OAuthPrincipal, bool) {
	h, _ := ctx.Value(oauthCtxKey{}).(*oauthHolder)
	if h == nil || h.principal == nil {
		return OAuthPrincipal{}, false
	}
	return *h.principal, true
}

// AuthenticateOAuthToken authenticates the request by its bearer OAuth server access token (PHP
// AuthenticateOAuthToken, middleware alias sp.oauth) with the framework's request guard. A missing,
// malformed, unknown, revoked or expired token, or one of a revoked client, is a plain 401
// {"message":"Unauthenticated."}; a JWT, an API key or a device credential is never an OAuth
// token. A service failure is a plain 500 that leaks nothing.
func AuthenticateOAuthToken(svc func() (*oauth.Service, error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		h := &oauthHolder{}
		ctx := context.WithValue(r.Context(), oauthCtxKey{}, h)
		guard := auth.Via[OAuthPrincipal](func(r *web.Request) (*OAuthPrincipal, error) { return authenticateOAuth(r, svc, h) })
		res := guard.Handle(r.WithContext(ctx), next)
		if h.err != nil {
			slog.ErrorContext(r.Context(), "sp-jwt: the OAuth token guard failed", "type", fmt.Sprintf("%T", h.err))
			return plain(http.StatusInternalServerError, "Server Error")
		}
		if cause := res.Cause(); cause != nil && errors.Is(cause, auth.ErrUnauthenticated) {
			return Unauthenticated()
		}
		return res
	})
}

func authenticateOAuth(r *web.Request, svc func() (*oauth.Service, error), h *oauthHolder) (*OAuthPrincipal, error) {
	if len(r.Header.Get("Authorization")) > MaxBearerBytes {
		return nil, nil
	}
	bearer := r.BearerToken()
	if bearer == "" {
		return nil, nil
	}
	s, err := svc()
	if err != nil {
		h.err = err
		return nil, nil
	}
	p, err := s.ValidateResourceToken(r.Context(), bearer)
	if errors.Is(err, oauth.ErrInvalidToken) {
		return nil, nil
	}
	if err != nil {
		h.err = err
		return nil, nil
	}
	principal := OAuthPrincipal{
		ClientID: p.ClientID, UserType: p.UserType, UserID: p.UserID, GrantType: p.GrantType,
		Scopes: p.Scopes, Claims: p.Claims, TokenID: p.TokenID, ExpiresAt: p.ExpiresAt, Resource: p.Resource,
	}
	h.principal = &principal
	return &principal, nil
}

// RequireOAuthScope passes only when the token carries every listed scope (PHP RequireOAuthScope,
// sp.oauth.scope). With no scopes it passes, so never build the list from data that can be empty.
// Without an authenticated OAuth token it is a 403. Run it after AuthenticateOAuthToken.
func RequireOAuthScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		for _, s := range scopes {
			if p, ok := OAuthPrincipalFrom(r.Context()); !ok || !p.Can(s) {
				return Forbidden()
			}
		}
		return next(r)
	})
}

// RequireAnyOAuthScope passes when the token carries at least one listed scope (sp.oauth.any_scope).
// An empty list is a 403.
func RequireAnyOAuthScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if p, ok := OAuthPrincipalFrom(r.Context()); ok {
			for _, s := range scopes {
				if p.Can(s) {
					return next(r)
				}
			}
		}
		return Forbidden()
	})
}

// RequireOAuthClient passes when the token was issued to one of the listed clients
// (sp.oauth.client). With no ids, or just an empty one, any authenticated token passes (PHP's
// quirk, kept: do not build the list from data that can be empty). Without an authenticated
// OAuth token it is a 403.
func RequireOAuthClient(clientIDs ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		p, ok := OAuthPrincipalFrom(r.Context())
		if !ok {
			return Forbidden()
		}
		if len(clientIDs) == 0 || (len(clientIDs) == 1 && clientIDs[0] == "") || slices.Contains(clientIDs, p.ClientID) {
			return next(r)
		}
		return Forbidden()
	})
}
