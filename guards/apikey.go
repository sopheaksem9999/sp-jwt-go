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

	"github.com/sopheaksem9999/sp-jwt-go/modules/apikeys"
)

// MaxBearerBytes caps the Authorization header the API key guard looks at (16 KiB).
const MaxBearerBytes = apikeys.MaxBearerBytes

// APIKey is the principal of a request authenticated by an API key. It satisfies
// auth.Authenticatable, so r.User[guards.APIKey]() and client.ActingAs work.
type APIKey struct {
	ID        string
	OwnerType string
	OwnerID   string
	Scopes    []string
	Claims    map[string]any
	ExpiresAt *time.Time
}

// AuthIdentifier implements auth.Authenticatable.
func (k APIKey) AuthIdentifier() string { return k.ID }

// AuthPassword implements auth.Authenticatable.
func (APIKey) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (APIKey) AuthRememberToken() string { return "" }

// Can reports whether the key grants the scope ("*" grants every scope).
func (k APIKey) Can(scope string) bool {
	return slices.Contains(k.Scopes, "*") || slices.Contains(k.Scopes, scope)
}

type apiKeyCtxKey struct{}

// apiKeyHolder is filled by the guard after the request context was forked, so the scope
// middlewares further down the chain read the key of this request.
type apiKeyHolder struct {
	key *APIKey
	err error // a failure that is not a refusal: answered as a plain 500
}

// APIKeyFrom returns the key that authenticated the request: set by AuthenticateApiKey
// after the key checked out. A request authenticated another way (client.ActingAs, a JWT)
// has none.
func APIKeyFrom(ctx context.Context) (APIKey, bool) {
	h, _ := ctx.Value(apiKeyCtxKey{}).(*apiKeyHolder)
	if h == nil || h.key == nil {
		return APIKey{}, false
	}
	return *h.key, true
}

// AuthenticateApiKey authenticates the request by its bearer API key with the framework's
// request guard, so r.User[guards.APIKey]() and client.ActingAs work on the guarded routes.
// A missing or oversized (over MaxBearerBytes) Authorization header, a malformed, unknown,
// revoked, expired or wrongly-secreted key and a client address the key's allowlist refuses
// are a plain 401 {"message":"Unauthenticated."}; a JWT or a device credential is never an
// API key (the shape check refuses it). A service failure is a plain 500 that leaks nothing.
func AuthenticateApiKey(svc func() (*apikeys.Service, error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		h := &apiKeyHolder{}
		ctx := context.WithValue(r.Context(), apiKeyCtxKey{}, h)
		guard := auth.Via[APIKey](func(r *web.Request) (*APIKey, error) { return authenticateKey(r, svc, h) })
		res := guard.Handle(r.WithContext(ctx), next)
		if h.err != nil {
			// Only the type is logged and nothing of the error reaches the response: a store
			// error may name SQL or a path.
			slog.ErrorContext(r.Context(), "sp-jwt: the API key guard failed", "type", fmt.Sprintf("%T", h.err))
			return plain(http.StatusInternalServerError, "Server Error")
		}
		if cause := res.Cause(); cause != nil && errors.Is(cause, auth.ErrUnauthenticated) {
			return Unauthenticated()
		}
		return res
	})
}

func authenticateKey(r *web.Request, svc func() (*apikeys.Service, error), h *apiKeyHolder) (*APIKey, error) {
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
	p, err := s.Validate(r.Context(), bearer, r.IP())
	if errors.Is(err, apikeys.ErrInvalidKey) {
		return nil, nil
	}
	if err != nil {
		h.err = err
		return nil, nil
	}
	key := APIKey{ID: p.APIKeyID, OwnerType: p.OwnerType, OwnerID: p.OwnerID, Scopes: p.Scopes, Claims: p.Claims, ExpiresAt: p.ExpiresAt}
	h.key = &key
	return &key, nil
}

// RequireApiKeyScope passes only when the key grants every listed scope ("*" grants all).
// With no scopes it passes, as PHP's does (so never build the list from data that can be
// empty). Without an authenticated key (the guard did not run, or client.ActingAs) it is a 403.
func RequireApiKeyScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		for _, s := range scopes {
			if k, ok := APIKeyFrom(r.Context()); !ok || !k.Can(s) {
				return Forbidden()
			}
		}
		return next(r)
	})
}

// RequireAnyApiKeyScope passes when the key grants at least one listed scope. An empty list
// is a 403.
func RequireAnyApiKeyScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if k, ok := APIKeyFrom(r.Context()); ok {
			for _, s := range scopes {
				if k.Can(s) {
					return next(r)
				}
			}
		}
		return Forbidden()
	})
}
