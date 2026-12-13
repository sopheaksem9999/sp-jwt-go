package spjwt

import (
	"context"
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheak/sp-jwt-go/guards"
	"github.com/sopheak/sp-jwt-go/token"
)

// ErrNoSubjectResolver is returned (as a 500) by a guard whose package has no
// SubjectResolver of the guard's user type.
var ErrNoSubjectResolver = errors.New("sp-jwt: no SubjectResolver for this user type (spjwt.WithSubjectResolver)")

// AuthenticateJwt authenticates the request by its bearer access token with the
// framework's request guard: r.User[U](), auth.Can and client.ActingAs work on
// the guarded routes. U is the host user type the package's SubjectResolver
// returns. Every refusal, a device subject included, is a plain 401.
//
//	route.Middleware(spjwt.AuthenticateJwt[User](pkg)).Get("/me", me)
func AuthenticateJwt[U auth.Authenticatable](p *Package) web.Middleware {
	return guards.AuthenticateJwt[U](p.Tokens, func() (guards.Finder[U], error) {
		p.mu.Lock()
		r := p.state.resolver
		p.mu.Unlock()
		f, ok := r.(SubjectResolver[U])
		if !ok {
			return nil, ErrNoSubjectResolver
		}
		return f, nil
	})
}

// RequireScope passes when the token grants every scope ("*" grants all); with
// no scopes it passes. Run it after AuthenticateJwt.
func RequireScope(scopes ...string) web.Middleware { return guards.RequireScope(scopes...) }

// RequireAnyScope passes when the token grants at least one scope; an empty
// list is a 403. Run it after AuthenticateJwt.
func RequireAnyScope(scopes ...string) web.Middleware { return guards.RequireAnyScope(scopes...) }

// ClaimsFrom returns the verified access claims of a request that passed
// AuthenticateJwt. Requests authenticated another way have none.
func ClaimsFrom(ctx context.Context) (token.AccessClaims, bool) { return guards.ClaimsFrom(ctx) }

// AuthenticateApiKey authenticates the request by its bearer API key (PHP
// AuthenticateApiKey): a missing, malformed, unknown, revoked, expired or wrongly
// secreted key, or a client address the key's allowlist refuses, is a plain 401.
// The principal is a guards.APIKey: r.User[guards.APIKey]() and client.ActingAs
// work on the guarded routes. A JWT or a device credential is never an API key.
func AuthenticateApiKey(p *Package) web.Middleware { return guards.AuthenticateApiKey(p.APIKeys) }

// RequireApiKeyScope passes when the API key grants every scope ("*" grants all);
// with no scopes it passes (like PHP's, so never build the list from data that can
// be empty). Without an authenticated key it is a 403. Run it after AuthenticateApiKey.
func RequireApiKeyScope(scopes ...string) web.Middleware { return guards.RequireApiKeyScope(scopes...) }

// RequireAnyApiKeyScope passes when the API key grants at least one scope; an empty
// list is a 403. Run it after AuthenticateApiKey.
func RequireAnyApiKeyScope(scopes ...string) web.Middleware {
	return guards.RequireAnyApiKeyScope(scopes...)
}

// APIKeyFrom returns the API key that authenticated the request.
func APIKeyFrom(ctx context.Context) (guards.APIKey, bool) { return guards.APIKeyFrom(ctx) }
