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
