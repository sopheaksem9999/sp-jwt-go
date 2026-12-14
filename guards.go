package spjwt

import (
	"context"
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/guards"
	"github.com/sopheaksem9999/sp-jwt-go/token"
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

// Device is the principal of AuthenticateDevice, Principal the one of
// AuthenticateUserOrDevice (see guards.Principal; UserAs[U] reads the host user).
type (
	Device    = guards.Device
	Principal = guards.Principal
)

// UserAs returns the host user of a Principal that is a user.
func UserAs[U any](p Principal) (*U, bool) { return guards.UserAs[U](p) }

// AuthenticateDevice authenticates the request by a device access token (from
// POST /auth/devices or /auth/devices/token) with the framework's request guard:
// r.User[spjwt.Device]() is the device and spjwt.ClaimsFrom carries its claims. A user
// token, a revoked or unknown device and anything else is a plain 401. Needs the
// devices module.
func AuthenticateDevice(p *Package) web.Middleware {
	return guards.AuthenticateDevice(p.Tokens, p.Devices)
}

// AuthenticateUserOrDevice accepts a user token (like AuthenticateJwt[U]) or a device
// token. One request carries one principal type, so the principal is the union
// spjwt.Principal: r.User[spjwt.Principal]() has a Device, or the host user for
// spjwt.UserAs[U]. Everything else is a plain 401.
func AuthenticateUserOrDevice[U auth.Authenticatable](p *Package) web.Middleware {
	return guards.AuthenticateUserOrDevice[U](p.Tokens, func() (guards.Finder[U], error) {
		p.mu.Lock()
		r := p.state.resolver
		p.mu.Unlock()
		f, ok := r.(SubjectResolver[U])
		if !ok {
			return nil, ErrNoSubjectResolver
		}
		return f, nil
	}, p.Devices)
}

// RequireDeviceScope passes when the device token grants every scope ("*" grants all).
// Run it after AuthenticateDevice or AuthenticateUserOrDevice; a user token is a 403.
func RequireDeviceScope(scopes ...string) web.Middleware { return guards.RequireDeviceScope(scopes...) }

// RequireAnyDeviceScope passes when the device token grants at least one scope.
func RequireAnyDeviceScope(scopes ...string) web.Middleware {
	return guards.RequireAnyDeviceScope(scopes...)
}

// OAuthPrincipal is the principal of AuthenticateOAuthToken (see guards.OAuthPrincipal).
type OAuthPrincipal = guards.OAuthPrincipal

// AuthenticateOAuthToken authenticates the request by its bearer OAuth server access token (PHP
// AuthenticateOAuthToken, sp.oauth): a missing, malformed, unknown, revoked or expired token is a
// plain 401. The principal is a guards.OAuthPrincipal: r.User[spjwt.OAuthPrincipal]() and
// client.ActingAs work on the guarded routes. A JWT, an API key or a device credential is never
// an OAuth token. Needs the OAuth server (SP_JWT_OAUTH_SERVER_ENABLED or WithOAuthServer).
func AuthenticateOAuthToken(p *Package) web.Middleware { return guards.AuthenticateOAuthToken(p.OAuth) }

// RequireOAuthScope passes when the OAuth token carries every scope; "*" is an ordinary scope
// string here, not a wildcard (PHP's in_array). With no scopes it passes. Without an
// authenticated OAuth token it is a 403. Run it after AuthenticateOAuthToken.
func RequireOAuthScope(scopes ...string) web.Middleware { return guards.RequireOAuthScope(scopes...) }

// RequireAnyOAuthScope passes when the OAuth token carries at least one scope; an empty list is
// a 403. Run it after AuthenticateOAuthToken.
func RequireAnyOAuthScope(scopes ...string) web.Middleware {
	return guards.RequireAnyOAuthScope(scopes...)
}

// RequireOAuthClient passes when the OAuth token was issued to one of the clients; with no ids
// (or just an empty one) any authenticated OAuth token passes. Without a token it is a 403.
func RequireOAuthClient(clientIDs ...string) web.Middleware {
	return guards.RequireOAuthClient(clientIDs...)
}

// OAuthPrincipalFrom returns the OAuth principal that authenticated the request.
func OAuthPrincipalFrom(ctx context.Context) (OAuthPrincipal, bool) {
	return guards.OAuthPrincipalFrom(ctx)
}
