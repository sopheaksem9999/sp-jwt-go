package guards

import (
	"go.laravel.com/web"
)

// RequireScope passes only when the request's token grants every listed scope
// ("*" grants all). With no scopes it passes, as PHP's does. Without claims
// (no JWT guard ran) it is a 403.
func RequireScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		for _, s := range scopes {
			c, ok := ClaimsFrom(r.Context())
			if !ok || !can(c, s) {
				return Forbidden()
			}
		}
		return next(r)
	})
}

// RequireAnyScope passes when the token grants at least one listed scope. An
// empty list is a 403.
func RequireAnyScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if c, ok := ClaimsFrom(r.Context()); ok {
			for _, s := range scopes {
				if can(c, s) {
					return next(r)
				}
			}
		}
		return Forbidden()
	})
}
