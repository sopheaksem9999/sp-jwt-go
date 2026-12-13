package guards

import (
	"go.laravel.com/web"
)

// RequireScope passes only when the request's token grants every listed scope
// ("*" grants all). With no scopes it passes, as PHP's does. Without claims
// (no JWT guard ran) or with a device's, it is a 403: use RequireDeviceScope for those.
func RequireScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		for _, s := range scopes {
			c, ok := ClaimsFrom(r.Context())
			if !ok || IsDevice(c) || !can(c, s) {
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
		if c, ok := ClaimsFrom(r.Context()); ok && !IsDevice(c) {
			for _, s := range scopes {
				if can(c, s) {
					return next(r)
				}
			}
		}
		return Forbidden()
	})
}

// RequireDeviceScope passes only for a device token that grants every listed scope.
func RequireDeviceScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		c, ok := ClaimsFrom(r.Context())
		if !ok || !IsDevice(c) {
			return Forbidden()
		}
		for _, s := range scopes {
			if !can(c, s) {
				return Forbidden()
			}
		}
		return next(r)
	})
}

// RequireAnyDeviceScope passes only for a device token that grants at least one scope.
func RequireAnyDeviceScope(scopes ...string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if c, ok := ClaimsFrom(r.Context()); ok && IsDevice(c) {
			for _, s := range scopes {
				if can(c, s) {
					return next(r)
				}
			}
		}
		return Forbidden()
	})
}
