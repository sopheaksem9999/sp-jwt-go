package handlers

import "go.laravel.com/web"

// NoStore sets Cache-Control: no-store on every response, errors included.
func NoStore() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r).WithHeader("Cache-Control", "no-store")
	})
}
