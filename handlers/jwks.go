// Package handlers holds the HTTP handlers of sp-jwt-go. It imports no root
// package, so spjwt can mount them without an import cycle.
package handlers

import (
	"log/slog"
	"net/http"

	"go.laravel.com/web"

	"github.com/sopheak/sp-jwt-go/signing"
)

// Repository loads the key repository on first use.
type Repository func() (*signing.Repository, error)

// JWKS serves the public JWKS document: the active key plus retired keys, never
// private members and never compromised kids. Failures are a generic 500 that
// names no path or key.
func JWKS(repo Repository) web.Handler {
	return func(r *web.Request) *web.Response {
		doc, err := jwksDocument(repo)
		if err != nil {
			slog.ErrorContext(r.Context(), "sp-jwt: the JWKS document is unavailable", "error", err)
			return web.JSON(map[string]string{"message": "Server Error"}).WithStatus(http.StatusInternalServerError)
		}
		return web.JSON(rawJSON(doc))
	}
}

func jwksDocument(repo Repository) ([]byte, error) {
	keys, err := repo()
	if err != nil {
		return nil, err
	}
	return signing.FormatJWKS(keys.PublicKeys(false))
}

type rawJSON []byte

func (b rawJSON) MarshalJSON() ([]byte, error) { return b, nil }

// NoStore sets Cache-Control: no-store on every response, errors included.
func NoStore() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return next(r).WithHeader("Cache-Control", "no-store")
	})
}
