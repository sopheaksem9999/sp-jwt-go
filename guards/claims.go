// Package guards holds the request guards and scope middlewares. It imports no
// root package; spjwt wires its token service and subject resolver in.
package guards

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/token"
)

type claimsKey struct{}

// holder is filled by the guard after the request context was forked, so
// middlewares further down the chain read the claims of this request.
type holder struct{ claims *token.AccessClaims }

func withHolder(ctx context.Context) (context.Context, *holder) {
	h := &holder{}
	return context.WithValue(ctx, claimsKey{}, h), h
}

// WithClaims returns a context carrying c, for guards of other modules and tests.
func WithClaims(ctx context.Context, c token.AccessClaims) context.Context {
	return context.WithValue(ctx, claimsKey{}, &holder{claims: &c})
}

// ClaimsFrom returns the verified access claims of the request: set by
// AuthenticateJwt after the token, its stored row and the host user checked out.
// A request authenticated another way (client.ActingAs, an API key) has none.
func ClaimsFrom(ctx context.Context) (token.AccessClaims, bool) {
	h, _ := ctx.Value(claimsKey{}).(*holder)
	if h == nil || h.claims == nil {
		return token.AccessClaims{}, false
	}
	return *h.claims, true
}

// can mirrors PHP JwtAccessToken::can: the wildcard "*" grants every scope.
func can(c token.AccessClaims, scope string) bool {
	for _, s := range c.Scopes {
		if s == "*" || s == scope {
			return true
		}
	}
	return false
}
