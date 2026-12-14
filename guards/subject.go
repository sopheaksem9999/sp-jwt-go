package guards

import (
	"context"
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Subject is the principal of package routes that need no host user type (the
// session routes): the verified subject of a bearer access token. It satisfies
// auth.Authenticatable; the host's own user type is what AuthenticateJwt[U]
// loads for host routes.
type Subject struct {
	// UserType and UserID are the stored identity of the token (sp_jwt_access_tokens).
	UserType string
	UserID   string
	// SessionID is the session of the bearer token.
	SessionID string
	Claims    token.AccessClaims
}

// AuthIdentifier implements auth.Authenticatable.
func (s Subject) AuthIdentifier() string { return s.UserID }

// AuthPassword implements auth.Authenticatable.
func (Subject) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (Subject) AuthRememberToken() string { return "" }

// AuthenticateSubject is AuthenticateJwt for package routes: the same checks
// (JWT, stored row, device subjects refused) through the framework's request
// guard, with the principal being a Subject, never a host user type. exists,
// when set, must confirm the subject's user still exists (the SubjectResolver);
// a user it does not know is a 401. Every refusal is a plain 401.
func AuthenticateSubject(tokens func() (*token.Service, error), exists func(ctx context.Context, id string) (bool, error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, h := withHolder(r.Context())
		guard := auth.Via[Subject](func(r *web.Request) (*Subject, error) { return authenticateSubject(r, tokens, exists, h) })
		res := guard.Handle(r.WithContext(ctx), next)
		if cause := res.Cause(); cause != nil && errors.Is(cause, auth.ErrUnauthenticated) {
			return Unauthenticated()
		}
		return res
	})
}

func authenticateSubject(r *web.Request, tokens func() (*token.Service, error), exists func(ctx context.Context, id string) (bool, error), h *holder) (*Subject, error) {
	bearer := r.BearerToken()
	if bearer == "" {
		return nil, nil
	}
	svc, err := tokens()
	if err != nil {
		return nil, err
	}
	v, err := svc.ValidateAccess(r.Context(), bearer)
	if errors.Is(err, token.ErrUnauthenticated) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if token.IsDeviceToken(v) {
		return nil, nil
	}
	if exists != nil {
		ok, err := exists(r.Context(), v.Claims.Subject)
		if err != nil || !ok {
			return nil, err
		}
	}
	claims := v.Claims
	h.claims = &claims
	return &Subject{UserType: v.Record.UserType, UserID: v.Record.UserID, SessionID: v.Record.SessionID, Claims: claims}, nil
}
