package guards

import (
	"context"
	"errors"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Finder loads the host user of a verified subject (spjwt.SubjectResolver).
type Finder[U any] interface {
	FindByID(ctx context.Context, id string) (*U, error)
}

// Failure bodies are plain {"message"}, whatever the Accept header says (PHP
// answers abort(401) / abort(403) with an empty message; the status is the
// contract, the text is a courtesy).
func plain(status int, message string) *web.Response {
	return web.JSON(map[string]string{"message": message}).WithStatus(status)
}

// Unauthenticated is the 401 body of the package guards.
func Unauthenticated() *web.Response { return plain(http.StatusUnauthorized, "Unauthenticated.") }

// Forbidden is the 403 body of the scope middlewares.
func Forbidden() *web.Response { return plain(http.StatusForbidden, "Forbidden") }

// AuthenticateJwt authenticates the request by its bearer access token through
// the framework's request guard, so r.User[U](), auth.Can and client.ActingAs
// work on guarded routes. It verifies the JWT, checks the stored row, refuses
// device subjects (user guards never accept them) and loads the host user.
// Every refusal is a plain 401 {"message":"Unauthenticated."}.
func AuthenticateJwt[U auth.Authenticatable](tokens func() (*token.Service, error), users func() (Finder[U], error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, h := withHolder(r.Context())
		guard := auth.Via[U](func(r *web.Request) (*U, error) { return authenticate(r, tokens, users, h) })
		res := guard.Handle(r.WithContext(ctx), next)
		if cause := res.Cause(); cause != nil && errors.Is(cause, auth.ErrUnauthenticated) {
			return Unauthenticated()
		}
		return res
	})
}

func authenticate[U any](r *web.Request, tokens func() (*token.Service, error), users func() (Finder[U], error), h *holder) (*U, error) {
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
	finder, err := users()
	if err != nil {
		return nil, err
	}
	user, err := finder.FindByID(r.Context(), v.Claims.Subject)
	if err != nil || user == nil {
		return nil, err
	}
	claims := v.Claims
	h.claims = &claims
	return user, nil
}

// IsDevice reports whether the claims belong to a device subject.
func IsDevice(c token.AccessClaims) bool {
	return c.SubjectRef != nil && c.SubjectRef.Type == "device"
}

// BearerSession returns the session id of the request's bearer access token, or
// "" when there is none, it does not verify, it is a device's, or exists reports
// its user unknown (PHP's revoke route asks the user guard the same). Only
// store failures are errors.
func BearerSession(r *web.Request, svc *token.Service, exists func(ctx context.Context, id string) (bool, error)) (string, error) {
	bearer := r.BearerToken()
	if bearer == "" {
		return "", nil
	}
	v, err := svc.ValidateAccess(r.Context(), bearer)
	if errors.Is(err, token.ErrUnauthenticated) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if token.IsDeviceToken(v) {
		return "", nil
	}
	if exists != nil {
		ok, err := exists(r.Context(), v.Claims.Subject)
		if err != nil || !ok {
			return "", err
		}
	}
	return v.Claims.SessionID, nil
}
