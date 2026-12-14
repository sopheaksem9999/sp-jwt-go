package main

// The account part of the harness. The account routes are host code (the package ships
// brokers only, like sp-jwt-auth), so these are thin handlers over the brokers, mounted
// only when CONTRACT_ACCOUNT=1:
//
//	POST /auth/forgot-password           { email } -> 200 { message }, the same for an unknown address
//	POST /auth/reset-password            { token, email, password, password_confirmation } -> 200 / 422
//	POST /auth/resend-email-verification bearer -> 202 { message }
//	POST /auth/verify-email              { token } -> 200 / 422
//	GET  /__contract/last-account-token  ?kind=reset|verify -> { token } (loopback harness only)
//
// CONTRACT_API_KEYS=1 seeds an API key (SP_CONTRACT_API_KEY) and mounts two guarded probes.

import (
	"context"
	"errors"
	"strings"
	"sync"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/guards"
	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
)

// tokenCapture is the in-process delivery of reset and verification tokens: it remembers the
// last one of each kind and sends nothing anywhere.
type tokenCapture struct {
	mu            sync.Mutex
	reset, verify string
}

type captureReset struct{ c *tokenCapture }
type captureVerify struct{ c *tokenCapture }

// Send implements account.PasswordResetSender.
func (s captureReset) Send(_ context.Context, d account.Dispatch) error {
	s.c.mu.Lock()
	s.c.reset = d.Token
	s.c.mu.Unlock()
	return nil
}

// Send implements account.EmailVerificationSender.
func (s captureVerify) Send(_ context.Context, d account.Dispatch) error {
	s.c.mu.Lock()
	s.c.verify = d.Token
	s.c.mu.Unlock()
	return nil
}

func (c *tokenCapture) last(kind string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kind == "verify" {
		return c.verify
	}
	return c.reset
}

// validationError is Laravel's 422 body.
func validationError(field, message string) *web.Response {
	return web.JSON(map[string]any{"message": message, "errors": map[string][]string{field: {message}}}).WithStatus(422)
}

func str(v any) (string, bool) {
	s, ok := v.(string)
	return strings.TrimSpace(s), ok && strings.TrimSpace(s) != ""
}

func mountAccount(route *routing.Router, pkg *spjwt.Package, dir *directory, capture *tokenCapture) {
	errs := handlers.Errors{Mode: "raw"}
	r := route.JSON().Middleware(handlers.NoStore())
	limited := r.Limits(web.Limits{Body: maxLoginBody})

	limited.Post("/auth/forgot-password", func(req *web.Request) *web.Response {
		var in struct {
			Email any `json:"email"`
		}
		if err := req.JSONInto(&in); err != nil {
			return validationError("email", "The email field is required.")
		}
		email, ok := str(in.Email)
		if !ok {
			return validationError("email", "The email field is required.")
		}
		svc, err := pkg.Account()
		if err != nil {
			return errs.Server()
		}
		// The same answer for a known and an unknown address.
		if id, known := dir.idFor(email); known {
			if _, err := svc.Reset.CreateResetToken(req.Context(), account.Subject{Type: "user", ID: id}, email, nil); err != nil {
				return errs.Server()
			}
		}
		return web.JSON(map[string]any{"message": "If the account exists, a password reset link has been sent."})
	})

	limited.Post("/auth/reset-password", func(req *web.Request) *web.Response {
		var in struct {
			Token, Email, Password, Confirmation any
		}
		var raw map[string]any
		if err := req.JSONInto(&raw); err != nil {
			return validationError("token", "The token field is required.")
		}
		in.Token, in.Email, in.Password, in.Confirmation = raw["token"], raw["email"], raw["password"], raw["password_confirmation"]
		tok, ok1 := str(in.Token)
		email, ok2 := str(in.Email)
		pw, ok3 := in.Password.(string)
		confirm, _ := in.Confirmation.(string)
		switch {
		case !ok1:
			return validationError("token", "The token field is required.")
		case !ok2:
			return validationError("email", "The email field is required.")
		case !ok3 || len(pw) < 8:
			return validationError("password", "The password field must be at least 8 characters.")
		case pw != confirm:
			return validationError("password", "The password field confirmation does not match.")
		}
		svc, err := pkg.Account()
		if err != nil {
			return errs.Server()
		}
		res, err := svc.Reset.ConsumeResetTokenForEmail(req.Context(), tok, email)
		if errors.Is(err, account.ErrInvalidToken) {
			return validationError("email", "This password reset token is invalid.")
		}
		if err != nil {
			return errs.Server()
		}
		tokens, err := pkg.Tokens()
		if err != nil {
			return errs.Server()
		}
		dir.setPassword(res.Subject.ID, pw) // the host hashes the password here (hash.Make in a real app)
		if err := tokens.RevokeAllForSubject(req.Context(), res.Subject.Type, res.Subject.ID, ""); err != nil {
			return errs.Server()
		}
		return web.JSON(map[string]any{"message": "Your password has been reset."})
	})

	r.Middleware(spjwt.AuthenticateJwt[user](pkg)).Post("/auth/resend-email-verification", func(req *web.Request) *web.Response {
		u := req.User[user]()
		svc, err := pkg.Account()
		if err != nil {
			return errs.Server()
		}
		if _, err := svc.Verification.CreateVerificationToken(req.Context(), account.Subject{Type: "user", ID: u.ID}, u.Email, nil); err != nil {
			return errs.Server()
		}
		return web.JSON(map[string]any{"message": "Verification link sent."}).WithStatus(202)
	})

	limited.Post("/auth/verify-email", func(req *web.Request) *web.Response {
		var in struct {
			Token any `json:"token"`
		}
		if err := req.JSONInto(&in); err != nil {
			return validationError("token", "The token field is required.")
		}
		tok, ok := str(in.Token)
		if !ok {
			return validationError("token", "The token field is required.")
		}
		svc, err := pkg.Account()
		if err != nil {
			return errs.Server()
		}
		if _, err := svc.Verification.VerifyEmailToken(req.Context(), tok); errors.Is(err, account.ErrInvalidToken) {
			return validationError("token", "This verification token is invalid.")
		} else if err != nil {
			return errs.Server()
		}
		return web.JSON(map[string]any{"message": "Email verified."})
	})

	r.Get("/__contract/last-account-token", func(req *web.Request) *web.Response {
		kind := "reset"
		if req.URL.Query().Get("kind") == "verify" {
			kind = "verify"
		}
		if t := capture.last(kind); t != "" {
			return web.JSON(map[string]any{"token": t})
		}
		return web.JSON(map[string]any{"message": "No token yet."}).WithStatus(404)
	})
}

// mountAPIKeyProbes registers two routes guarded by the API key: one open to a key with
// records:read, one needing records:write (the seeded key has only the first).
func mountAPIKeyProbes(route *routing.Router, pkg *spjwt.Package) {
	r := route.JSON().Middleware(handlers.NoStore())
	r.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireApiKeyScope("records:read")).Get("/__contract/api-key", func(req *web.Request) *web.Response {
		k := req.User[guards.APIKey]()
		return web.JSON(map[string]any{"owner_type": k.OwnerType, "owner_id": k.OwnerID, "scopes": k.Scopes})
	})
	r.Middleware(spjwt.AuthenticateApiKey(pkg), spjwt.RequireApiKeyScope("records:write")).Get("/__contract/api-key/write", func(*web.Request) *web.Response {
		return web.JSON(map[string]any{"ok": true})
	})
}
