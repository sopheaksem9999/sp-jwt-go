package main

// The MFA part of the harness. The MFA routes are host code (the package ships
// brokers only, like sp-jwt-auth), so this is a thin handler over them, mounted
// only when CONTRACT_MFA=1:
//
//	POST /auth/login             the seeded MFA user answers { message, mfa_required, challenge_id }
//	POST /auth/login/2fa         { challenge_id, code } (an OTP, an authenticator code or a recovery code)
//	POST /auth/login/2fa/resend  { challenge_id } -> 202 { message }
//	GET  /__contract/last-otp    the last code the capturing sender saw (loopback harness only)

import (
	"context"
	"errors"
	"strings"
	"sync"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
)

// challengeStarter answers the login of a user that has a second factor.
type challengeStarter func(req *web.Request, userID, email string) *web.Response

// otpCapture is the in-process OTP "delivery": it remembers the last code and
// the latest code id of each challenge, and sends nothing anywhere.
type otpCapture struct {
	mu     sync.Mutex
	code   string
	latest map[string]string // challenge id -> otp id
}

// Send implements spjwt.OTPSender.
func (c *otpCapture) Send(_ context.Context, _, _, code string) error {
	c.mu.Lock()
	c.code = code
	c.mu.Unlock()
	return nil
}

func (c *otpCapture) remember(challengeID, otpID string) {
	c.mu.Lock()
	c.latest[challengeID] = otpID
	c.mu.Unlock()
}

func (c *otpCapture) latestOf(challengeID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latest[challengeID]
}

func (c *otpCapture) last() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code
}

func isDigits(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func mfaDestination(email string) mfa.Destination {
	masked := email
	if at := strings.IndexByte(email, '@'); at > 1 {
		masked = email[:1] + strings.Repeat("*", at-1) + email[at:]
	}
	return mfa.Destination{Channel: "email", Normalized: strings.ToLower(email), Masked: masked}
}

// mountMFA registers the second-factor routes and returns the login hook.
func mountMFA(route *routing.Router, pkg *spjwt.Package, dir *directory, capture *otpCapture) challengeStarter {
	errs := handlers.Errors{Mode: "raw"}
	r := route.JSON().Middleware(handlers.NoStore())
	body := func(req *web.Request) (challenge, code string, ok bool) {
		var in struct {
			ChallengeID any `json:"challenge_id"`
			Code        any `json:"code"`
			OTP         any `json:"otp"`
		}
		if err := req.JSONInto(&in); err != nil {
			return "", "", false
		}
		challenge, ok1 := in.ChallengeID.(string)
		code, ok2 := in.Code.(string)
		if !ok2 {
			code, ok2 = in.OTP.(string)
		}
		return challenge, code, ok1 && ok2
	}
	fail := func(err error) *web.Response {
		if errors.Is(err, mfa.ErrUnauthenticated) {
			return errs.Unauthenticated()
		}
		return errs.Server()
	}

	r.Limits(web.Limits{Body: maxLoginBody}).Post("/auth/login/2fa", func(req *web.Request) *web.Response {
		challenge, code, ok := body(req)
		svc, err := pkg.MFA()
		if !ok || err != nil {
			if err != nil {
				return errs.Server()
			}
			return errs.Unauthenticated()
		}
		ch, err := svc.Challenges.Resolve(req.Context(), challenge)
		if err != nil {
			return fail(err)
		}
		// One code field serves three methods: an OTP or an authenticator code is digits, a
		// recovery code is not. Digits are tried as the OTP first, then as the authenticator code.
		var done *mfa.Completion
		hasTOTP := svc.TOTP != nil && contains(ch.Methods, "totp")
		switch {
		case isDigits(code):
			done, err = svc.OTP.Verify(req.Context(), challenge, code)
			if errors.Is(err, mfa.ErrUnauthenticated) && hasTOTP {
				done, err = svc.TOTP.VerifyTOTP(req.Context(), challenge, code)
			}
		case hasTOTP:
			done, err = svc.TOTP.VerifyRecoveryCode(req.Context(), challenge, code)
		default:
			err = mfa.ErrUnauthenticated
		}
		if err != nil {
			return fail(err)
		}
		return issueLogin(req, pkg, done.UserID, dir.emailFor(done.UserID), done.Context.IssueRequest(done.UserType, done.UserID))
	})

	r.Limits(web.Limits{Body: maxLoginBody}).Post("/auth/login/2fa/resend", func(req *web.Request) *web.Response {
		challenge, _, _ := body(req)
		svc, err := pkg.MFA()
		if err != nil {
			return errs.Server()
		}
		ch, err := svc.Challenges.Resolve(req.Context(), challenge)
		if err != nil {
			return fail(err)
		}
		dest := mfaDestination(dir.emailFor(ch.UserID))
		var d *mfa.Dispatch
		if prev := capture.latestOf(ch.ID); prev != "" {
			d, err = svc.OTP.Resend(req.Context(), prev, dest)
		} else {
			d, err = svc.OTP.Create(req.Context(), ch, dest)
		}
		if err != nil {
			return fail(err)
		}
		capture.remember(ch.ID, d.OTPID)
		return web.JSON(map[string]any{"message": "OTP sent."}).WithStatus(202)
	})

	r.Get("/__contract/last-otp", func(*web.Request) *web.Response {
		if c := capture.last(); c != "" {
			return web.JSON(map[string]any{"code": c})
		}
		return web.JSON(map[string]any{"message": "No OTP yet."}).WithStatus(404)
	})

	return func(req *web.Request, userID, email string) *web.Response {
		svc, err := pkg.MFA()
		if err != nil {
			return errs.Server()
		}
		ch, err := svc.Challenges.Create(req.Context(), mfa.Subject{Type: "user", ID: userID, Account: email}, mfa.Context{})
		if err != nil {
			return errs.Server()
		}
		d, err := svc.OTP.Create(req.Context(), ch, mfaDestination(email))
		if err != nil {
			return errs.Server()
		}
		capture.remember(ch.ID, d.OTPID)
		// `mfa_required` is what the Dart client looks for, `challenge_id` the JS client.
		return web.JSON(map[string]any{"message": "OTP sent.", "mfa_required": true, "challenge_id": ch.ID})
	}
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
