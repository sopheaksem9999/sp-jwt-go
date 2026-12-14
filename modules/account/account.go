// Package account holds the e-mail verification and password reset brokers of
// sp-jwt-auth. The host owns the HTTP routes and the password: these are brokers
// only, like the PHP package. Every failure a caller could use to probe is the
// single ErrInvalidToken.
package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// ErrInvalidToken is the one failure for an unknown, malformed, expired, used or
// wrongly-secreted token, an exhausted attempt budget and an e-mail mismatch.
// Callers answer 401 (or the host's own 422 wording) and learn nothing more.
var ErrInvalidToken = errors.New("sp-jwt: the token is invalid")

// Subject identifies the host user a token belongs to: Type is what PHP stores as
// user_type ($user::class, or the label the host passed to the token service) and
// ID is getAuthIdentifier() as text.
type Subject struct{ Type, ID string }

// Dispatch is what a sender gets after a token was created. Token is the
// plaintext "<uuid>.<64 hex>" the host puts in the link; it exists only here and
// is never logged, stored or part of an event. Email is normalized (trimmed,
// lowercase).
type Dispatch struct {
	TokenID   string
	Token     string
	Subject   Subject
	Email     string
	ExpiresAt time.Time
}

// String hides the token.
func (d Dispatch) String() string { return "account.Dispatch{id=" + d.TokenID + "}" }

// GoString keeps %#v redacted too.
func (d Dispatch) GoString() string { return d.String() }

// EmailVerificationSender delivers a verification token (PHP EmailVerificationSender).
type EmailVerificationSender interface {
	Send(ctx context.Context, d Dispatch) error
}

// PasswordResetSender delivers a reset token (PHP PasswordResetSender).
type PasswordResetSender interface {
	Send(ctx context.Context, d Dispatch) error
}

// Options configure a Service.
type Options struct {
	Store  store.AccountStore
	Hasher *token.SecretHasher

	VerificationTTL  time.Duration // default 60 min
	ResetTTL         time.Duration // default 60 min
	ResetMaxAttempts int           // default 5, at most 255 (the PHP column is an unsigned tinyint)

	// Senders deliver the tokens; nil sends nothing (PHP: no sender bound).
	VerificationSender EmailVerificationSender
	ResetSender        PasswordResetSender

	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service groups the two brokers.
type Service struct {
	Verification *EmailVerificationBroker
	Reset        *PasswordResetBroker
}

// New validates the options and builds the brokers.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the account module needs a store and a secret hasher")
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	if o.VerificationTTL <= 0 {
		o.VerificationTTL = time.Hour
	}
	if o.ResetTTL <= 0 {
		o.ResetTTL = time.Hour
	}
	if o.ResetMaxAttempts <= 0 {
		o.ResetMaxAttempts = 5
	}
	o.ResetMaxAttempts = min(o.ResetMaxAttempts, 255)
	return &Service{Verification: &EmailVerificationBroker{o: o}, Reset: &PasswordResetBroker{o: o}}, nil
}

// asciiTrim and asciiLower follow PHP's trim() and strtolower() (bytes, not Unicode), so an
// address hashes to the same value on both sides.
const phpSpace = " \t\n\r\x00\x0b"

func normalizeEmail(email string) string {
	email = strings.Trim(email, phpSpace)
	b := []byte(email)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// maskEmail is PHP maskEmail: the first character of the name, "***@", the domain.
func maskEmail(email string) string {
	name, domain, _ := strings.Cut(normalizeEmail(email), "@")
	first := "*"
	if r, n := utf8.DecodeRuneInString(name); n > 0 {
		first = string(r)
	}
	return first + "***@" + domain
}

// parseToken splits "<uuid>.<64 lowercase hex>"; anything else is malformed.
func parseToken(tok string) (id, secret string, ok bool) {
	id, secret, found := strings.Cut(tok, ".")
	if !found || !token.IsUUID(id) || len(secret) != 64 {
		return "", "", false
	}
	for i := 0; i < len(secret); i++ {
		if c := secret[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", "", false
		}
	}
	return id, secret, true
}

func newToken() (id, secret string, err error) {
	if secret, err = token.NewRefreshSecret(); err != nil {
		return "", "", err
	}
	return token.NewUUID(), secret, nil
}

func deliver(ctx context.Context, send func(context.Context, Dispatch) error, d Dispatch) error {
	if err := send(ctx, d); err != nil {
		// The host's error may be anything; the token is in d, never in the wrap.
		return fmt.Errorf("sp-jwt: delivering the token failed: %w", err)
	}
	return nil
}
