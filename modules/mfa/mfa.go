// Package mfa holds the MFA brokers of sp-jwt-auth: second-factor challenges, the
// one-time codes answered against them and the authenticator-app (TOTP) factor
// with its recovery codes. The host owns the HTTP routes; these are brokers only,
// like the PHP package. Every failure a caller could use to probe is the single
// ErrUnauthenticated.
package mfa

import (
	"context"
	"errors"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

// ErrUnauthenticated is the one failure for an unknown, expired or completed
// challenge, a wrong, replayed or locked code, a missing factor and malformed
// input. Callers answer 401 and learn nothing more.
var ErrUnauthenticated = errors.New("sp-jwt: the challenge or code is invalid")

// ErrAlreadyEnrolled means the user already has a confirmed authenticator (PHP
// LogicException); disable it first.
var ErrAlreadyEnrolled = errors.New("sp-jwt: an authenticator is already enrolled; disable it first")

// ErrDisabled means TOTP is not enabled (no encryption key configured).
var ErrDisabled = errors.New("sp-jwt: TOTP is disabled; set SP_JWT_TOTP_ENABLED and SP_JWT_TOTP_ENCRYPTION_KEY")

// Subject identifies the user a challenge or factor belongs to. Type is what PHP
// stores as user_type ($user::class); Account labels the authenticator entry
// (the email, else the id).
type Subject struct {
	Type, ID, Account string
}

// Cipher encrypts and decrypts the TOTP secret in the Laravel Encrypter format.
// The framework's *crypt.Encrypter built with crypt.AES256GCM satisfies it.
type Cipher interface {
	EncryptString(value string) string
	DecryptString(payload string) (string, error)
}

// Sender delivers a one-time code (email/SMS). destination is the normalized
// address the host passed in; the code is the plaintext, never logged here.
type Sender interface {
	Send(ctx context.Context, destination, channel, code string) error
}

// OTPOptions mirror mfa.otp.* of the PHP config.
type OTPOptions struct {
	Digits      int           // SP_JWT_OTP_DIGITS, default 6
	TTL         time.Duration // SP_JWT_OTP_TTL_MINUTES, default 5 min
	MaxAttempts int           // SP_JWT_OTP_MAX_ATTEMPTS, default 5
}

// TOTPOptions mirror mfa.totp.* of the PHP config.
type TOTPOptions struct {
	Issuer        string        // SP_JWT_TOTP_ISSUER
	Digits        int           // default 6, clamped 6..10
	Period        int           // seconds, default 30
	Window        int           // steps either side; 0 means the default 1, negative means exactly the current step
	MaxAttempts   int           // default 5
	Lockout       time.Duration // default 15 min
	RecoveryCodes int           // default 10
}

// Options configure a Service.
type Options struct {
	Store  store.MFAStore
	Hasher *token.SecretHasher
	// Cipher enables TOTP; without it Service.TOTP is nil.
	Cipher Cipher
	// Sender delivers OTP codes; nil sends nothing (PHP: no sender bound).
	Sender       Sender
	ChallengeTTL time.Duration // SP_JWT_MFA_CHALLENGE_TTL_MINUTES, default 5 min
	OTP          OTPOptions
	TOTP         TOTPOptions
	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service groups the three brokers. TOTP is nil unless Options.Cipher is set.
type Service struct {
	Challenges *MfaChallengeBroker
	OTP        *OtpChallengeBroker
	TOTP       *TotpFactorBroker
}

// New validates the options and builds the brokers.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the MFA module needs a store and a secret hasher")
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	if o.ChallengeTTL <= 0 {
		o.ChallengeTTL = 5 * time.Minute
	}
	if o.OTP.Digits <= 0 {
		o.OTP.Digits = 6
	}
	o.OTP.Digits = min(o.OTP.Digits, 18)
	if o.OTP.TTL <= 0 {
		o.OTP.TTL = 5 * time.Minute
	}
	if o.OTP.MaxAttempts <= 0 {
		o.OTP.MaxAttempts = 5
	}
	t := &o.TOTP
	t.Period = max(1, orInt(t.Period, 30))
	t.Digits = orInt(t.Digits, 6)
	if t.Window == 0 {
		t.Window = totp.DefaultWindow
	}
	t.Window = max(0, t.Window)
	t.MaxAttempts = max(1, orInt(t.MaxAttempts, 5))
	if t.Lockout <= 0 {
		t.Lockout = 15 * time.Minute
	}
	t.RecoveryCodes = max(1, orInt(t.RecoveryCodes, 10))

	s := &Service{}
	s.Challenges = &MfaChallengeBroker{o: o}
	s.OTP = &OtpChallengeBroker{o: o, challenges: s.Challenges}
	if o.Cipher != nil {
		s.TOTP = &TotpFactorBroker{o: o, challenges: s.Challenges}
		s.Challenges.hasTOTP = s.TOTP.HasConfirmedFactor
	}
	return s, nil
}

func orInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}
