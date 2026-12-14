// Package ffotp is the first-factor OTP broker of sp-jwt-auth: passwordless
// sign-in by a one-time code sent to an e-mail address or phone number.
//
// A code is stored only as a keyed HMAC-SHA256 (the package's SecretHasher,
// compared in constant time). Verification reserves an attempt slot with a
// conditional UPDATE before it compares anything, so concurrent guesses run at
// most max_attempts comparisons. A request never asks the host about the user, so
// it cannot reveal whether one exists.
package ffotp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Sentinel failures. Every verification failure (unknown, malformed, wrong,
// expired, used or locked) is ErrUnauthenticated: a 401 that tells nothing more.
var (
	ErrUnauthenticated = errors.New("sp-jwt: the code is invalid")
	ErrNotFound        = errors.New("sp-jwt: no such code")
)

// InvalidError is a 422: a purpose or type that is not allowed, a destination
// that does not belong to the code, a resend with nothing to resend.
type InvalidError struct{ Message string }

func (e *InvalidError) Error() string { return e.Message }

// Sender delivers a one-time code (email/SMS), supplied by the host.
type Sender interface {
	Send(ctx context.Context, destination, channel, code string) error
}

// DeliveryResult is what a DeliveryAwareSender reports (PHP OtpDeliveryResult). A zero
// value is a failure with no reason.
type DeliveryResult struct {
	Successful        bool
	ProviderReference string
	FailureReason     string
}

// DeliveryAwareSender is the result-aware counterpart of Sender (PHP
// OtpDeliveryAwareSender). A sender that also implements it is called through Deliver
// instead of Send. An unsuccessful result rolls the challenge back and answers 502; a
// returned error is treated as a raising sender and propagates unchanged.
type DeliveryAwareSender interface {
	Sender
	Deliver(ctx context.Context, destination, channel, code string) (DeliveryResult, error)
}

// DeliveryFailedError is a reported delivery failure (PHP OtpDeliveryFailedException):
// a 502 whose body message is FailureReason. ProviderReference is for events and logs,
// never for the response.
type DeliveryFailedError struct{ FailureReason, ProviderReference string }

func (e *DeliveryFailedError) Error() string {
	if e.FailureReason == "" {
		return "OTP delivery failed."
	}
	return e.FailureReason
}

// Options configure a Broker; they mirror first_factor_otp.* of the PHP config.
type Options struct {
	Store    store.FFOTPStore
	Hasher   *token.SecretHasher
	Resolver UserResolver
	// Sender delivers codes; nil is allowed only in test mode (nothing is sent there).
	Sender Sender
	// Tokens loads the token service that issues the pair on verify.
	Tokens func() (*token.Service, error)
	// AppEnv is APP_ENV; TestMode is refused unless it is local|testing|dev|development.
	AppEnv string

	Digits         int           // default 6, at most 18
	TTL            time.Duration // default 5 min
	MaxAttempts    int           // default 5, at most 255
	Cooldown       time.Duration // 0 means the PHP default 60 s, negative means none
	Purposes       []string      // empty = any
	RequestedTypes []string      // empty = any
	DefaultScopes  []string      // default ["*"]
	// TestMode, TestCode and TestCodes (normalized destination -> code) fix the code
	// and skip delivery. They are ignored unless TestMode is true.
	TestMode  bool
	TestCode  string
	TestCodes map[string]string
	Limits    Limits

	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Broker issues and verifies first-factor codes.
type Broker struct {
	o    Options
	rate *ratePolicy
}

// IsLocalEnv reports whether appEnv allows test mode.
func IsLocalEnv(appEnv string) bool {
	switch strings.ToLower(appEnv) {
	case "local", "testing", "dev", "development":
		return true
	}
	return false
}

// New validates the options and builds the broker.
func New(o Options) (*Broker, error) {
	if o.Store == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: first-factor OTP needs a store and a secret hasher")
	}
	if o.TestMode && !IsLocalEnv(o.AppEnv) {
		return nil, errors.New("sp-jwt: SP_JWT_FFOTP_TEST_MODE is only allowed when APP_ENV is local, testing, dev or development")
	}
	if o.Sender == nil && !o.TestMode {
		return nil, errors.New("sp-jwt: first-factor OTP needs a Sender (spjwt.WithOTPSender)")
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	if o.Digits <= 0 {
		o.Digits = 6
	}
	o.Digits = min(o.Digits, 18)
	if o.TTL <= 0 {
		o.TTL = 5 * time.Minute
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 5
	}
	o.MaxAttempts = min(o.MaxAttempts, 255)
	switch {
	case o.Cooldown == 0:
		o.Cooldown = time.Minute
	case o.Cooldown < 0:
		o.Cooldown = 0
	}
	if len(o.DefaultScopes) == 0 {
		o.DefaultScopes = []string{"*"}
	}
	o.Limits = o.Limits.withDefaults()
	return &Broker{o: o, rate: &ratePolicy{limits: o.Limits}}, nil
}

// TTL is how long a code lives (the expires_in of a send, in seconds).
func (b *Broker) TTL() time.Duration { return b.o.TTL }

// Dispatch is a sent code. It never holds the plaintext.
type Dispatch struct {
	OTPID       string
	Destination Destination
	ExpiresIn   time.Duration
}

// VerifyInput is one verification. Destination is the optional binding of the
// request body (destination and channel together).
type VerifyInput struct {
	OTPID, Code   string
	Destination   *Destination
	IP, UserAgent string
}

// Verification is the signed-in user and the issued pair.
type Verification struct {
	User *User
	Pair *token.TokenPair
}

func (b *Broker) now(ctx context.Context) time.Time {
	return b.o.Clock(ctx).UTC().Truncate(time.Second)
}

func (b *Broker) destHash(d Destination) string { return b.o.Hasher.Hash(d.Normalized).Hash }

func (b *Broker) allowed(purpose, requestedType string) error {
	if len(b.o.Purposes) > 0 && !slices.Contains(b.o.Purposes, purpose) {
		return &InvalidError{fmt.Sprintf("Purpose [%s] is not allowed.", purpose)}
	}
	if requestedType != "" && len(b.o.RequestedTypes) > 0 && !slices.Contains(b.o.RequestedTypes, requestedType) {
		return &InvalidError{fmt.Sprintf("Requested type [%s] is not allowed.", requestedType)}
	}
	return nil
}

// wait is the whole seconds (at least 1) until until, as a duration.
func wait(until, now time.Time) time.Duration {
	return max(time.Second, until.Sub(now).Round(time.Second))
}

// Request sends a code to the destination. It answers the same whoever the
// destination is. A request inside the resend cooldown, over a rate limit, or
// against a locked code is refused with a *RateLimitedError and consumes no quota.
// The new code inherits the attempts already spent on the one it replaces, which
// is retired only after the new one is delivered.
func (b *Broker) Request(ctx context.Context, d Destination, purpose, requestedType, ip string) (*Dispatch, error) {
	if err := b.allowed(purpose, requestedType); err != nil {
		return nil, err
	}
	now := b.now(ctx)
	hash := b.destHash(d)
	prior, err := b.o.Store.LatestActiveFFOTP(ctx, hash, purpose, now)
	if err != nil {
		return nil, err
	}
	if prior != nil {
		if b.o.Cooldown > 0 {
			if until := prior.LastSentAt.Add(b.o.Cooldown); until.After(now) {
				return nil, &RateLimitedError{RetryAfter: wait(until, now)}
			}
		}
		if prior.Attempts >= prior.MaxAttempts {
			// Spent attempts carry over, so a fresh code would be locked too: refuse until the locked one expires.
			return nil, &RateLimitedError{RetryAfter: wait(prior.ExpiresAt, now)}
		}
	}
	if err := b.rate.reserveSend(ctx, d.Channel, hash, ip); err != nil {
		return nil, err
	}
	return b.issue(ctx, d, purpose, requestedType, hash, prior, now)
}

func (b *Broker) testCode(d Destination) string {
	if !b.o.TestMode {
		return ""
	}
	if c, ok := b.o.TestCodes[d.Normalized]; ok && c != "" {
		return c
	}
	return b.o.TestCode
}

func generateCode(digits int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n), nil
}

func (b *Broker) issue(ctx context.Context, d Destination, purpose, requestedType, hash string, prior *store.FFOTPRecord, now time.Time) (*Dispatch, error) {
	fixed := b.testCode(d)
	code := fixed
	if code == "" {
		var err error
		if code, err = generateCode(b.o.Digits); err != nil {
			return nil, err
		}
	}
	spent := 0
	if prior != nil {
		spent = min(prior.Attempts, b.o.MaxAttempts-1)
	}
	h := b.o.Hasher.Hash(code)
	rec := store.FFOTPRecord{
		ID: token.NewUUID(), Channel: d.Channel, DestinationHash: hash, DestinationMasked: d.Masked, Purpose: purpose,
		RequestedType: requestedType, CodeHash: h.Hash, HashKeyID: h.KeyID, Attempts: spent, MaxAttempts: b.o.MaxAttempts,
		LastSentAt: now, ExpiresAt: now.Add(b.o.TTL), CreatedAt: now,
	}
	if err := b.o.Store.InsertFFOTP(ctx, rec); err != nil {
		return nil, err
	}
	if fixed == "" && b.o.Sender != nil {
		if err := b.deliver(ctx, rec, d, code); err != nil {
			// The old code stays valid and no row is left to consume the cooldown.
			_ = b.o.Store.DeleteFFOTP(context.WithoutCancel(ctx), rec.ID)
			return nil, err
		}
	}
	retired, err := b.o.Store.RetireFFOTP(ctx, hash, purpose, rec.ID, now)
	if err != nil {
		return nil, err
	}
	for _, id := range retired {
		_ = b.o.Dispatch(ctx, events.FirstFactorOtpExpired{OTPID: id})
	}
	if err := b.o.Dispatch(ctx, events.OtpCodeCreated{OTPID: rec.ID, ChallengeID: rec.ID}); err != nil {
		return nil, err
	}
	return &Dispatch{OTPID: rec.ID, Destination: d, ExpiresIn: b.o.TTL}, nil
}

// deliver hands the code to the sender and reports the outcome as events (PHP
// ResolvesOtpSender): OtpCodeSent on success, OtpDeliveryFailed when the result is
// unsuccessful or the sender raised. The caller rolls the row back on an error.
func (b *Broker) deliver(ctx context.Context, rec store.FFOTPRecord, d Destination, code string) error {
	failed := func(r events.OtpDeliveryResult) {
		_ = b.o.Dispatch(context.WithoutCancel(ctx), events.OtpDeliveryFailed{OTPID: rec.ID, ChallengeID: rec.ID, Channel: d.Channel, Result: r})
	}
	var result *DeliveryResult
	if aware, ok := b.o.Sender.(DeliveryAwareSender); ok {
		r, err := aware.Deliver(ctx, d.Normalized, d.Channel, code)
		if err != nil {
			failed(events.OtpDeliveryResult{FailureReason: fmt.Sprintf("%T", err)})
			return err
		}
		result = &r
	} else if err := b.o.Sender.Send(ctx, d.Normalized, d.Channel, code); err != nil {
		failed(events.OtpDeliveryResult{FailureReason: fmt.Sprintf("%T", err)})
		return err
	}
	sent := events.OtpCodeSent{OTPID: rec.ID, ChallengeID: rec.ID, Channel: d.Channel}
	if result != nil {
		out := events.OtpDeliveryResult{Successful: result.Successful, ProviderReference: result.ProviderReference, FailureReason: result.FailureReason}
		if !result.Successful {
			failed(out)
			return &DeliveryFailedError{FailureReason: result.FailureReason, ProviderReference: result.ProviderReference}
		}
		sent.Delivery = &out
	}
	_ = b.o.Dispatch(ctx, sent)
	return nil
}

// Resend sends a new code for the destination of an earlier one (the earlier code
// need not still be active). The destination must match it. Unknown id: ErrNotFound.
func (b *Broker) Resend(ctx context.Context, otpID string, d Destination, ip string) (*Dispatch, error) {
	row, err := b.o.Store.FindFFOTP(ctx, otpID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, ErrNotFound
	}
	if subtle.ConstantTimeCompare([]byte(row.DestinationHash), []byte(b.destHash(d))) != 1 {
		return nil, &InvalidError{"Destination does not match the challenge."}
	}
	now := b.now(ctx)
	if b.o.Cooldown > 0 {
		if until := row.LastSentAt.Add(b.o.Cooldown); until.After(now) {
			return nil, &RateLimitedError{RetryAfter: wait(until, now)}
		}
	}
	out, err := b.Request(ctx, d, row.Purpose, row.RequestedType, ip)
	if err != nil {
		return nil, err
	}
	_ = b.o.Dispatch(ctx, events.OtpCodeResent{OTPID: out.OTPID, ChallengeID: out.OTPID})
	return out, nil
}

// ResendByDestination resends the newest active code of the destination and purpose.
func (b *Broker) ResendByDestination(ctx context.Context, d Destination, purpose, ip string) (*Dispatch, error) {
	row, err := b.o.Store.LatestActiveFFOTP(ctx, b.destHash(d), purpose, b.now(ctx))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, &InvalidError{"No active challenge for destination and purpose."}
	}
	return b.Resend(ctx, row.ID, d, ip)
}

// Verify checks the code and signs the user in. The client's verify bucket is
// charged first; the attempt slot is reserved by a conditional UPDATE before the
// code is compared; the code is spent by a second conditional UPDATE, so one
// right code signs in once. Failures are ErrUnauthenticated; a destination that
// does not belong to the code is an *InvalidError, a full bucket a *RateLimitedError.
func (b *Broker) Verify(ctx context.Context, in VerifyInput) (*Verification, error) {
	if err := b.rate.hitVerify(ctx, in.IP); err != nil {
		return nil, err
	}
	h := b.o.Hasher
	row, err := b.o.Store.FindFFOTP(ctx, in.OTPID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		h.DummyVerify()
		return nil, ErrUnauthenticated
	}
	if in.Destination != nil && subtle.ConstantTimeCompare([]byte(row.DestinationHash), []byte(b.destHash(*in.Destination))) != 1 {
		return nil, &InvalidError{"Destination does not match the challenge."}
	}
	now := b.now(ctx)
	var attempts int
	var reserved bool
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		attempts, reserved, err = b.o.Store.ReserveFFOTPAttempt(ctx, row.ID, now)
		return err
	}); err != nil {
		return nil, err
	}
	if !reserved {
		h.DummyVerify()
		if row.VerifiedAt == nil && !row.ExpiresAt.After(now) {
			_ = b.o.Dispatch(ctx, events.FirstFactorOtpExpired{OTPID: row.ID})
		}
		if row.Attempts >= row.MaxAttempts {
			_ = b.o.Dispatch(ctx, events.FirstFactorOtpLocked{OTPID: row.ID})
		}
		return nil, ErrUnauthenticated
	}
	if !h.Verify(in.Code, row.CodeHash, row.HashKeyID) {
		_ = b.o.Dispatch(ctx, events.FirstFactorOtpFailed{OTPID: row.ID})
		if attempts >= row.MaxAttempts {
			_ = b.o.Dispatch(ctx, events.FirstFactorOtpLocked{OTPID: row.ID})
		}
		return nil, ErrUnauthenticated
	}
	var won bool
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		won, err = b.o.Store.VerifyFFOTP(ctx, row.ID, now)
		return err
	}); err != nil {
		return nil, err
	}
	if !won {
		return nil, ErrUnauthenticated
	}
	if err := b.o.Dispatch(ctx, events.FirstFactorOtpVerified{OTPID: row.ID}); err != nil {
		return nil, err
	}
	return b.signIn(ctx, row, in)
}

func (b *Broker) signIn(ctx context.Context, row *store.FFOTPRecord, in VerifyInput) (*Verification, error) {
	if b.o.Resolver == nil || b.o.Tokens == nil {
		return nil, errors.New("sp-jwt: first-factor OTP verify needs a user resolver and the token service")
	}
	dest := Destination{Channel: row.Channel, Masked: row.DestinationMasked}
	if in.Destination != nil {
		dest = *in.Destination
	}
	user, err := b.o.Resolver.Resolve(ctx, dest, row.Purpose)
	if err != nil {
		return nil, err
	}
	if user == nil {
		if user, err = b.o.Resolver.Create(ctx, dest, row.Purpose, row.RequestedType); err != nil {
			return nil, err
		}
	}
	if user == nil || user.ID == "" {
		return nil, ErrUnauthenticated
	}
	if m, ok := b.o.Resolver.(VerifiedMarker); ok {
		if err := m.MarkVerified(ctx, user, row.Channel); err != nil {
			return nil, err
		}
	}
	svc, err := b.o.Tokens()
	if err != nil {
		return nil, err
	}
	pair, err := svc.Issue(ctx, token.IssueRequest{
		UserType: user.Type, UserID: user.ID, Scopes: b.o.DefaultScopes, IPAddress: in.IP, UserAgent: in.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	return &Verification{User: user, Pair: pair}, nil
}
