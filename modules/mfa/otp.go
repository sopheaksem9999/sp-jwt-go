package mfa

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Destination is where a code goes. Normalized is what the Sender receives and
// what is hashed; Masked is what is stored and shown.
type Destination struct{ Channel, Normalized, Masked string }

// Dispatch is a created code. Code is the plaintext, for the caller to deliver.
type Dispatch struct {
	OTPID, ChallengeID string
	Code               string
	Destination        Destination
}

// String and GoString never show the code.
func (d Dispatch) String() string   { return "mfa.Dispatch{otp=" + d.OTPID + "}" }
func (d Dispatch) GoString() string { return d.String() }

// OtpChallengeBroker issues and verifies one-time codes for a challenge.
type OtpChallengeBroker struct {
	o          Options
	challenges *MfaChallengeBroker
}

func generateCode(digits int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n), nil
}

// Create issues a code for the challenge, stores only its keyed hash and hands
// the plaintext to the Sender. A failed delivery removes the row again, so it
// cannot consume anything, and the sender's error is returned.
func (b *OtpChallengeBroker) Create(ctx context.Context, c *Challenge, d Destination) (*Dispatch, error) {
	code, err := generateCode(b.o.OTP.Digits)
	if err != nil {
		return nil, err
	}
	now := b.challenges.now(ctx)
	h := b.o.Hasher.Hash(code)
	rec := store.OTPRecord{
		ID: token.NewUUID(), ChallengeID: c.ID, Channel: d.Channel,
		DestinationHash: b.o.Hasher.Hash(d.Normalized).Hash, DestinationMasked: d.Masked,
		CodeHash: h.Hash, HashKeyID: h.KeyID, MaxAttempts: b.o.OTP.MaxAttempts,
		LastSentAt: &now, ExpiresAt: now.Add(b.o.OTP.TTL), CreatedAt: now,
	}
	if err := b.o.Store.InsertOTP(ctx, rec); err != nil {
		return nil, err
	}
	if b.o.Sender != nil {
		if err := b.o.Sender.Send(ctx, d.Normalized, d.Channel, code); err != nil {
			_ = b.o.Store.DeleteOTP(context.WithoutCancel(ctx), rec.ID)
			return nil, err
		}
	}
	if err := b.o.Dispatch(ctx, events.OtpCodeCreated{OTPID: rec.ID, ChallengeID: c.ID}); err != nil {
		return nil, err
	}
	return &Dispatch{OTPID: rec.ID, ChallengeID: c.ID, Code: code, Destination: d}, nil
}

// Resend issues a fresh code for the challenge of an earlier one; only the
// newest code of a challenge verifies. Channel and Masked default to the earlier
// row's; the host supplies the Normalized address again.
func (b *OtpChallengeBroker) Resend(ctx context.Context, otpID string, d Destination) (*Dispatch, error) {
	old, err := b.o.Store.FindOTP(ctx, otpID)
	if err != nil {
		return nil, err
	}
	if old == nil {
		return nil, ErrUnauthenticated
	}
	ch, err := b.challenges.Resolve(ctx, old.ChallengeID)
	if err != nil {
		return nil, err
	}
	if d.Channel == "" {
		d.Channel = old.Channel
	}
	if d.Masked == "" {
		d.Masked = old.DestinationMasked
	}
	out, err := b.Create(ctx, ch, d)
	if err != nil {
		return nil, err
	}
	if err := b.o.Dispatch(ctx, events.OtpCodeResent{OTPID: out.OTPID, ChallengeID: ch.ID}); err != nil {
		return nil, err
	}
	return out, nil
}

// Verify answers the challenge with the code. The attempt slot is reserved by a
// conditional UPDATE before the comparison, so concurrent guesses run at most
// max_attempts comparisons. Every failure is ErrUnauthenticated; unknown paths do
// the work of a comparison anyway.
func (b *OtpChallengeBroker) Verify(ctx context.Context, challengeID, code string) (*Completion, error) {
	h := b.o.Hasher
	ch, err := b.challenges.Resolve(ctx, challengeID)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			h.DummyVerify()
		}
		return nil, err
	}
	now := b.challenges.now(ctx)
	otp, err := b.o.Store.LatestOpenOTP(ctx, ch.ID)
	if err != nil {
		return nil, err
	}
	if otp == nil || !otp.ExpiresAt.After(now) {
		h.DummyVerify()
		return nil, ErrUnauthenticated
	}
	var attempts int
	var reserved bool
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		attempts, reserved, err = b.o.Store.ReserveOTPAttempt(ctx, otp.ID, now)
		return err
	}); err != nil {
		return nil, err
	}
	if !reserved {
		h.DummyVerify()
		if otp.Attempts >= otp.MaxAttempts {
			_ = b.o.Dispatch(ctx, events.OtpCodeLocked{OTPID: otp.ID, ChallengeID: ch.ID})
		}
		return nil, ErrUnauthenticated
	}
	if !h.Verify(code, otp.CodeHash, otp.HashKeyID) {
		_ = b.o.Dispatch(ctx, events.OtpCodeFailed{OTPID: otp.ID, ChallengeID: ch.ID})
		if attempts >= otp.MaxAttempts {
			_ = b.o.Dispatch(ctx, events.OtpCodeLocked{OTPID: otp.ID, ChallengeID: ch.ID})
		}
		return nil, ErrUnauthenticated
	}
	err = b.o.Store.Atomically(ctx, func(ctx context.Context) error {
		if won, err := b.o.Store.VerifyOTP(ctx, otp.ID, now); err != nil || !won {
			return orLost(err)
		}
		if won, err := b.o.Store.CompleteChallenge(ctx, ch.ID, now); err != nil || !won {
			return orLost(err)
		}
		return nil
	})
	if errors.Is(err, errLost) {
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	if err := b.o.Dispatch(ctx, events.OtpCodeVerified{OTPID: otp.ID, ChallengeID: ch.ID}); err != nil {
		return nil, err
	}
	return b.challenges.completed(ctx, ch)
}

func orLost(err error) error {
	if err != nil {
		return err
	}
	return errLost
}

// Revoke expires a code.
func (b *OtpChallengeBroker) Revoke(ctx context.Context, otpID string) error {
	if err := b.o.Store.ExpireOTP(ctx, otpID, b.challenges.now(ctx)); err != nil {
		return err
	}
	return b.o.Dispatch(ctx, events.OtpCodeExpired{OTPID: otpID})
}
