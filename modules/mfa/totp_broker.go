package mfa

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

// Enrolment is a started TOTP enrolment: show Secret / URI to the user once.
// The secret never appears in a String or GoString.
type Enrolment struct{ FactorID, Secret, URI string }

// String and GoString never show the secret.
func (e Enrolment) String() string   { return "mfa.Enrolment{factor=" + e.FactorID + "}" }
func (e Enrolment) GoString() string { return e.String() }

// errUndecryptable is what a stored secret that fails to decrypt (wrong key,
// tampered payload) turns into: a server error that names no secret and no payload.
var errUndecryptable = errors.New("sp-jwt: the stored TOTP secret cannot be decrypted with SP_JWT_TOTP_ENCRYPTION_KEY")

// TotpFactorBroker enrols, confirms, verifies and disables an authenticator
// (RFC 6238) and manages its recovery codes. Every failure a caller could use to
// probe is ErrUnauthenticated, whatever the cause: wrong code, replayed code,
// locked factor, missing factor.
type TotpFactorBroker struct {
	o          Options
	challenges *MfaChallengeBroker
}

type kind int

const (
	kindTOTP kind = iota
	kindRecovery
	kindEither
)

func (b *TotpFactorBroker) now(ctx context.Context) time.Time { return b.o.Clock(ctx).UTC() }

func (b *TotpFactorBroker) event(ctx context.Context, f *store.FactorRecord, mk func(events.TotpFactorEvent) any) {
	_ = b.o.Dispatch(ctx, mk(events.TotpFactorEvent{FactorID: f.ID, UserType: f.UserType, UserID: f.UserID}))
}

// Enrol starts (or restarts) enrolment: an unconfirmed factor is replaced. The
// factor counts as a second factor only after Confirm.
func (b *TotpFactorBroker) Enrol(ctx context.Context, s Subject) (*Enrolment, error) {
	existing, err := b.o.Store.FindFactor(ctx, s.Type, s.ID)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.ConfirmedAt != nil {
		return nil, ErrAlreadyEnrolled
	}
	secret, err := totp.RandomSecret()
	if err != nil {
		return nil, err
	}
	now := b.now(ctx)
	rec := store.FactorRecord{
		ID: token.NewUUID(), UserType: s.Type, UserID: s.ID,
		SecretEncrypted: b.o.Cipher.EncryptString(secret), CreatedAt: now,
	}
	if err := b.o.Store.ReplaceUnconfirmedFactor(ctx, rec); err != nil {
		return nil, err
	}
	b.event(ctx, &rec, func(e events.TotpFactorEvent) any { return events.TotpEnrolled{TotpFactorEvent: e} })
	account := s.Account
	if account == "" {
		account = s.ID
	}
	return &Enrolment{
		FactorID: rec.ID, Secret: secret,
		URI: totp.URI(secret, account, b.o.TOTP.Issuer, totp.ClampDigits(b.o.TOTP.Digits), b.o.TOTP.Period),
	}, nil
}

// Confirm finishes enrolment with the first code from the app and returns the
// recovery codes, to be shown once.
func (b *TotpFactorBroker) Confirm(ctx context.Context, s Subject, code string) ([]string, error) {
	f, err := b.o.Store.FindFactor(ctx, s.Type, s.ID)
	if err != nil {
		return nil, err
	}
	if f == nil || f.ConfirmedAt != nil {
		b.o.Hasher.DummyVerify()
		return nil, ErrUnauthenticated
	}
	if _, err := b.consume(ctx, f, code, kindTOTP, true, nil); err != nil {
		return nil, err
	}
	codes, err := b.replaceRecoveryCodes(ctx, f.ID)
	if err != nil {
		return nil, err
	}
	b.event(ctx, f, func(e events.TotpFactorEvent) any { return events.TotpConfirmed{TotpFactorEvent: e} })
	return codes, nil
}

// VerifyTOTP answers an MFA challenge with an authenticator code.
func (b *TotpFactorBroker) VerifyTOTP(ctx context.Context, challengeID, code string) (*Completion, error) {
	return b.verifyChallenge(ctx, challengeID, code, kindTOTP)
}

// VerifyRecoveryCode answers an MFA challenge with a recovery code (single use).
func (b *TotpFactorBroker) VerifyRecoveryCode(ctx context.Context, challengeID, code string) (*Completion, error) {
	return b.verifyChallenge(ctx, challengeID, code, kindRecovery)
}

func (b *TotpFactorBroker) verifyChallenge(ctx context.Context, challengeID, code string, k kind) (*Completion, error) {
	ch, err := b.challenges.Resolve(ctx, challengeID)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			b.o.Hasher.DummyVerify()
		}
		return nil, err
	}
	f, err := b.o.Store.FindFactor(ctx, ch.UserType, ch.UserID)
	if err != nil {
		return nil, err
	}
	if f == nil || f.ConfirmedAt == nil {
		b.o.Hasher.DummyVerify()
		return nil, ErrUnauthenticated
	}
	// The challenge completes in the same transaction that accepts the code.
	finish := func(ctx context.Context) (bool, error) {
		return b.o.Store.CompleteChallenge(ctx, ch.ID, b.now(ctx))
	}
	if _, err := b.consume(ctx, f, code, k, false, finish); err != nil {
		return nil, err
	}
	return b.challenges.completed(ctx, ch)
}

// Disable removes the authenticator. It needs proof: a current code or a recovery code.
func (b *TotpFactorBroker) Disable(ctx context.Context, s Subject, code string) error {
	f, err := b.confirmedFactor(ctx, s)
	if err != nil {
		return err
	}
	if _, err := b.consume(ctx, f, code, kindEither, false, nil); err != nil {
		return err
	}
	if err := b.o.Store.DeleteFactor(ctx, f.ID); err != nil {
		return err
	}
	b.event(ctx, f, func(e events.TotpFactorEvent) any { return events.TotpDisabled{TotpFactorEvent: e} })
	return nil
}

// RegenerateRecoveryCodes replaces the recovery codes. It needs proof: a current
// code or a recovery code.
func (b *TotpFactorBroker) RegenerateRecoveryCodes(ctx context.Context, s Subject, code string) ([]string, error) {
	f, err := b.confirmedFactor(ctx, s)
	if err != nil {
		return nil, err
	}
	if _, err := b.consume(ctx, f, code, kindEither, false, nil); err != nil {
		return nil, err
	}
	return b.replaceRecoveryCodes(ctx, f.ID)
}

// HasConfirmedFactor reports whether the subject has a confirmed authenticator.
func (b *TotpFactorBroker) HasConfirmedFactor(ctx context.Context, s Subject) (bool, error) {
	f, err := b.o.Store.FindFactor(ctx, s.Type, s.ID)
	return f != nil && f.ConfirmedAt != nil, err
}

func (b *TotpFactorBroker) confirmedFactor(ctx context.Context, s Subject) (*store.FactorRecord, error) {
	f, err := b.o.Store.FindFactor(ctx, s.Type, s.ID)
	if err != nil {
		return nil, err
	}
	if f == nil || f.ConfirmedAt == nil {
		b.o.Hasher.DummyVerify()
		return nil, ErrUnauthenticated
	}
	return f, nil
}

// consume spends one code ('totp', 'recovery' or either) against a factor or
// fails with ErrUnauthenticated.
//
// The attempt slot is reserved first, by one conditional UPDATE (failed_attempts
// < max and not locked), in its own committed transaction: at most max
// comparisons ever run, however many requests race, and a failure can never roll
// the counter back. A wrong code then locks the factor when its slot was the last
// one (locked_until set and the counter reset in one UPDATE). A right code is
// accepted by another conditional UPDATE (last_used_step below the step, or a
// recovery row still unspent), in the same transaction as finish, so a code is
// never accepted twice. recovery reports that a recovery code was used.
func (b *TotpFactorBroker) consume(ctx context.Context, f *store.FactorRecord, code string, k kind, confirming bool,
	finish func(ctx context.Context) (bool, error)) (recovery bool, err error) {
	code = strings.TrimSpace(code)
	now := b.now(ctx)
	max := b.o.TOTP.MaxAttempts

	var attempts int
	var reserved bool
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		attempts, reserved, err = b.o.Store.ReserveFactorAttempt(ctx, f.ID, max, now)
		return err
	}); err != nil {
		return false, err
	}
	if !reserved { // locked, exhausted or gone: nothing is compared
		b.o.Hasher.DummyVerify()
		return false, ErrUnauthenticated
	}
	cur, err := b.o.Store.FindFactorByID(ctx, f.ID)
	if err != nil {
		return false, err
	}
	if cur == nil {
		return false, ErrUnauthenticated
	}

	var accept func(ctx context.Context) (bool, error)
	if k != kindRecovery {
		secret, derr := b.o.Cipher.DecryptString(cur.SecretEncrypted)
		if derr != nil {
			return false, errUndecryptable
		}
		step, ok, merr := totp.Match(secret, code, now.Unix(), b.o.TOTP.Period, b.o.TOTP.Digits, b.o.TOTP.Window, cur.LastUsedStep)
		if merr != nil {
			return false, errUndecryptable
		}
		if ok {
			accept = func(ctx context.Context) (bool, error) {
				return b.o.Store.AcceptFactorStep(ctx, cur.ID, step, confirming, now)
			}
		}
	}
	if accept == nil && k != kindTOTP {
		matched, rerr := b.matchRecoveryCode(ctx, cur.ID, code)
		if rerr != nil {
			return false, rerr
		}
		if matched != "" {
			recovery = true
			accept = func(ctx context.Context) (bool, error) {
				won, err := b.o.Store.SpendRecoveryCode(ctx, matched, now)
				if err != nil || !won {
					return false, err
				}
				return true, b.o.Store.ResetFactorAttempts(ctx, cur.ID)
			}
		}
	}

	if accept != nil {
		err := b.o.Store.Atomically(ctx, func(ctx context.Context) error {
			if won, err := accept(ctx); err != nil || !won {
				return orLost(err)
			}
			if finish != nil {
				if won, err := finish(ctx); err != nil || !won {
					return orLost(err)
				}
			}
			return nil
		})
		switch {
		case err == nil:
			if recovery {
				b.event(ctx, cur, func(e events.TotpFactorEvent) any { return events.TotpRecoveryCodeUsed{TotpFactorEvent: e} })
			}
			return recovery, nil
		case !errors.Is(err, errLost):
			return false, err
		}
		// a right code that lost its race (replay) is a failure like any other
	} else {
		b.o.Hasher.DummyVerify() // keep the failure path's cost uniform
	}

	b.event(ctx, cur, func(e events.TotpFactorEvent) any { return events.TotpCodeFailed{TotpFactorEvent: e} })
	if attempts >= max {
		locked, err := b.o.Store.LockFactor(ctx, cur.ID, now.Add(b.o.TOTP.Lockout), max, now)
		if err != nil {
			return false, err
		}
		if locked {
			b.event(ctx, cur, func(e events.TotpFactorEvent) any { return events.TotpLocked{TotpFactorEvent: e} })
		}
	}
	return false, ErrUnauthenticated
}

// matchRecoveryCode compares the code with every unspent row (no early exit) and
// returns the id of the match, or "".
func (b *TotpFactorBroker) matchRecoveryCode(ctx context.Context, factorID, code string) (string, error) {
	norm := NormalizeRecoveryCode(code)
	rows, err := b.o.Store.UnusedRecoveryCodes(ctx, factorID)
	if err != nil {
		return "", err
	}
	if norm == "" || len(rows) == 0 {
		b.o.Hasher.DummyVerify()
		return "", nil
	}
	matched := ""
	for _, r := range rows {
		if b.o.Hasher.Verify(norm, r.CodeHash, r.HashKeyID) {
			matched = r.ID
		}
	}
	return matched, nil
}

func (b *TotpFactorBroker) replaceRecoveryCodes(ctx context.Context, factorID string) ([]string, error) {
	now := b.now(ctx)
	plain := make([]string, 0, b.o.TOTP.RecoveryCodes)
	rows := make([]store.RecoveryCodeRecord, 0, b.o.TOTP.RecoveryCodes)
	for i := 0; i < b.o.TOTP.RecoveryCodes; i++ {
		c, err := NewRecoveryCode()
		if err != nil {
			return nil, err
		}
		h := b.o.Hasher.Hash(NormalizeRecoveryCode(c))
		rows = append(rows, store.RecoveryCodeRecord{ID: token.NewUUID(), FactorID: factorID, CodeHash: h.Hash, HashKeyID: h.KeyID, CreatedAt: now})
		plain = append(plain, c)
	}
	if err := b.o.Store.ReplaceRecoveryCodes(ctx, factorID, rows); err != nil {
		return nil, err
	}
	return plain, nil
}
