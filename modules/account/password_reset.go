package account

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// PasswordResetBroker creates, verifies and consumes password reset tokens. The host
// owns the route: it checks the e-mail address (EmailMatches, or ConsumeResetTokenForEmail
// which does both in one step), hashes the new password with hash.Make (never with the
// token hasher) and then revokes the subject's sessions with
// token.Service.RevokeAllForSubject.
type PasswordResetBroker struct{ o Options }

// ResetResult is the outcome of a verified reset token.
type ResetResult struct {
	Subject     Subject
	EmailMasked string

	matches func(email string) bool
}

// EmailMatches reports whether email (trimmed, case-insensitive) is the address the token
// was issued for, comparing HMACs in constant time.
func (r *ResetResult) EmailMatches(email string) bool {
	return r != nil && r.matches != nil && r.matches(email)
}

// CreateResetToken stores a token for the subject (its secret as an HMAC, the normalized
// address as an HMAC), delivers it through the sender when one is bound and returns the
// dispatch holding the plaintext token.
func (b *PasswordResetBroker) CreateResetToken(ctx context.Context, subject Subject, email string, metadata map[string]any) (*Dispatch, error) {
	id, secret, err := newToken()
	if err != nil {
		return nil, err
	}
	norm := normalizeEmail(email)
	secretHash, emailHash := b.o.Hasher.Hash(secret), b.o.Hasher.Hash(norm)
	now := b.o.Clock(ctx).UTC()
	rec := store.PasswordResetRecord{
		ID: id, UserType: subject.Type, UserID: subject.ID, EmailHash: emailHash.Hash, EmailMasked: maskEmail(email),
		TokenHash: secretHash.Hash, HashKeyID: secretHash.KeyID, MaxAttempts: b.o.ResetMaxAttempts, Metadata: metadata,
		SentAt: &now, ExpiresAt: now.Add(b.o.ResetTTL), CreatedAt: now,
	}
	if err := b.o.Store.InsertPasswordReset(ctx, rec); err != nil {
		return nil, err
	}
	d := Dispatch{TokenID: id, Token: id + "." + secret, Subject: subject, Email: norm, ExpiresAt: rec.ExpiresAt}
	if b.o.ResetSender != nil {
		if err := deliver(ctx, b.o.ResetSender.Send, d); err != nil {
			return nil, err
		}
		if err := b.o.Dispatch(ctx, events.PasswordResetSent{TokenID: id, UserType: subject.Type, UserID: subject.ID}); err != nil {
			return nil, err
		}
	}
	if err := b.o.Dispatch(ctx, events.PasswordResetTokenCreated{TokenID: id, UserType: subject.Type, UserID: subject.ID}); err != nil {
		return nil, err
	}
	return &d, nil
}

// VerifyResetToken checks a token without spending it. A correct secret gives its attempt
// slot back; a wrong one keeps it.
func (b *PasswordResetBroker) VerifyResetToken(ctx context.Context, tok string) (*ResetResult, error) {
	return b.check(ctx, tok, false, nil)
}

// ConsumeResetToken checks a token and spends it: one winner among concurrent callers, and
// every other open token of the subject is spent with it. Check the address first
// (VerifyResetToken then EmailMatches) or use ConsumeResetTokenForEmail.
func (b *PasswordResetBroker) ConsumeResetToken(ctx context.Context, tok string) (*ResetResult, error) {
	return b.check(ctx, tok, true, nil)
}

// ConsumeResetTokenForEmail spends a token only when email is the address it was issued
// for. A mismatch is ErrInvalidToken, spends nothing and counts as a failed attempt.
func (b *PasswordResetBroker) ConsumeResetTokenForEmail(ctx context.Context, tok, email string) (*ResetResult, error) {
	return b.check(ctx, tok, true, &email)
}

// RevokeResetTokens spends every open token of the subject.
func (b *PasswordResetBroker) RevokeResetTokens(ctx context.Context, subject Subject) error {
	now := b.o.Clock(ctx).UTC()
	return b.o.Store.Atomically(ctx, func(ctx context.Context) error {
		_, err := b.o.Store.RevokePasswordResets(ctx, subject.Type, subject.ID, now)
		return err
	})
}

// check reserves an attempt slot with a conditional UPDATE BEFORE the secret is compared,
// so concurrent guesses can never compare more than max_attempts times and a right secret
// that finds no slot left is refused.
func (b *PasswordResetBroker) check(ctx context.Context, tok string, consume bool, email *string) (*ResetResult, error) {
	h := b.o.Hasher
	id, secret, ok := parseToken(tok)
	if !ok {
		h.DummyVerify()
		return nil, ErrInvalidToken
	}
	now := b.o.Clock(ctx).UTC()
	var rec *store.PasswordResetRecord
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		rec, err = b.o.Store.ReservePasswordResetAttempt(ctx, id, now)
		return err
	}); err != nil {
		return nil, err
	}
	if rec == nil {
		h.DummyVerify()
		return nil, ErrInvalidToken
	}
	secretOK := h.Verify(secret, rec.TokenHash, rec.HashKeyID)
	emailOK := true
	if email != nil {
		emailOK = emailMatches(h, rec, *email)
	}
	if !secretOK || !emailOK {
		return nil, ErrInvalidToken
	}
	subject := Subject{Type: rec.UserType, ID: rec.UserID}
	if !consume {
		if err := b.o.Store.ReleasePasswordResetAttempt(ctx, id); err != nil {
			return nil, err
		}
	} else {
		var won bool
		if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
			if won, err = b.o.Store.ConsumePasswordReset(ctx, id, now); err != nil || !won {
				return err
			}
			_, err = b.o.Store.RevokePasswordResets(ctx, rec.UserType, rec.UserID, now)
			return err
		}); err != nil {
			return nil, err
		}
		if !won {
			return nil, ErrInvalidToken
		}
		if err := b.o.Dispatch(ctx, events.PasswordResetTokenConsumed{TokenID: id, UserType: rec.UserType, UserID: rec.UserID}); err != nil {
			return nil, err
		}
	}
	return &ResetResult{Subject: subject, EmailMasked: rec.EmailMasked, matches: func(e string) bool { return emailMatches(h, rec, e) }}, nil
}

func emailMatches(h *token.SecretHasher, rec *store.PasswordResetRecord, email string) bool {
	norm := normalizeEmail(email)
	ok := h.Verify(norm, rec.EmailHash, rec.HashKeyID)
	return ok && norm != ""
}
