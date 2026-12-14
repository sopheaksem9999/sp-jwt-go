package account

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// EmailVerificationBroker creates, resends and verifies e-mail verification tokens.
type EmailVerificationBroker struct{ o Options }

// VerifiedEmail is the outcome of a verified token.
type VerifiedEmail struct {
	Subject     Subject
	EmailMasked string
}

// CreateVerificationToken stores a token for the subject (its secret as an HMAC, the
// normalized address as an HMAC), delivers it through the sender when one is bound and
// returns the dispatch holding the plaintext token.
func (b *EmailVerificationBroker) CreateVerificationToken(ctx context.Context, subject Subject, email string, metadata map[string]any) (*Dispatch, error) {
	id, secret, err := newToken()
	if err != nil {
		return nil, err
	}
	norm := normalizeEmail(email)
	secretHash, emailHash := b.o.Hasher.Hash(secret), b.o.Hasher.Hash(norm)
	now := b.o.Clock(ctx).UTC()
	rec := store.EmailVerificationRecord{
		ID: id, UserType: subject.Type, UserID: subject.ID, EmailHash: emailHash.Hash, EmailMasked: maskEmail(email),
		TokenHash: secretHash.Hash, HashKeyID: secretHash.KeyID, Metadata: metadata, SentAt: &now,
		ExpiresAt: now.Add(b.o.VerificationTTL), CreatedAt: now,
	}
	if err := b.o.Store.InsertEmailVerification(ctx, rec); err != nil {
		return nil, err
	}
	d := Dispatch{TokenID: id, Token: id + "." + secret, Subject: subject, Email: norm, ExpiresAt: rec.ExpiresAt}
	if b.o.VerificationSender != nil {
		if err := deliver(ctx, b.o.VerificationSender.Send, d); err != nil {
			return nil, err
		}
		if err := b.o.Dispatch(ctx, events.EmailVerificationSent{TokenID: id, UserType: subject.Type, UserID: subject.ID}); err != nil {
			return nil, err
		}
	}
	if err := b.o.Dispatch(ctx, events.EmailVerificationTokenCreated{TokenID: id, UserType: subject.Type, UserID: subject.ID}); err != nil {
		return nil, err
	}
	return &d, nil
}

// ResendVerificationToken issues a new token for the subject of an earlier one. The host
// passes the address again (only its hash is stored) and it must be the one the earlier
// token was issued for, so a resend cannot redirect a token to another mailbox. Unknown
// ids and other addresses are ErrInvalidToken.
func (b *EmailVerificationBroker) ResendVerificationToken(ctx context.Context, tokenID, email string) (*Dispatch, error) {
	if !token.IsUUID(tokenID) {
		b.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	rec, err := b.o.Store.FindEmailVerification(ctx, tokenID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		b.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	if !b.o.Hasher.Verify(normalizeEmail(email), rec.EmailHash, rec.HashKeyID) {
		return nil, ErrInvalidToken
	}
	return b.CreateVerificationToken(ctx, Subject{Type: rec.UserType, ID: rec.UserID}, email, rec.Metadata)
}

// VerifyEmailToken verifies a token and spends it: one winner among concurrent callers.
func (b *EmailVerificationBroker) VerifyEmailToken(ctx context.Context, tok string) (*VerifiedEmail, error) {
	id, secret, ok := parseToken(tok)
	if !ok {
		b.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	rec, err := b.o.Store.FindEmailVerification(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		b.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	now := b.o.Clock(ctx).UTC()
	// The secret is compared whatever the row's state, so the time tells nothing.
	secretOK := b.o.Hasher.Verify(secret, rec.TokenHash, rec.HashKeyID)
	if !secretOK || rec.VerifiedAt != nil || !rec.ExpiresAt.After(now) {
		return nil, ErrInvalidToken
	}
	var won bool
	if err := b.o.Store.Atomically(ctx, func(ctx context.Context) (err error) {
		won, err = b.o.Store.VerifyEmailVerification(ctx, id, now)
		return err
	}); err != nil {
		return nil, err
	}
	if !won {
		return nil, ErrInvalidToken
	}
	if err := b.o.Dispatch(ctx, events.EmailVerified{TokenID: id, UserType: rec.UserType, UserID: rec.UserID}); err != nil {
		return nil, err
	}
	return &VerifiedEmail{Subject: Subject{Type: rec.UserType, ID: rec.UserID}, EmailMasked: rec.EmailMasked}, nil
}

// RevokeVerificationTokens spends every open token of the subject.
func (b *EmailVerificationBroker) RevokeVerificationTokens(ctx context.Context, subject Subject) error {
	now := b.o.Clock(ctx).UTC()
	return b.o.Store.Atomically(ctx, func(ctx context.Context) error {
		_, err := b.o.Store.RevokeEmailVerifications(ctx, subject.Type, subject.ID, now)
		return err
	})
}
