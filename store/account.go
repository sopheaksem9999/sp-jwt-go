package store

import (
	"context"
	"time"
)

// EmailVerificationRecord is a row of sp_jwt_email_verification_tokens. It never
// holds the token secret, only its HMAC (and the HMAC of the normalized e-mail).
type EmailVerificationRecord struct {
	ID          string
	UserType    string
	UserID      string
	EmailHash   string
	EmailMasked string
	TokenHash   string
	HashKeyID   string
	Metadata    map[string]any
	SentAt      *time.Time
	VerifiedAt  *time.Time
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// PasswordResetRecord is a row of sp_jwt_password_reset_tokens.
type PasswordResetRecord struct {
	ID          string
	UserType    string
	UserID      string
	EmailHash   string
	EmailMasked string
	TokenHash   string
	HashKeyID   string
	Attempts    int
	MaxAttempts int
	Metadata    map[string]any
	SentAt      *time.Time
	UsedAt      *time.Time
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// AccountStore is what the e-mail verification and password reset brokers need.
// Every state change that guards a secret is one conditional statement whose
// affected row count says who won, never a read followed by a write. Subject
// lookups are exact (BINARY on MySQL/MariaDB).
type AccountStore interface {
	// Atomically runs fn in one transaction (SQL: an outermost transaction with a
	// retry budget; fn may run more than once). The first statement of a
	// transaction must be a write (MariaDB snapshot isolation).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	InsertEmailVerification(ctx context.Context, r EmailVerificationRecord) error
	// FindEmailVerification returns nil, nil for an unknown or malformed id.
	FindEmailVerification(ctx context.Context, id string) (*EmailVerificationRecord, error)
	// VerifyEmailVerification sets verified_at only while it is NULL and the token is
	// unexpired at `at`: single use. It reports whether this call did it.
	VerifyEmailVerification(ctx context.Context, id string, at time.Time) (bool, error)
	// RevokeEmailVerifications marks every unverified token of the subject verified
	// (PHP revokeVerificationTokens) and returns how many it touched.
	RevokeEmailVerifications(ctx context.Context, userType, userID string, at time.Time) (int, error)

	InsertPasswordReset(ctx context.Context, r PasswordResetRecord) error
	// FindPasswordReset returns nil, nil for an unknown or malformed id.
	FindPasswordReset(ctx context.Context, id string) (*PasswordResetRecord, error)
	// ReservePasswordResetAttempt is UPDATE ... SET attempts = attempts + 1 WHERE the
	// token is unused, unexpired at `at` and attempts < max_attempts, followed by a read
	// of the row. It returns nil, nil when no slot was left. Call it inside Atomically.
	ReservePasswordResetAttempt(ctx context.Context, id string, at time.Time) (*PasswordResetRecord, error)
	// ReleasePasswordResetAttempt gives one slot back (attempts - 1 while attempts > 0).
	// Only a caller that proved the secret may release.
	ReleasePasswordResetAttempt(ctx context.Context, id string) error
	// ConsumePasswordReset sets used_at only while it is NULL: single use.
	ConsumePasswordReset(ctx context.Context, id string, at time.Time) (bool, error)
	// RevokePasswordResets marks every unused token of the subject used.
	RevokePasswordResets(ctx context.Context, userType, userID string, at time.Time) (int, error)
}
