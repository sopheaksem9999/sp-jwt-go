package store

import (
	"context"
	"time"
)

// ChallengeRecord is a row of sp_jwt_mfa_challenges. Context is the JSON the
// PHP package writes (scopes, claims, subject_type, ...), kept opaque here.
type ChallengeRecord struct {
	ID          string
	UserType    string
	UserID      string
	SessionID   string
	Context     []byte
	Methods     []string
	CompletedAt *time.Time
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// OTPRecord is a row of sp_jwt_mfa_otp_codes. It never holds the code, only its HMAC.
type OTPRecord struct {
	ID                string
	ChallengeID       string
	Channel           string
	DestinationHash   string
	DestinationMasked string
	CodeHash          string
	HashKeyID         string
	Attempts          int
	MaxAttempts       int
	ResendCount       int
	LastSentAt        *time.Time
	VerifiedAt        *time.Time
	ExpiresAt         time.Time
	CreatedAt         time.Time
}

// FactorRecord is a row of sp_jwt_totp_factors. SecretEncrypted is the Laravel
// aes-256-gcm payload of the base32 secret.
type FactorRecord struct {
	ID              string
	UserType        string
	UserID          string
	SecretEncrypted string
	ConfirmedAt     *time.Time
	LastUsedStep    *int64
	FailedAttempts  int
	LockedUntil     *time.Time
	CreatedAt       time.Time
}

// RecoveryCodeRecord is a row of sp_jwt_totp_recovery_codes.
type RecoveryCodeRecord struct {
	ID        string
	FactorID  string
	CodeHash  string
	HashKeyID string
	UsedAt    *time.Time
	CreatedAt time.Time
}

// MFAStore is what the MFA brokers need. Every state change that guards a secret
// is one conditional statement (UPDATE ... WHERE <still allowed>) whose affected
// row count says who won, never a read followed by a write.
type MFAStore interface {
	// Atomically runs fn in one transaction (SQL: an outermost transaction with a
	// retry budget; fn may run more than once). The first statement of a
	// transaction must be a write or a locking read (MariaDB snapshot isolation).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	InsertChallenge(ctx context.Context, r ChallengeRecord) error
	// FindChallenge returns nil, nil for an unknown or malformed id.
	FindChallenge(ctx context.Context, id string) (*ChallengeRecord, error)
	// CompleteChallenge sets completed_at only while it is NULL and the challenge is
	// unexpired at `at`: the single-winner step. It reports whether this call did it.
	CompleteChallenge(ctx context.Context, id string, at time.Time) (bool, error)
	ExpireChallenge(ctx context.Context, id string, at time.Time) error

	InsertOTP(ctx context.Context, r OTPRecord) error
	// FindOTP returns nil, nil for an unknown or malformed id.
	FindOTP(ctx context.Context, id string) (*OTPRecord, error)
	// LatestOpenOTP is the newest code of the challenge that is not verified yet.
	LatestOpenOTP(ctx context.Context, challengeID string) (*OTPRecord, error)
	// ReserveOTPAttempt is UPDATE ... SET attempts = attempts + 1 WHERE the code is
	// unverified, unexpired at `at` and attempts < max_attempts. ok reports that the
	// slot was reserved; attempts is the counter after it. Call it inside Atomically.
	ReserveOTPAttempt(ctx context.Context, id string, at time.Time) (attempts int, ok bool, err error)
	// VerifyOTP sets verified_at only while it is NULL.
	VerifyOTP(ctx context.Context, id string, at time.Time) (bool, error)
	ExpireOTP(ctx context.Context, id string, at time.Time) error
	DeleteOTP(ctx context.Context, id string) error

	// FindFactor returns the user's factor (one per user), nil, nil when none.
	FindFactor(ctx context.Context, userType, userID string) (*FactorRecord, error)
	FindFactorByID(ctx context.Context, id string) (*FactorRecord, error)
	// ReplaceUnconfirmedFactor deletes the user's unconfirmed factor and inserts r, atomically.
	ReplaceUnconfirmedFactor(ctx context.Context, r FactorRecord) error
	// DeleteFactor deletes the recovery codes, then the factor.
	DeleteFactor(ctx context.Context, id string) error
	// ReserveFactorAttempt is UPDATE ... SET failed_attempts = failed_attempts + 1
	// WHERE not locked at `at` and failed_attempts < max. Call it inside Atomically.
	ReserveFactorAttempt(ctx context.Context, id string, max int, at time.Time) (attempts int, ok bool, err error)
	// AcceptFactorStep records an accepted code: failed_attempts = 0, locked_until
	// NULL, last_used_step = step, and confirmed_at = at when confirm is set, only
	// while last_used_step is NULL or below step (a step is never accepted twice).
	AcceptFactorStep(ctx context.Context, id string, step int64, confirm bool, at time.Time) (bool, error)
	// ResetFactorAttempts clears failed_attempts and locked_until (a recovery code was spent).
	ResetFactorAttempts(ctx context.Context, id string) error
	// LockFactor sets locked_until and resets failed_attempts in ONE statement, only
	// while failed_attempts >= max and the factor is not locked at `at`.
	LockFactor(ctx context.Context, id string, until time.Time, max int, at time.Time) (bool, error)

	// UnusedRecoveryCodes lists the factor's recovery codes that are not spent.
	UnusedRecoveryCodes(ctx context.Context, factorID string) ([]RecoveryCodeRecord, error)
	// SpendRecoveryCode sets used_at only while it is NULL: single use.
	SpendRecoveryCode(ctx context.Context, id string, at time.Time) (bool, error)
	// ReplaceRecoveryCodes deletes the factor's codes and inserts rows, atomically.
	ReplaceRecoveryCodes(ctx context.Context, factorID string, rows []RecoveryCodeRecord) error
}
