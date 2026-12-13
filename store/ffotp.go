package store

import (
	"context"
	"time"
)

// FFOTPRecord is a row of sp_jwt_first_factor_otp_codes. It never holds the code,
// only its HMAC.
type FFOTPRecord struct {
	ID                string
	Channel           string
	DestinationHash   string
	DestinationMasked string
	Purpose           string
	RequestedType     string // "" when NULL
	CodeHash          string
	HashKeyID         string
	Attempts          int
	MaxAttempts       int
	LastSentAt        time.Time
	ExpiresAt         time.Time
	VerifiedAt        *time.Time
	CreatedAt         time.Time
}

// FFOTPStore is what the first-factor OTP broker needs. Every state change that
// guards a secret is one conditional statement whose affected row count says who
// won, never a read followed by a write.
type FFOTPStore interface {
	// Atomically runs fn in one transaction (SQL: an outermost transaction with a
	// retry budget; fn may run more than once). The first statement of a
	// transaction must be a write (MariaDB snapshot isolation).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	InsertFFOTP(ctx context.Context, r FFOTPRecord) error
	// FindFFOTP returns nil, nil for an unknown or malformed id.
	FindFFOTP(ctx context.Context, id string) (*FFOTPRecord, error)
	// LatestActiveFFOTP is the newest code of the destination and purpose that is
	// unverified and unexpired at `at` (locked ones included), nil, nil when none.
	LatestActiveFFOTP(ctx context.Context, destinationHash, purpose string, at time.Time) (*FFOTPRecord, error)
	// RetireFFOTP sets expires_at = at on every active code of the destination and
	// purpose except exceptID, and returns the ids it retired.
	RetireFFOTP(ctx context.Context, destinationHash, purpose, exceptID string, at time.Time) ([]string, error)
	DeleteFFOTP(ctx context.Context, id string) error
	// ReserveFFOTPAttempt is UPDATE ... SET attempts = attempts + 1 WHERE the code is
	// unverified, unexpired at `at` and attempts < max_attempts. ok reports that the
	// slot was reserved; attempts is the counter after it. Call it inside Atomically.
	ReserveFFOTPAttempt(ctx context.Context, id string, at time.Time) (attempts int, ok bool, err error)
	// VerifyFFOTP sets verified_at only while it is NULL: single use.
	VerifyFFOTP(ctx context.Context, id string, at time.Time) (bool, error)
}
