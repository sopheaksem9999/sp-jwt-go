// Package store defines the persistence contract of the token service. The SQL
// store (store/sql) is the production one; store/memory is for local use and tests.
package store

import (
	"context"
	"time"
)

// AccessRecord is a row of sp_jwt_access_tokens. Optional text columns are ""
// when NULL.
type AccessRecord struct {
	ID          string
	UserType    string
	UserID      string
	SessionID   string
	DeviceID    string
	DeviceName  string
	SubjectType string
	SubjectID   string
	Scopes      []string
	Claims      map[string]any
	Issuer      string
	Audience    string
	KeyID       string
	IPAddress   string
	UserAgent   string
	LastUsedAt  *time.Time
	RevokedAt   *time.Time
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// RefreshRecord is a row of sp_jwt_refresh_tokens. It never holds the secret,
// only its HMAC.
type RefreshRecord struct {
	ID            string
	AccessTokenID string
	UserType      string
	UserID        string
	SessionID     string
	SecretHash    string
	HashKeyID     string
	Scopes        []string
	Claims        map[string]any
	ReplacedByID  string
	RevokedAt     *time.Time
	ExpiresAt     time.Time
	CreatedAt     time.Time
}

// Counts is a number of live (not revoked) rows per table.
type Counts struct{ Access, Refresh int }

// TokenStore is what the token service needs. Atomically is the transaction
// boundary: every other method runs inside it when the service needs atomicity.
type TokenStore interface {
	// Atomically runs fn in one transaction (SQL: an outermost transaction with a
	// retry budget for deadlocks and lock timeouts; fn may run more than once).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	InsertAccess(ctx context.Context, r AccessRecord) error
	InsertRefresh(ctx context.Context, r RefreshRecord) error
	// FindRefresh returns nil, nil when the id is unknown. lock requests a row lock
	// (SELECT ... FOR UPDATE) where the engine has one.
	FindRefresh(ctx context.Context, id string, lock bool) (*RefreshRecord, error)
	FindAccess(ctx context.Context, id string) (*AccessRecord, error)

	// ClaimRefresh revokes the refresh row only if it is still live and reports
	// whether this call did it: the single-winner step of a rotation.
	ClaimRefresh(ctx context.Context, id string, at time.Time) (bool, error)
	LinkReplacement(ctx context.Context, oldID, newID string) error
	// RevokeAccess revokes one access row if it is still live.
	RevokeAccess(ctx context.Context, id string, at time.Time) error
	// RevokeByAccessToken revokes the access row and the refresh rows issued with it.
	RevokeByAccessToken(ctx context.Context, accessID string, at time.Time) error
	// RevokeSession locks the session's live rows (where supported), then revokes them.
	RevokeSession(ctx context.Context, sessionID string, at time.Time) error
	// RevokeSubject does the same for every live row of a subject, except exceptSession when set.
	RevokeSubject(ctx context.Context, userType, userID, exceptSession string, at time.Time) error
	// TouchAccess sets last_used_at.
	TouchAccess(ctx context.Context, id string, at time.Time) error
	// CountLive counts live rows of a subject.
	CountLive(ctx context.Context, userType, userID string) (Counts, error)
}
