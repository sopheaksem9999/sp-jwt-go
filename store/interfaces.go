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

// DeviceQuery asks whether a subject has signed in before from a device. Empty
// IPAddress / UserAgent mean NULL (PHP compares them with IS NULL).
type DeviceQuery struct {
	UserType, UserID, DeviceID, IPAddress, UserAgent string
}

// SessionStore is what the session module needs on top of the token store.
// Every subject lookup is exact (BINARY on MySQL/MariaDB).
type SessionStore interface {
	TokenStore
	// ActiveSessions returns, for each session of the subject that has a live,
	// unexpired refresh row, the access row its newest such refresh row was issued
	// with (PHP activeSessionsForUser). Order is unspecified.
	ActiveSessions(ctx context.Context, userType, userID string, now time.Time) ([]AccessRecord, error)
	// DeviceSessions lists the sessions the subject started on deviceID (any state),
	// by a plain read: call it before the transaction that revokes them.
	DeviceSessions(ctx context.Context, userType, userID, deviceID string) ([]string, error)
	// RevokeSessions locks, then revokes, the live rows of the subject's sessions
	// and returns those that had live rows (a foreign, unknown or already revoked
	// session is left out and nothing of it is touched). The lock on the live
	// refresh rows is the first statement, so an in-flight rotation commits before
	// the UPDATEs run and its successor is revoked too; call it first in the
	// transaction (MariaDB with snapshot isolation refuses a locking read of a row
	// changed since an earlier read of the same transaction).
	RevokeSessions(ctx context.Context, userType, userID string, sessionIDs []string, at time.Time) ([]string, error)
	// OwnsSession reports whether the subject has an access row of the session in any state
	// (revoked or expired too): PHP answers a repeated revoke of its own session with success.
	OwnsSession(ctx context.Context, userType, userID, sessionID string) (bool, error)
	// DeviceHistory reports whether the subject has any access row (hasAny) and
	// whether one matches the query: by device id when set, else by IP + user agent.
	DeviceHistory(ctx context.Context, q DeviceQuery) (hasAny, matched bool, err error)
}

// TokenKind names the token table a prune works on.
type TokenKind int

// The two token tables. A prune handles TokenRefresh first, then TokenAccess.
const (
	TokenRefresh TokenKind = iota
	TokenAccess
)

// TokenPruneStore is what sp-jwt:prune needs (PHP PruneCommand). A row is stale when it
// expired before expiredCutoff, or was revoked before revokedCutoff. An access row with a
// live refresh row (not revoked, expiring after now) is never stale: deleting it would
// cascade-delete that refresh row.
type TokenPruneStore interface {
	// StaleTokens counts the stale rows of kind (a dry run).
	StaleTokens(ctx context.Context, kind TokenKind, expiredCutoff, revokedCutoff, now time.Time) (int, error)
	// PruneTokens deletes up to limit stale rows of kind and returns how many went.
	PruneTokens(ctx context.Context, kind TokenKind, expiredCutoff, revokedCutoff, now time.Time, limit int) (int, error)
}
