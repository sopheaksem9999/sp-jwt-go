package store

import (
	"context"
	"errors"
	"time"
)

// ErrDuplicate means an insert collided with a unique key (the API key public id).
var ErrDuplicate = errors.New("sp-jwt: duplicate row")

// APIKeyRecord is a row of sp_jwt_api_keys. It never holds the secret, only its HMAC.
// AllowedIPs nil is SQL NULL (any address); empty is [] (no address).
type APIKeyRecord struct {
	ID            string
	OwnerType     string
	OwnerID       string
	CreatedByType string // "" when NULL
	CreatedByID   string // "" when NULL
	Name          string
	Prefix        string
	Environment   string
	PublicID      string
	SecretHash    string
	HashKeyID     string
	KeyPreview    string
	Scopes        []string
	Claims        map[string]any
	AllowedIPs    []string
	LastUsedAt    *time.Time
	RevokedAt     *time.Time
	ExpiresAt     *time.Time
	CreatedAt     time.Time
}

// APIKeyStore is what the API key service needs. public_id, owner_type and
// owner_id lookups are exact (BINARY on MySQL/MariaDB).
type APIKeyStore interface {
	// Atomically runs fn in one transaction (SQL: an outermost transaction with a
	// retry budget; fn may run more than once). The first statement of a
	// transaction must be a write (MariaDB snapshot isolation).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	// InsertAPIKey returns ErrDuplicate when the public id exists.
	InsertAPIKey(ctx context.Context, r APIKeyRecord) error
	// FindAPIKey and FindAPIKeyByPublicID return nil, nil when nothing matches.
	FindAPIKey(ctx context.Context, id string) (*APIKeyRecord, error)
	FindAPIKeyByPublicID(ctx context.Context, publicID string) (*APIKeyRecord, error)
	// ListAPIKeys returns the owner's keys, newest first.
	ListAPIKeys(ctx context.Context, ownerType, ownerID string) ([]APIKeyRecord, error)
	// RevokeAPIKey sets revoked_at only while it is NULL and reports whether this call did it.
	RevokeAPIKey(ctx context.Context, id string, at time.Time) (bool, error)
	// LiveAPIKeyIDs lists the ids of the owner's keys that are not revoked.
	LiveAPIKeyIDs(ctx context.Context, ownerType, ownerID string) ([]string, error)
	// TouchAPIKey sets last_used_at.
	TouchAPIKey(ctx context.Context, id string, at time.Time) error
}
