package store

import (
	"context"
	"time"
)

// ExternalIdentityRecord is a row of sp_jwt_external_identities (the PHP ExternalIdentity
// model). Optional text columns are "" when NULL. ProviderTokens is the raw column text,
// either {"enc":"<ciphertext>"} or legacy plain JSON; "" is NULL. The store never decrypts.
type ExternalIdentityRecord struct {
	ID             string
	Provider       string
	ProviderUserID string
	UserType       string // "" when the identity is not linked to a user
	UserID         string
	Email          string
	EmailVerified  bool
	Name           string
	Avatar         string
	RawProfile     map[string]any
	ProviderTokens string
	LastResolvedAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ExternalIdentityStore persists linked social/SSO identities.
type ExternalIdentityStore interface {
	// SaveExternalIdentity inserts the identity or updates the row of the same
	// (provider, provider_user_id), atomically: concurrent saves of one identity leave one row.
	// A new row gets r.ID. The profile columns, provider tokens and last_resolved_at are always
	// written; the user link only when link is true (PHP: omitting the user keeps an existing
	// link). It returns the row as stored.
	SaveExternalIdentity(ctx context.Context, r ExternalIdentityRecord, link bool) (ExternalIdentityRecord, error)
	// FindExternalIdentity returns nil, nil when there is no such identity. The match is exact
	// (case-sensitive) on both keys.
	FindExternalIdentity(ctx context.Context, provider, providerUserID string) (*ExternalIdentityRecord, error)
	// UnlinkExternalIdentity clears user_type and user_id and keeps the row (PHP unlink).
	UnlinkExternalIdentity(ctx context.Context, provider, providerUserID string) error
}
