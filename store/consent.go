package store

import (
	"context"
	"time"
)

// OAuthConsentRecord is a row of sp_oauth_consents (the PHP OAuthConsent model): the scopes a
// user granted a client, kept until revoked. One row per (client, user type, user id).
type OAuthConsentRecord struct {
	ID               string
	ClientID         string
	UserType, UserID string
	Scopes           []string
	RevokedAt        *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// OAuthConsentStore persists remembered consents. The subject match is exact (BINARY on
// MySQL/MariaDB).
type OAuthConsentStore interface {
	// FindOAuthConsent returns the row of the subject, revoked or not, or nil, nil.
	FindOAuthConsent(ctx context.Context, clientID, userType, userID string) (*OAuthConsentRecord, error)
	// SaveOAuthConsent stores the scopes (replacing, never merging) and clears revoked_at, on
	// the existing row of the subject or on a new one. Concurrent saves of one subject leave one row.
	SaveOAuthConsent(ctx context.Context, clientID, userType, userID string, scopes []string, at time.Time) error
	// RevokeOAuthConsent sets revoked_at on the subject's row (PHP's update: also when it was
	// already revoked) and reports whether a row matched.
	RevokeOAuthConsent(ctx context.Context, clientID, userType, userID string, at time.Time) (bool, error)
}
