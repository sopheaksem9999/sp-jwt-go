package store

import (
	"context"
	"time"
)

// OAuthClientRecord is a row of sp_oauth_clients. It holds the secret's HMAC, never the
// secret. Optional text columns are "" when NULL.
type OAuthClientRecord struct {
	ID                     string
	OwnerType, OwnerID     string
	Name                   string
	Confidential           bool
	FirstParty             bool
	RedirectURIs           []string
	AllowedGrants          []string
	AllowedScopes          []string
	ExchangeSubjectClients []string
	SecretHash, HashKeyID  string
	SecretPreview          string
	RevokedAt              *time.Time
	CreatedAt              time.Time
}

// OAuthAuthCodeRecord is a row of sp_oauth_auth_codes. The code itself is never stored.
type OAuthAuthCodeRecord struct {
	ID, ClientID        string
	UserType, UserID    string
	CodeHash, HashKeyID string
	RedirectURI         string
	Scopes              []string
	Claims              map[string]any
	CodeChallenge       string
	CodeChallengeMethod string
	RevokedAt           *time.Time
	ExpiresAt           time.Time
	CreatedAt           time.Time
	Resource            string // RFC 8707; "" when unbound
}

// OAuthAccessRecord is a row of sp_oauth_access_tokens ("spoat_<id>.<secret>" on the wire).
type OAuthAccessRecord struct {
	ID, ClientID          string
	UserType, UserID      string // "" when NULL (client credentials)
	GrantType             string
	PublicID              string
	SecretHash, HashKeyID string
	Scopes                []string
	Claims                map[string]any
	LastUsedAt            *time.Time
	RevokedAt             *time.Time
	ExpiresAt             time.Time
	CreatedAt             time.Time
	Resource              string // RFC 8707; "" when unbound
}

// OAuthRefreshRecord is a row of sp_oauth_refresh_tokens ("sport_<id>.<secret>").
type OAuthRefreshRecord struct {
	ID, AccessTokenID, ClientID string
	UserType, UserID            string
	PublicID                    string
	SecretHash, HashKeyID       string
	Scopes                      []string
	Claims                      map[string]any
	RevokedAt                   *time.Time
	ExpiresAt                   time.Time
	CreatedAt                   time.Time
	Resource                    string // RFC 8707; "" when unbound
}

// Device code states (sp_oauth_device_codes.status).
const (
	DeviceCodePending  = "pending"
	DeviceCodeApproved = "approved"
	DeviceCodeDenied   = "denied"
)

// OAuthDeviceCodeRecord is a row of sp_oauth_device_codes. Only hashes of the device code's
// secret and of the user code are stored.
type OAuthDeviceCodeRecord struct {
	ID, ClientID     string
	DevicePublicID   string
	DeviceSecretHash string
	UserCodeHash     string
	HashKeyID        string
	Scopes           []string
	Status           string
	UserType, UserID string
	IntervalSeconds  int
	LastPolledAt     *time.Time
	ConsumedAt       *time.Time
	ExpiresAt        time.Time
	CreatedAt        time.Time
}

// OAuthCounts is the number of live (unrevoked) rows of a client.
type OAuthCounts struct{ Access, Refresh, AuthCodes int }

// OAuthStore is what the OAuth server needs. Every lookup by public id, client id or subject is
// exact (BINARY on MySQL/MariaDB). A transaction that revokes or consumes starts with a locking
// read or a write (MariaDB 11.6+ snapshot isolation, error 1020): Find* with lock=true is that
// first statement. Consumption is a conditional UPDATE: its bool is true for exactly one caller.
type OAuthStore interface {
	OAuthConsentStore

	// Atomically runs fn in one transaction (see TokenStore).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	InsertOAuthClient(ctx context.Context, r OAuthClientRecord) error
	// FindOAuthClient returns nil, nil when the id is unknown.
	FindOAuthClient(ctx context.Context, id string) (*OAuthClientRecord, error)
	SetOAuthClientSecret(ctx context.Context, id, secretHash, hashKeyID, preview string, at time.Time) (bool, error)
	RevokeOAuthClient(ctx context.Context, id string, at time.Time) (bool, error)

	InsertOAuthAuthCode(ctx context.Context, r OAuthAuthCodeRecord) error
	// FindLiveOAuthAuthCode returns the unrevoked, unexpired code of the client whose hash is
	// one of hashes, or nil. lock adds FOR UPDATE.
	FindLiveOAuthAuthCode(ctx context.Context, clientID string, hashes []string, now time.Time, lock bool) (*OAuthAuthCodeRecord, error)
	// ClaimOAuthAuthCode revokes the code only if it is still live: the single-winner step.
	ClaimOAuthAuthCode(ctx context.Context, id string, at time.Time) (bool, error)

	InsertOAuthAccess(ctx context.Context, r OAuthAccessRecord) error
	FindOAuthAccess(ctx context.Context, publicID string) (*OAuthAccessRecord, error)
	TouchOAuthAccess(ctx context.Context, id string, at time.Time) error
	// RevokeOAuthAccess revokes the live access token with this public id and client id.
	RevokeOAuthAccess(ctx context.Context, clientID, publicID string, at time.Time) (bool, error)
	// RevokeOAuthAccessByID revokes one live access token by row id.
	RevokeOAuthAccessByID(ctx context.Context, id string, at time.Time) error

	InsertOAuthRefresh(ctx context.Context, r OAuthRefreshRecord) error
	// FindOAuthRefresh returns the row (revoked or not) with this public id, or nil.
	FindOAuthRefresh(ctx context.Context, publicID string, lock bool) (*OAuthRefreshRecord, error)
	// ClaimOAuthRefresh revokes the refresh token only if it is still live.
	ClaimOAuthRefresh(ctx context.Context, id string, at time.Time) (bool, error)
	// RevokeOAuthFamily locks, then revokes, every live refresh and access row of the client
	// and subject whose claims carry family (see FamilyClaim). It returns the rows revoked.
	RevokeOAuthFamily(ctx context.Context, clientID, userType, userID, family string, at time.Time) (int, error)

	InsertOAuthDeviceCode(ctx context.Context, r OAuthDeviceCodeRecord) error
	// FindOAuthDeviceCode returns the row with this device public id, or nil.
	FindOAuthDeviceCode(ctx context.Context, publicID string, lock bool) (*OAuthDeviceCodeRecord, error)
	// FindPendingOAuthDeviceCode returns the pending, unconsumed, unexpired row with this
	// user-code hash, or nil.
	FindPendingOAuthDeviceCode(ctx context.Context, userCodeHash string, now time.Time, lock bool) (*OAuthDeviceCodeRecord, error)
	// PollOAuthDeviceCode records a poll: last_polled_at and (when interval > 0) a new interval.
	PollOAuthDeviceCode(ctx context.Context, id string, interval int, at time.Time) error
	// DecideOAuthDeviceCode moves a pending, unconsumed code to approved (with its user and
	// scopes) or denied and reports whether this call did it.
	DecideOAuthDeviceCode(ctx context.Context, id, status, userType, userID string, scopes []string, at time.Time) (bool, error)
	// ConsumeOAuthDeviceCode sets consumed_at only while it is NULL: the single-winner step.
	ConsumeOAuthDeviceCode(ctx context.Context, id string, at time.Time) (bool, error)

	// CountLiveOAuth counts the live rows of a client (tests and operations).
	CountLiveOAuth(ctx context.Context, clientID string, now time.Time) (OAuthCounts, error)
}

// FamilyClaim is the claims key that ties the tokens of one grant together (an auth code or
// device code exchange starts a family; every rotation keeps it). It is stored in the claims
// JSON because the PHP tables have no family column, and it is never shown to a caller.
const FamilyClaim = "_family"
