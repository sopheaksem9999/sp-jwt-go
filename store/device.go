package store

import (
	"context"
	"time"
)

// DeviceRecord is a row of sp_jwt_devices. It holds the credential's HMAC,
// never the credential. ID is the row key (an integer, or a uuid for
// SP_JWT_ID_TYPE=uuid) that device tokens store as user_id; PublicID is the
// device_id clients see. Optional text columns are "" when NULL.
type DeviceRecord struct {
	ID            string
	PublicID      string
	Platform      string
	Name          string
	ClientVersion string
	SecretHash    string
	HashKeyID     string
	Metadata      map[string]any
	AttestedAt    *time.Time
	LastSeenAt    *time.Time
	RevokedAt     *time.Time
	CreatedAt     time.Time
}

// DeviceStore is what the device module needs on top of the token store.
// Lookups by public id and by (user type, user id) are exact (BINARY on
// MySQL/MariaDB). Every write that revokes starts its transaction with a
// write or a lock (MariaDB snapshot isolation, error 1020).
type DeviceStore interface {
	// Atomically runs fn in one transaction (see TokenStore).
	Atomically(ctx context.Context, fn func(ctx context.Context) error) error

	// InsertDevice stores the device and returns its row key (r.ID is ignored for
	// integer keys and used for uuid keys).
	InsertDevice(ctx context.Context, r DeviceRecord) (id string, err error)
	// FindDeviceByPublicID and FindDeviceByID return nil, nil when nothing matches.
	FindDeviceByPublicID(ctx context.Context, publicID string) (*DeviceRecord, error)
	FindDeviceByID(ctx context.Context, id string) (*DeviceRecord, error)
	// TouchDevice sets last_seen_at, and attested_at too when attested.
	TouchDevice(ctx context.Context, id string, seen time.Time, attested bool) error

	// HoldDevice is a write on a live device row (updated_at) that reports whether the
	// device is live: it takes the row lock, so an upgrade and a revoke of one device
	// are serialized. Start the upgrade transaction with it.
	HoldDevice(ctx context.Context, id string, at time.Time) (live bool, err error)
	// RevokeDevice sets revoked_at only while it is NULL and reports whether this
	// call did it. It is a write: start a revoking transaction with it.
	RevokeDevice(ctx context.Context, id string, at time.Time) (bool, error)
	// AppSessions lists the sessions of every non-device subject that started on
	// the device (any state): a plain read, so call it before the revoking
	// transaction.
	AppSessions(ctx context.Context, publicID string) ([]string, error)
	// RevokeSessionIDs locks, then revokes, the live access and refresh rows of
	// the sessions, whoever owns them, and returns the sessions that had live
	// rows. The lock is the first statement.
	RevokeSessionIDs(ctx context.Context, sessionIDs []string, at time.Time) ([]string, error)
	// RevokeDeviceUsers sets revoked_at on every live link of the device.
	RevokeDeviceUsers(ctx context.Context, id string, at time.Time) error

	// LinkDeviceUser creates the (device, user) link or, when it exists, sets
	// last_authenticated_at and clears revoked_at.
	LinkDeviceUser(ctx context.Context, deviceID, userType, userID string, at time.Time) error
	// RevokeDeviceUser sets revoked_at on one live link and reports whether it did.
	RevokeDeviceUser(ctx context.Context, deviceID, userType, userID string, at time.Time) (bool, error)
	// DevicesForUser returns the live devices linked (not revoked) to the user, newest
	// last_seen_at first, at most limit.
	DevicesForUser(ctx context.Context, userType, userID string, limit int) ([]DeviceRecord, error)

	// StaleDevices counts the devices a prune would remove: last seen before the
	// cutoff, never seen and created before it, or revoked before it.
	StaleDevices(ctx context.Context, cutoff time.Time) (int, error)
	// PruneDevices deletes up to limit stale devices with their own tokens (refresh
	// first; the token tables have no foreign key to devices) and their links, and
	// returns how many devices it removed.
	PruneDevices(ctx context.Context, cutoff time.Time, limit int) (int, error)
}
