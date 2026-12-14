package sqlstore

import (
	"context"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.FFOTPStore = (*Store)(nil)

const ffotpTable = "sp_jwt_first_factor_otp_codes"

type ffotpRow struct {
	ID                string     `db:"id"`
	Channel           string     `db:"channel"`
	DestinationHash   string     `db:"destination_hash"`
	DestinationMasked string     `db:"destination_masked"`
	Purpose           string     `db:"purpose"`
	RequestedType     *string    `db:"requested_type"`
	CodeHash          string     `db:"code_hash"`
	HashKeyID         *string    `db:"hash_key_id"`
	Attempts          int        `db:"attempts"`
	MaxAttempts       int        `db:"max_attempts"`
	LastSentAt        time.Time  `db:"last_sent_at"`
	ExpiresAt         time.Time  `db:"expires_at"`
	VerifiedAt        *time.Time `db:"verified_at"`
	CreatedAt         *time.Time `db:"created_at"`
}

func (r ffotpRow) record() *store.FFOTPRecord {
	return &store.FFOTPRecord{
		ID: r.ID, Channel: r.Channel, DestinationHash: r.DestinationHash, DestinationMasked: r.DestinationMasked,
		Purpose: r.Purpose, RequestedType: str(r.RequestedType), CodeHash: r.CodeHash, HashKeyID: str(r.HashKeyID),
		Attempts: r.Attempts, MaxAttempts: r.MaxAttempts, LastSentAt: r.LastSentAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(),
		VerifiedAt: utc(r.VerifiedAt), CreatedAt: created(r.CreatedAt),
	}
}

// whereCode matches the destination hash and purpose exactly: BINARY on
// MySQL/MariaDB so a case-insensitive collation never merges two destinations.
func whereCode(d db.Dialect, q *db.Query, destinationHash, purpose string) *db.Query {
	if mysqlLike(d) {
		return q.WhereRaw("destination_hash = BINARY ? AND purpose = BINARY ?", destinationHash, purpose)
	}
	return q.WhereEq("destination_hash", destinationHash).WhereEq("purpose", purpose)
}

// InsertFFOTP implements store.FFOTPStore.
func (s *Store) InsertFFOTP(ctx context.Context, r store.FFOTPRecord) error {
	d := dialect(ctx)
	now := tsNow(r.CreatedAt)
	return db.Table(ffotpTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "channel": r.Channel, "destination_hash": r.DestinationHash,
		"destination_masked": r.DestinationMasked, "purpose": r.Purpose, "requested_type": nz(r.RequestedType),
		"code_hash": r.CodeHash, "hash_key_id": r.HashKeyID, "attempts": r.Attempts, "max_attempts": r.MaxAttempts,
		"last_sent_at": tsv(d, r.LastSentAt), "expires_at": tsv(d, r.ExpiresAt), "verified_at": tsPtr(d, r.VerifiedAt),
		"created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
}

// FindFFOTP implements store.FFOTPStore.
func (s *Store) FindFFOTP(ctx context.Context, id string) (*store.FFOTPRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(ffotpTable), "id", id).Get[ffotpRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

func activeAt(d db.Dialect, q *db.Query, at time.Time) *db.Query {
	return q.WhereNull("verified_at").WhereRaw("expires_at > "+tsExpr(d), at.UTC().Format(tsLayout))
}

// LatestActiveFFOTP implements store.FFOTPStore.
func (s *Store) LatestActiveFFOTP(ctx context.Context, destinationHash, purpose string, at time.Time) (*store.FFOTPRecord, error) {
	d := dialect(ctx)
	rows, err := activeAt(d, whereCode(d, db.Table(ffotpTable), destinationHash, purpose), at).
		OrderByDesc("created_at").OrderByDesc("last_sent_at").OrderBy("id").Limit(1).Get[ffotpRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// RetireFFOTP implements store.FFOTPStore. The ids are read first (no transaction
// is open here), then each is retired by its own conditional UPDATE.
func (s *Store) RetireFFOTP(ctx context.Context, destinationHash, purpose, exceptID string, at time.Time) ([]string, error) {
	d := dialect(ctx)
	ids, err := activeAt(d, whereCode(d, db.Table(ffotpTable), destinationHash, purpose), at).Pluck[string](ctx, "id")
	if err != nil {
		return nil, err
	}
	var retired []string
	for _, id := range ids {
		if id == exceptID {
			continue
		}
		n, err := activeAt(d, whereUUID(d, db.Table(ffotpTable), "id", id), at).
			Update(ctx, db.Values{"expires_at": tsv(d, at), "updated_at": tsv(d, at)})
		if err != nil {
			return retired, err
		}
		if n == 1 {
			retired = append(retired, id)
		}
	}
	return retired, nil
}

// DeleteFFOTP implements store.FFOTPStore.
func (s *Store) DeleteFFOTP(ctx context.Context, id string) error {
	if !isUUID(id) {
		return nil
	}
	_, err := whereUUID(dialect(ctx), db.Table(ffotpTable), "id", id).Delete(ctx)
	return err
}

// ReserveFFOTPAttempt implements store.FFOTPStore: one conditional UPDATE, then the
// counter it produced (read inside the caller's transaction, on a row it holds).
func (s *Store) ReserveFFOTPAttempt(ctx context.Context, id string, at time.Time) (int, bool, error) {
	if !isUUID(id) {
		return 0, false, nil
	}
	d := dialect(ctx)
	n, err := activeAt(d, whereUUID(d, db.Table(ffotpTable), "id", id), at).WhereRaw("attempts < max_attempts").
		Update(ctx, db.Values{"attempts": db.Raw("attempts + 1"), "updated_at": tsv(d, at)})
	if err != nil || n != 1 {
		return 0, false, err
	}
	attempts, err := whereUUID(d, db.Table(ffotpTable), "id", id).Value[int](ctx, "attempts")
	return attempts, err == nil, err
}

// VerifyFFOTP implements store.FFOTPStore.
func (s *Store) VerifyFFOTP(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(ffotpTable), "id", id).WhereNull("verified_at").
		Update(ctx, db.Values{"verified_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}
