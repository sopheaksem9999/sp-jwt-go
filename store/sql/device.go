package sqlstore

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var _ store.DeviceStore = (*Store)(nil)

const (
	deviceTable     = "sp_jwt_devices"
	deviceUserTable = "sp_jwt_device_users"
	// maxIDList bounds one IN (...) list.
	maxIDList = 500
)

type deviceRow struct {
	ID            string     `db:"id"`
	PublicID      string     `db:"public_id"`
	Platform      string     `db:"platform"`
	Name          *string    `db:"name"`
	ClientVersion *string    `db:"client_version"`
	SecretHash    string     `db:"secret_hash"`
	HashKeyID     *string    `db:"hash_key_id"`
	Metadata      *string    `db:"metadata"`
	AttestedAt    *time.Time `db:"attested_at"`
	LastSeenAt    *time.Time `db:"last_seen_at"`
	RevokedAt     *time.Time `db:"revoked_at"`
	CreatedAt     *time.Time `db:"created_at"`
}

func (r deviceRow) record() store.DeviceRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	var meta map[string]any
	if r.Metadata != nil {
		_ = json.Unmarshal([]byte(*r.Metadata), &meta) // NULL, null and PHP's [] all mean none
	}
	return store.DeviceRecord{
		ID: r.ID, PublicID: r.PublicID, Platform: r.Platform, Name: str(r.Name), ClientVersion: str(r.ClientVersion),
		SecretHash: r.SecretHash, HashKeyID: str(r.HashKeyID), Metadata: meta,
		AttestedAt: utc(r.AttestedAt), LastSeenAt: utc(r.LastSeenAt), RevokedAt: utc(r.RevokedAt), CreatedAt: created,
	}
}

func tsPtrOrNil(d db.Dialect, t *time.Time) any {
	if t == nil {
		return nil
	}
	return tsv(d, *t)
}

// exact matches a text column exactly: on MySQL/MariaDB the plain comparison keeps the index
// and BINARY makes it case- and accent-sensitive (the default collations are not).
func exact(d db.Dialect, q *db.Query, col, v string) *db.Query {
	if mysqlLike(d) {
		return q.WhereRaw(col+" = ? AND "+col+" = BINARY ?", v, v)
	}
	return q.WhereEq(col, v)
}

// validDeviceID reports whether id can be a row key of the configured type; a value that
// cannot is never sent to the database (a typed PostgreSQL bind would fail on it).
func (s *Store) validDeviceID(id string) bool {
	if s.idType == "uuid" {
		return isUUID(id)
	}
	if id == "" || len(id) > 18 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

// idIn matches col against row keys (typed binds on PostgreSQL). ids must be valid.
func (s *Store) idIn(d db.Dialect, q *db.Query, col string, ids []string) *db.Query {
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i], args[i] = "?", id
		if d == db.Postgres {
			if s.idType == "uuid" {
				marks[i] = "CAST(? AS uuid)"
			} else {
				marks[i] = "CAST(? AS bigint)"
			}
		}
	}
	return q.WhereRaw(col+" IN ("+strings.Join(marks, ", ")+")", args...)
}

func (s *Store) whereDeviceID(d db.Dialect, q *db.Query, col, id string) *db.Query {
	return q.WhereRaw(col+" = ?", s.userIDv(d, id))
}

// InsertDevice implements store.DeviceStore.
func (s *Store) InsertDevice(ctx context.Context, r store.DeviceRecord) (string, error) {
	d := dialect(ctx)
	vals := db.Values{
		"public_id": uuidv(d, r.PublicID), "platform": r.Platform, "name": nz(r.Name), "client_version": nz(r.ClientVersion),
		"secret_hash": r.SecretHash, "hash_key_id": nz(r.HashKeyID),
		"attested_at": tsPtrOrNil(d, r.AttestedAt), "last_seen_at": tsPtrOrNil(d, r.LastSeenAt),
		"created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	}
	if len(r.Metadata) > 0 {
		meta, err := jsonv(d, r.Metadata)
		if err != nil {
			return "", err
		}
		vals["metadata"] = meta
	}
	var id string
	var err error
	if s.idType == "uuid" {
		if r.ID == "" {
			r.ID = token.NewUUID()
		}
		vals["id"], id = uuidv(d, r.ID), r.ID
		err = db.Table(deviceTable).Insert(ctx, vals)
	} else {
		var n int64
		n, err = db.Table(deviceTable).InsertGetID(ctx, vals)
		id = strconv.FormatInt(n, 10)
	}
	if db.IsUniqueViolation(err) {
		return "", store.ErrDuplicate
	}
	return id, err
}

// FindDeviceByPublicID implements store.DeviceStore.
func (s *Store) FindDeviceByPublicID(ctx context.Context, publicID string) (*store.DeviceRecord, error) {
	if !isUUID(publicID) {
		return nil, nil
	}
	d := dialect(ctx)
	q := whereUUID(d, db.Table(deviceTable), "public_id", publicID)
	if mysqlLike(d) {
		q = q.WhereRaw("public_id = BINARY ?", publicID)
	}
	rows, err := q.Get[deviceRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	r := rows[0].record()
	return &r, nil
}

// FindDeviceByID implements store.DeviceStore.
func (s *Store) FindDeviceByID(ctx context.Context, id string) (*store.DeviceRecord, error) {
	if !s.validDeviceID(id) {
		return nil, nil
	}
	rows, err := s.whereDeviceID(dialect(ctx), db.Table(deviceTable), "id", id).Get[deviceRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	r := rows[0].record()
	return &r, nil
}

// TouchDevice implements store.DeviceStore.
func (s *Store) TouchDevice(ctx context.Context, id string, seen time.Time, attested bool) error {
	if !s.validDeviceID(id) {
		return nil
	}
	d := dialect(ctx)
	vals := db.Values{"last_seen_at": tsv(d, seen), "updated_at": tsv(d, seen)}
	if attested {
		vals["attested_at"] = tsv(d, seen)
	}
	_, err := s.whereDeviceID(d, db.Table(deviceTable), "id", id).Update(ctx, vals)
	return err
}

// HoldDevice implements store.DeviceStore.
func (s *Store) HoldDevice(ctx context.Context, id string, at time.Time) (bool, error) {
	if !s.validDeviceID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := s.whereDeviceID(d, db.Table(deviceTable), "id", id).WhereNull("revoked_at").Update(ctx, db.Values{"updated_at": tsv(d, at)})
	return n > 0, err
}

// RevokeDevice implements store.DeviceStore.
func (s *Store) RevokeDevice(ctx context.Context, id string, at time.Time) (bool, error) {
	if !s.validDeviceID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := s.whereDeviceID(d, db.Table(deviceTable), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n == 1, err
}

// notDeviceOwner excludes the tokens the device itself owns.
func notDeviceOwner(d db.Dialect, q *db.Query) *db.Query {
	if mysqlLike(d) {
		return q.WhereRaw("user_type <> BINARY ? AND user_type <> BINARY ?", token.DeviceUserType, token.DeviceSubjectType)
	}
	return q.WhereRaw("user_type <> ? AND user_type <> ?", token.DeviceUserType, token.DeviceSubjectType)
}

// AppSessions implements store.DeviceStore.
func (s *Store) AppSessions(ctx context.Context, publicID string) ([]string, error) {
	if publicID == "" {
		return nil, nil
	}
	d := dialect(ctx)
	return notDeviceOwner(d, whereDevice(d, db.Table(accessTable), publicID)).Distinct().Pluck[string](ctx, "session_id")
}

// RevokeSessionIDs implements store.DeviceStore.
func (s *Store) RevokeSessionIDs(ctx context.Context, sessionIDs []string, at time.Time) ([]string, error) {
	ids := make([]string, 0, len(sessionIDs))
	for _, id := range sessionIDs {
		if isUUID(id) {
			ids = append(ids, id)
		}
	}
	var live []string
	for chunk := range slices.Chunk(ids, maxIDList) {
		d := dialect(ctx)
		scope := func(table string) *db.Query { return sessionIn(d, db.Table(table), chunk) }
		if err := lockLive(ctx, scope(refreshTable)); err != nil {
			return nil, err
		}
		a, err := scope(accessTable).WhereNull("revoked_at").Distinct().Pluck[string](ctx, "session_id")
		if err != nil {
			return nil, err
		}
		r, err := scope(refreshTable).WhereNull("revoked_at").Distinct().Pluck[string](ctx, "session_id")
		if err != nil {
			return nil, err
		}
		live = append(live, a...)
		live = append(live, r...)
		if _, err := scope(accessTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
			return nil, err
		}
		if _, err := scope(refreshTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
			return nil, err
		}
	}
	slices.Sort(live)
	return slices.Compact(live), nil
}

// RevokeDeviceUsers implements store.DeviceStore.
func (s *Store) RevokeDeviceUsers(ctx context.Context, id string, at time.Time) error {
	if !s.validDeviceID(id) {
		return nil
	}
	d := dialect(ctx)
	_, err := s.whereDeviceID(d, db.Table(deviceUserTable), "device_id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

func (s *Store) whereLink(d db.Dialect, deviceID, userType, userID string) *db.Query {
	q := s.whereDeviceID(d, db.Table(deviceUserTable), "device_id", deviceID)
	q = exact(d, q, "user_type", userType)
	if d == db.Postgres {
		return q.WhereRaw("user_id = ?", s.userIDv(d, userID))
	}
	return exact(d, q, "user_id", userID)
}

// validUserID reports whether id can be a user_id of the configured type.
func (s *Store) validUserID(id string) bool { return s.validDeviceID(id) }

// LinkDeviceUser implements store.DeviceStore.
func (s *Store) LinkDeviceUser(ctx context.Context, deviceID, userType, userID string, at time.Time) error {
	if !s.validDeviceID(deviceID) || !s.validUserID(userID) {
		return nil
	}
	d := dialect(ctx)
	touch := db.Values{"last_authenticated_at": tsv(d, at), "revoked_at": nil, "updated_at": tsv(d, at)}
	for attempt := 0; attempt < 3; attempt++ {
		n, err := s.whereLink(d, deviceID, userType, userID).Update(ctx, touch)
		if err != nil || n > 0 {
			return err
		}
		err = db.Table(deviceUserTable).Insert(ctx, db.Values{
			"id": uuidv(d, token.NewUUID()), "device_id": s.userIDv(d, deviceID), "user_type": userType, "user_id": s.userIDv(d, userID),
			"last_authenticated_at": tsv(d, at), "created_at": tsv(d, at), "updated_at": tsv(d, at),
		})
		if !db.IsUniqueViolation(err) {
			return err
		}
		// a concurrent upgrade created the link between our update and insert: update it
	}
	return nil
}

// RevokeDeviceUser implements store.DeviceStore.
func (s *Store) RevokeDeviceUser(ctx context.Context, deviceID, userType, userID string, at time.Time) (bool, error) {
	if !s.validDeviceID(deviceID) || !s.validUserID(userID) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := s.whereLink(d, deviceID, userType, userID).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n > 0, err
}

// DevicesForUser implements store.DeviceStore.
func (s *Store) DevicesForUser(ctx context.Context, userType, userID string, limit int) ([]store.DeviceRecord, error) {
	if !s.validUserID(userID) {
		return nil, nil
	}
	d := dialect(ctx)
	q := exact(d, db.Table(deviceUserTable), "user_type", userType)
	if d == db.Postgres {
		q = q.WhereRaw("user_id = ?", s.userIDv(d, userID))
	} else {
		q = exact(d, q, "user_id", userID)
	}
	linked, err := q.WhereNull("revoked_at").Pluck[string](ctx, "device_id")
	if err != nil || len(linked) == 0 {
		return nil, err
	}
	var out []store.DeviceRecord
	for chunk := range slices.Chunk(linked, maxIDList) {
		rows, err := s.idIn(d, db.Table(deviceTable), "id", chunk).WhereNull("revoked_at").Get[deviceRow](ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, r.record())
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].LastSeenAt, out[j].LastSeenAt
		switch {
		case a == nil || b == nil:
			return a != nil && b == nil
		case !a.Equal(*b):
			return a.After(*b)
		}
		return out[i].ID < out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// stale is the prune predicate: last seen before the cutoff, never seen and created before
// it, or revoked before it (PHP PruneDevicesCommand).
func stale(d db.Dialect, q *db.Query, cutoff time.Time) *db.Query {
	ts := tsExpr(d)
	c := cutoff.UTC().Format(tsLayout)
	return q.WhereRaw("(last_seen_at < "+ts+" OR (last_seen_at IS NULL AND created_at < "+ts+") OR (revoked_at IS NOT NULL AND revoked_at < "+ts+"))", c, c, c)
}

// StaleDevices implements store.DeviceStore.
func (s *Store) StaleDevices(ctx context.Context, cutoff time.Time) (int, error) {
	return stale(dialect(ctx), db.Table(deviceTable), cutoff).Count(ctx)
}

// PruneDevices implements store.DeviceStore.
func (s *Store) PruneDevices(ctx context.Context, cutoff time.Time, limit int) (int, error) {
	limit = max(1, limit)
	d := dialect(ctx)
	// The ids are read before the transaction: its first statement must be a write.
	ids, err := stale(d, db.Table(deviceTable), cutoff).OrderBy("id").Limit(limit).Pluck[string](ctx, "id")
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	var removed int
	err = s.Atomically(ctx, func(ctx context.Context) error {
		removed = 0
		for _, table := range []string{refreshTable, accessTable} {
			q := exact(d, s.idIn(d, db.Table(table), "user_id", ids), "user_type", token.DeviceUserType)
			if _, err := q.Delete(ctx); err != nil {
				return err
			}
		}
		if _, err := s.idIn(d, db.Table(deviceUserTable), "device_id", ids).Delete(ctx); err != nil {
			return err
		}
		n, err := s.idIn(d, db.Table(deviceTable), "id", ids).Delete(ctx)
		removed = int(n)
		return err
	})
	return removed, err
}
