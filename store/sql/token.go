// Package sqlstore is the production token store over the framework's db
// package. It targets the tables of the PHP sp-jwt-auth migrations, so it runs
// on a database PHP created.
package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

const (
	accessTable  = "sp_jwt_access_tokens"
	refreshTable = "sp_jwt_refresh_tokens"
	// attempts is the retry budget of an outermost transaction for deadlocks and
	// lock timeouts (SQLite reports SQLITE_BUSY as a lock timeout).
	attempts = 12
	tsLayout = "2006-01-02 15:04:05"
)

// Store implements store.TokenStore. idType is SP_JWT_ID_TYPE: "integer"
// (default) or "uuid" (the user_id column type).
type Store struct{ idType string }

// New returns a store for the given user id column type.
func New(idType string) *Store {
	if idType != "uuid" {
		idType = "integer"
	}
	return &Store{idType: idType}
}

var _ store.TokenStore = (*Store)(nil)

type accessRow struct {
	ID          string     `db:"id"`
	UserType    string     `db:"user_type"`
	UserID      string     `db:"user_id"`
	SessionID   string     `db:"session_id"`
	DeviceID    *string    `db:"device_id"`
	DeviceName  *string    `db:"device_name"`
	SubjectType *string    `db:"subject_type"`
	SubjectID   *string    `db:"subject_id"`
	Scopes      string     `db:"scopes"`
	Claims      string     `db:"claims"`
	Issuer      string     `db:"issuer"`
	Audience    *string    `db:"audience"`
	KeyID       *string    `db:"key_id"`
	IPAddress   *string    `db:"ip_address"`
	UserAgent   *string    `db:"user_agent"`
	LastUsedAt  *time.Time `db:"last_used_at"`
	RevokedAt   *time.Time `db:"revoked_at"`
	ExpiresAt   time.Time  `db:"expires_at"`
	CreatedAt   *time.Time `db:"created_at"`
	UpdatedAt   *time.Time `db:"updated_at"`
}

type refreshRow struct {
	ID            string     `db:"id"`
	AccessTokenID string     `db:"access_token_id"`
	UserType      string     `db:"user_type"`
	UserID        string     `db:"user_id"`
	SessionID     string     `db:"session_id"`
	SecretHash    string     `db:"secret_hash"`
	HashKeyID     *string    `db:"hash_key_id"`
	Scopes        string     `db:"scopes"`
	Claims        string     `db:"claims"`
	ReplacedByID  *string    `db:"replaced_by_id"`
	RevokedAt     *time.Time `db:"revoked_at"`
	ExpiresAt     time.Time  `db:"expires_at"`
	CreatedAt     *time.Time `db:"created_at"`
	UpdatedAt     *time.Time `db:"updated_at"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func utc(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	t := p.UTC()
	return &t
}

func decodeScopes(raw string) []string {
	out := []string{}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// decodeClaims accepts {} and PHP's [] for an empty claim set.
func decodeClaims(raw string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return map[string]any{}
	}
	return m
}

func (r accessRow) record() *store.AccessRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.AccessRecord{
		ID: r.ID, UserType: r.UserType, UserID: r.UserID, SessionID: r.SessionID,
		DeviceID: str(r.DeviceID), DeviceName: str(r.DeviceName), SubjectType: str(r.SubjectType), SubjectID: str(r.SubjectID),
		Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims), Issuer: r.Issuer, Audience: str(r.Audience),
		KeyID: str(r.KeyID), IPAddress: str(r.IPAddress), UserAgent: str(r.UserAgent),
		LastUsedAt: utc(r.LastUsedAt), RevokedAt: utc(r.RevokedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

func (r refreshRow) record() *store.RefreshRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.RefreshRecord{
		ID: r.ID, AccessTokenID: r.AccessTokenID, UserType: r.UserType, UserID: r.UserID, SessionID: r.SessionID,
		SecretHash: r.SecretHash, HashKeyID: str(r.HashKeyID), Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims),
		ReplacedByID: str(r.ReplacedByID), RevokedAt: utc(r.RevokedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

func dialect(ctx context.Context) db.Dialect { return db.From(ctx).Dialect() }

func mysqlLike(d db.Dialect) bool { return d == db.MySQL || d == db.MariaDB }

// bind helpers: PostgreSQL columns are natively typed, so values are cast;
// elsewhere the plain Go value binds.

func uuidv(d db.Dialect, v string) any {
	if d == db.Postgres {
		return db.Raw("CAST(? AS uuid)", v)
	}
	return v
}

func nullUUID(d db.Dialect, v string) any {
	if v == "" {
		return nil
	}
	return uuidv(d, v)
}

func tsv(d db.Dialect, t time.Time) any {
	s := t.UTC().Format(tsLayout) // like PHP: UTC, whole seconds
	if d == db.Postgres {
		return db.Raw("CAST(? AS timestamp)", s)
	}
	return s
}

func jsonv(d db.Dialect, v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if d == db.Postgres {
		return db.Raw("CAST(? AS json)", string(b)), nil
	}
	return string(b), nil
}

func nz(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Store) userIDv(d db.Dialect, id string) any {
	if d != db.Postgres {
		return id
	}
	if s.idType == "uuid" {
		return db.Raw("CAST(? AS uuid)", id)
	}
	return db.Raw("CAST(? AS bigint)", id)
}

// where helpers

func whereUUID(d db.Dialect, q *db.Query, col, v string) *db.Query {
	if d == db.Postgres {
		return q.WhereRaw(col+" = CAST(? AS uuid)", v)
	}
	return q.WhereEq(col, v)
}

// whereSubject matches user_type and user_id exactly: BINARY on MySQL/MariaDB so
// case-insensitive collations never merge "Acme" and "acme".
func (s *Store) whereSubject(d db.Dialect, q *db.Query, userType, userID string) *db.Query {
	switch {
	case mysqlLike(d):
		return q.WhereRaw("user_type = BINARY ? AND user_id = BINARY ?", userType, userID)
	case d == db.Postgres:
		return q.WhereEq("user_type", userType).WhereRaw("user_id = ?", s.userIDv(d, userID))
	}
	return q.WhereEq("user_type", userType).WhereEq("user_id", userID)
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// Atomically opens the outermost transaction (BEGIN IMMEDIATE on SQLite) with a
// retry budget for deadlocks and lock timeouts. fn may run more than once.
func (s *Store) Atomically(ctx context.Context, fn func(ctx context.Context) error) error {
	return db.TransactionWithAttempts(ctx, attempts, fn)
}

// InsertAccess inserts a row.
func (s *Store) InsertAccess(ctx context.Context, r store.AccessRecord) error {
	d := dialect(ctx)
	scopes, err := jsonv(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := jsonv(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	now := tsv(d, r.CreatedAt)
	return db.Table(accessTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID), "session_id": uuidv(d, r.SessionID),
		"device_id": nz(r.DeviceID), "device_name": nz(r.DeviceName), "subject_type": nz(r.SubjectType), "subject_id": nz(r.SubjectID),
		"scopes": scopes, "claims": claims, "issuer": r.Issuer, "audience": nz(r.Audience), "key_id": nz(r.KeyID),
		"ip_address": nz(r.IPAddress), "user_agent": nz(r.UserAgent), "expires_at": tsv(d, r.ExpiresAt),
		"created_at": now, "updated_at": now,
	})
}

func nonNilScopes(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilClaims(c map[string]any) map[string]any {
	if c == nil {
		return map[string]any{}
	}
	return c
}

// InsertRefresh inserts a row.
func (s *Store) InsertRefresh(ctx context.Context, r store.RefreshRecord) error {
	d := dialect(ctx)
	scopes, err := jsonv(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := jsonv(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	now := tsv(d, r.CreatedAt)
	return db.Table(refreshTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "access_token_id": uuidv(d, r.AccessTokenID), "user_type": r.UserType,
		"user_id": s.userIDv(d, r.UserID), "session_id": uuidv(d, r.SessionID), "secret_hash": r.SecretHash,
		"hash_key_id": nz(r.HashKeyID), "scopes": scopes, "claims": claims, "replaced_by_id": nullUUID(d, r.ReplacedByID),
		"expires_at": tsv(d, r.ExpiresAt), "created_at": now, "updated_at": now,
	})
}

// FindRefresh looks a row up by id; lock adds FOR UPDATE on PostgreSQL and MySQL.
func (s *Store) FindRefresh(ctx context.Context, id string, lock bool) (*store.RefreshRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	d := dialect(ctx)
	q := whereUUID(d, db.Table(refreshTable), "id", id)
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[refreshRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// FindAccess looks a row up by id.
func (s *Store) FindAccess(ctx context.Context, id string) (*store.AccessRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(accessTable), "id", id).Get[accessRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

func revoked(d db.Dialect, at time.Time) db.Values {
	return db.Values{"revoked_at": tsv(d, at), "updated_at": tsv(d, at)}
}

// ClaimRefresh is a conditional UPDATE ... WHERE revoked_at IS NULL: exactly one
// concurrent caller sees one affected row.
func (s *Store) ClaimRefresh(ctx context.Context, id string, at time.Time) (bool, error) {
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(refreshTable), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n == 1, err
}

// LinkReplacement sets replaced_by_id.
func (s *Store) LinkReplacement(ctx context.Context, oldID, newID string) error {
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(refreshTable), "id", oldID).Update(ctx, db.Values{"replaced_by_id": uuidv(d, newID)})
	return err
}

// RevokeAccess revokes a live access row.
func (s *Store) RevokeAccess(ctx context.Context, id string, at time.Time) error {
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(accessTable), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

// lockLive locks the live refresh rows a revoke will touch, in id order, so an
// in-flight rotation commits first and the following UPDATE (a new statement)
// sees the successor it inserted. A no-op on SQLite, where BEGIN IMMEDIATE
// already serializes.
func lockLive(ctx context.Context, q *db.Query) error {
	_, err := q.WhereNull("revoked_at").OrderBy("id").LockForUpdate().Pluck[string](ctx, "id")
	return err
}

// RevokeByAccessToken revokes the access row and the refresh rows issued with it.
func (s *Store) RevokeByAccessToken(ctx context.Context, accessID string, at time.Time) error {
	if !isUUID(accessID) {
		return nil
	}
	d := dialect(ctx)
	if err := lockLive(ctx, whereUUID(d, db.Table(refreshTable), "access_token_id", accessID)); err != nil {
		return err
	}
	if _, err := whereUUID(d, db.Table(accessTable), "id", accessID).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
		return err
	}
	_, err := whereUUID(d, db.Table(refreshTable), "access_token_id", accessID).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

// RevokeSession locks, then revokes, the session's live rows.
func (s *Store) RevokeSession(ctx context.Context, sessionID string, at time.Time) error {
	if !isUUID(sessionID) {
		return nil
	}
	d := dialect(ctx)
	sess := func(t string) *db.Query { return whereUUID(d, db.Table(t), "session_id", sessionID) }
	if err := lockLive(ctx, sess(refreshTable)); err != nil {
		return err
	}
	if _, err := sess(accessTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
		return err
	}
	_, err := sess(refreshTable).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

// RevokeSubject locks, then revokes, every live row of a subject.
func (s *Store) RevokeSubject(ctx context.Context, userType, userID, exceptSession string, at time.Time) error {
	d := dialect(ctx)
	subj := func(t string) *db.Query {
		q := s.whereSubject(d, db.Table(t), userType, userID)
		if exceptSession != "" && isUUID(exceptSession) {
			if d == db.Postgres {
				q = q.WhereRaw("session_id <> CAST(? AS uuid)", exceptSession)
			} else {
				q = q.Where("session_id", "!=", exceptSession)
			}
		}
		return q
	}
	if err := lockLive(ctx, subj(refreshTable)); err != nil {
		return err
	}
	if _, err := subj(accessTable).WhereNull("revoked_at").Update(ctx, revoked(d, at)); err != nil {
		return err
	}
	_, err := subj(refreshTable).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

// TouchAccess sets last_used_at.
func (s *Store) TouchAccess(ctx context.Context, id string, at time.Time) error {
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(accessTable), "id", id).Update(ctx, db.Values{"last_used_at": tsv(d, at)})
	return err
}

// CountLive counts a subject's live rows.
func (s *Store) CountLive(ctx context.Context, userType, userID string) (store.Counts, error) {
	d := dialect(ctx)
	a, err := s.whereSubject(d, db.Table(accessTable), userType, userID).WhereNull("revoked_at").Count(ctx)
	if err != nil {
		return store.Counts{}, err
	}
	r, err := s.whereSubject(d, db.Table(refreshTable), userType, userID).WhereNull("revoked_at").Count(ctx)
	return store.Counts{Access: a, Refresh: r}, err
}
