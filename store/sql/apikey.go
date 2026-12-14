package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.APIKeyStore = (*Store)(nil)

const apiKeyTable = "sp_jwt_api_keys"

type apiKeyRow struct {
	ID            string     `db:"id"`
	OwnerType     string     `db:"owner_type"`
	OwnerID       string     `db:"owner_id"`
	CreatedByType *string    `db:"created_by_type"`
	CreatedByID   *string    `db:"created_by_id"`
	Name          string     `db:"name"`
	Prefix        string     `db:"prefix"`
	Environment   string     `db:"environment"`
	PublicID      string     `db:"public_id"`
	SecretHash    string     `db:"secret_hash"`
	HashKeyID     *string    `db:"hash_key_id"`
	KeyPreview    string     `db:"key_preview"`
	Scopes        string     `db:"scopes"`
	Claims        string     `db:"claims"`
	AllowedIPs    *string    `db:"allowed_ips"`
	LastUsedAt    *time.Time `db:"last_used_at"`
	RevokedAt     *time.Time `db:"revoked_at"`
	ExpiresAt     *time.Time `db:"expires_at"`
	CreatedAt     *time.Time `db:"created_at"`
}

// decodeAllowedIPs keeps NULL (any address) apart from [] (none); anything that does not
// decode as a list fails closed to none.
func decodeAllowedIPs(raw *string) []string {
	if raw == nil || *raw == "null" {
		return nil
	}
	var l []string
	if json.Unmarshal([]byte(*raw), &l) != nil || l == nil {
		return []string{}
	}
	return l
}

func (r apiKeyRow) record() store.APIKeyRecord {
	return store.APIKeyRecord{
		ID: r.ID, OwnerType: r.OwnerType, OwnerID: r.OwnerID, CreatedByType: str(r.CreatedByType), CreatedByID: str(r.CreatedByID),
		Name: r.Name, Prefix: r.Prefix, Environment: r.Environment, PublicID: r.PublicID, SecretHash: r.SecretHash,
		HashKeyID: str(r.HashKeyID), KeyPreview: r.KeyPreview, Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims),
		AllowedIPs: decodeAllowedIPs(r.AllowedIPs), LastUsedAt: utc(r.LastUsedAt), RevokedAt: utc(r.RevokedAt),
		ExpiresAt: utc(r.ExpiresAt), CreatedAt: created(r.CreatedAt),
	}
}

// whereOwner matches owner_type and owner_id exactly: BINARY on MySQL/MariaDB so a
// case-insensitive collation never merges two owners.
func whereOwner(d db.Dialect, q *db.Query, ownerType, ownerID string) *db.Query {
	if mysqlLike(d) {
		return q.WhereRaw("owner_type = BINARY ? AND owner_id = BINARY ?", ownerType, ownerID)
	}
	return q.WhereEq("owner_type", ownerType).WhereEq("owner_id", ownerID)
}

// InsertAPIKey implements store.APIKeyStore.
func (s *Store) InsertAPIKey(ctx context.Context, r store.APIKeyRecord) error {
	d := dialect(ctx)
	scopes, err := jsonv(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := jsonv(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	var ips any
	if r.AllowedIPs != nil {
		if ips, err = jsonv(d, r.AllowedIPs); err != nil {
			return err
		}
	}
	now := tsNow(r.CreatedAt)
	err = db.Table(apiKeyTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "owner_type": r.OwnerType, "owner_id": r.OwnerID, "created_by_type": nz(r.CreatedByType),
		"created_by_id": nz(r.CreatedByID), "name": r.Name, "prefix": r.Prefix, "environment": r.Environment, "public_id": r.PublicID,
		"secret_hash": r.SecretHash, "hash_key_id": nz(r.HashKeyID), "key_preview": r.KeyPreview, "scopes": scopes, "claims": claims,
		"allowed_ips": ips, "last_used_at": tsPtr(d, r.LastUsedAt), "revoked_at": tsPtr(d, r.RevokedAt), "expires_at": tsPtr(d, r.ExpiresAt),
		"created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
	if db.IsUniqueViolation(err) {
		return store.ErrDuplicate
	}
	return err
}

// FindAPIKey implements store.APIKeyStore.
func (s *Store) FindAPIKey(ctx context.Context, id string) (*store.APIKeyRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(apiKeyTable), "id", id).Get[apiKeyRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	r := rows[0].record()
	return &r, nil
}

// FindAPIKeyByPublicID implements store.APIKeyStore: exact (BINARY on MySQL/MariaDB).
func (s *Store) FindAPIKeyByPublicID(ctx context.Context, publicID string) (*store.APIKeyRecord, error) {
	q := db.Table(apiKeyTable)
	if mysqlLike(dialect(ctx)) {
		q = q.WhereRaw("public_id = BINARY ?", publicID)
	} else {
		q = q.WhereEq("public_id", publicID)
	}
	rows, err := q.Get[apiKeyRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	r := rows[0].record()
	return &r, nil
}

// ListAPIKeys implements store.APIKeyStore.
func (s *Store) ListAPIKeys(ctx context.Context, ownerType, ownerID string) ([]store.APIKeyRecord, error) {
	rows, err := whereOwner(dialect(ctx), db.Table(apiKeyTable), ownerType, ownerID).OrderByDesc("created_at").OrderByDesc("id").Get[apiKeyRow](ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.APIKeyRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

// RevokeAPIKey implements store.APIKeyStore.
func (s *Store) RevokeAPIKey(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(apiKeyTable), "id", id).WhereNull("revoked_at").
		Update(ctx, db.Values{"revoked_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// LiveAPIKeyIDs implements store.APIKeyStore.
func (s *Store) LiveAPIKeyIDs(ctx context.Context, ownerType, ownerID string) ([]string, error) {
	return whereOwner(dialect(ctx), db.Table(apiKeyTable), ownerType, ownerID).WhereNull("revoked_at").OrderBy("id").Pluck[string](ctx, "id")
}

// TouchAPIKey implements store.APIKeyStore.
func (s *Store) TouchAPIKey(ctx context.Context, id string, at time.Time) error {
	if !isUUID(id) {
		return nil
	}
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(apiKeyTable), "id", id).Update(ctx, db.Values{"last_used_at": tsv(d, at)})
	return err
}
