package sqlstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.ExternalIdentityStore = (*Store)(nil)

const externalTable = "sp_jwt_external_identities"

type externalRow struct {
	ID             string     `db:"id"`
	Provider       string     `db:"provider"`
	ProviderUserID string     `db:"provider_user_id"`
	UserType       *string    `db:"user_type"`
	UserID         *string    `db:"user_id"`
	Email          *string    `db:"email"`
	EmailVerified  bool       `db:"email_verified"`
	Name           *string    `db:"name"`
	Avatar         *string    `db:"avatar"`
	RawProfile     *string    `db:"raw_profile"`
	ProviderTokens *string    `db:"provider_tokens"`
	LastResolvedAt *time.Time `db:"last_resolved_at"`
	CreatedAt      *time.Time `db:"created_at"`
	UpdatedAt      *time.Time `db:"updated_at"`
}

func (r externalRow) record() *store.ExternalIdentityRecord {
	var profile map[string]any
	if r.RawProfile != nil {
		_ = json.Unmarshal([]byte(*r.RawProfile), &profile) // NULL, null and PHP's [] all mean empty
	}
	return &store.ExternalIdentityRecord{
		ID: r.ID, Provider: r.Provider, ProviderUserID: r.ProviderUserID, UserType: str(r.UserType), UserID: str(r.UserID),
		Email: str(r.Email), EmailVerified: r.EmailVerified, Name: str(r.Name), Avatar: str(r.Avatar), RawProfile: profile,
		ProviderTokens: str(r.ProviderTokens), LastResolvedAt: utc(r.LastResolvedAt), CreatedAt: created(r.CreatedAt), UpdatedAt: created(r.UpdatedAt),
	}
}

// whereIdentity matches both keys exactly (BINARY on MySQL/MariaDB, whose default collations ignore case).
func whereIdentity(d db.Dialect, provider, providerUserID string) *db.Query {
	return exact(d, exact(d, db.Table(externalTable), "provider", provider), "provider_user_id", providerUserID)
}

// jsonText binds raw JSON text to a json column (PostgreSQL needs the cast).
func jsonText(d db.Dialect, text string) any {
	if text == "" {
		return nil
	}
	if d == db.Postgres {
		return db.Raw("CAST(? AS json)", text)
	}
	return text
}

// SaveExternalIdentity implements store.ExternalIdentityStore. A plain read outside any transaction
// decides the path: an existing identity is updated, a new one is inserted, and either transaction
// starts with its write (MariaDB snapshot isolation). Updating a row that is not there first would
// take an InnoDB gap lock and deadlock concurrent first stores. A concurrent first insert of the same
// identity loses on the unique index and retries as an update.
func (s *Store) SaveExternalIdentity(ctx context.Context, r store.ExternalIdentityRecord, link bool) (store.ExternalIdentityRecord, error) {
	var out *store.ExternalIdentityRecord
	for range 5 {
		existing, err := s.FindExternalIdentity(ctx, r.Provider, r.ProviderUserID)
		if err != nil {
			return store.ExternalIdentityRecord{}, errors.New("sp-jwt: the external identity was not saved")
		}
		err = s.Atomically(ctx, func(ctx context.Context) error {
			out = nil
			if err := s.saveExternal(ctx, r, link, existing != nil); err != nil {
				return err
			}
			saved, err := s.FindExternalIdentity(ctx, r.Provider, r.ProviderUserID)
			out = saved
			return err
		})
		if errors.Is(err, store.ErrDuplicate) {
			continue
		}
		if err != nil || out == nil {
			return store.ExternalIdentityRecord{}, errors.Join(err, errors.New("sp-jwt: the external identity was not saved"))
		}
		return *out, nil
	}
	return store.ExternalIdentityRecord{}, store.ErrDuplicate
}

func (s *Store) saveExternal(ctx context.Context, r store.ExternalIdentityRecord, link, exists bool) error {
	d := dialect(ctx)
	profile := r.RawProfile
	if profile == nil {
		profile = map[string]any{}
	}
	raw := "[]" // PHP stores an empty array as []
	if len(profile) > 0 {
		b, err := json.Marshal(profile)
		if err != nil {
			return err
		}
		raw = string(b)
	}
	now := tsNow(r.UpdatedAt)
	vals := db.Values{
		"email": nz(r.Email), "email_verified": r.EmailVerified, "name": nz(r.Name), "avatar": nz(r.Avatar),
		"raw_profile": jsonText(d, raw), "provider_tokens": jsonText(d, r.ProviderTokens),
		"last_resolved_at": tsPtr(d, r.LastResolvedAt), "updated_at": tsv(d, now),
	}
	linkVals := db.Values{"user_type": nz(r.UserType), "user_id": nil}
	if r.UserID != "" {
		linkVals["user_id"] = s.userIDv(d, r.UserID)
	}
	update := db.Values{}
	for k, v := range vals {
		update[k] = v
	}
	if link {
		for k, v := range linkVals {
			update[k] = v
		}
	}
	if exists {
		n, err := whereIdentity(d, r.Provider, r.ProviderUserID).Update(ctx, update)
		if err != nil || n > 0 {
			return err
		}
		return store.ErrDuplicate // deleted meanwhile: run again, now as an insert
	}
	insert := db.Values{
		"id": uuidv(d, r.ID), "provider": r.Provider, "provider_user_id": r.ProviderUserID, "created_at": tsv(d, tsNow(r.CreatedAt)),
		"user_type": nil, "user_id": nil,
	}
	for k, v := range vals {
		insert[k] = v
	}
	if link {
		for k, v := range linkVals {
			insert[k] = v
		}
	}
	err := db.Table(externalTable).Insert(ctx, insert)
	if db.IsUniqueViolation(err) {
		return store.ErrDuplicate
	}
	return err
}

// FindExternalIdentity implements store.ExternalIdentityStore.
func (s *Store) FindExternalIdentity(ctx context.Context, provider, providerUserID string) (*store.ExternalIdentityRecord, error) {
	rows, err := whereIdentity(dialect(ctx), provider, providerUserID).Get[externalRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// UnlinkExternalIdentity implements store.ExternalIdentityStore.
func (s *Store) UnlinkExternalIdentity(ctx context.Context, provider, providerUserID string) error {
	d := dialect(ctx)
	_, err := whereIdentity(d, provider, providerUserID).Update(ctx, db.Values{
		"user_type": nil, "user_id": nil, "updated_at": tsv(d, date.Now(ctx).UTC()),
	})
	return err
}
