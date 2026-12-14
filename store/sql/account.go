package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.AccountStore = (*Store)(nil)

const (
	verifyTable = "sp_jwt_email_verification_tokens"
	resetTable  = "sp_jwt_password_reset_tokens"
)

type verifyRow struct {
	ID          string     `db:"id"`
	UserType    string     `db:"user_type"`
	UserID      string     `db:"user_id"`
	EmailHash   string     `db:"email_hash"`
	EmailMasked string     `db:"email_masked"`
	TokenHash   string     `db:"token_hash"`
	HashKeyID   *string    `db:"hash_key_id"`
	Metadata    *string    `db:"metadata"`
	SentAt      *time.Time `db:"sent_at"`
	VerifiedAt  *time.Time `db:"verified_at"`
	ExpiresAt   time.Time  `db:"expires_at"`
	CreatedAt   *time.Time `db:"created_at"`
}

type resetRow struct {
	ID          string     `db:"id"`
	UserType    string     `db:"user_type"`
	UserID      string     `db:"user_id"`
	EmailHash   string     `db:"email_hash"`
	EmailMasked string     `db:"email_masked"`
	TokenHash   string     `db:"token_hash"`
	HashKeyID   *string    `db:"hash_key_id"`
	Attempts    int        `db:"attempts"`
	MaxAttempts int        `db:"max_attempts"`
	Metadata    *string    `db:"metadata"`
	SentAt      *time.Time `db:"sent_at"`
	UsedAt      *time.Time `db:"used_at"`
	ExpiresAt   time.Time  `db:"expires_at"`
	CreatedAt   *time.Time `db:"created_at"`
}

// decodeMetadata accepts NULL, {} and PHP's [] for an empty array.
func decodeMetadata(raw *string) map[string]any {
	if raw == nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(*raw), &m) != nil || len(m) == 0 {
		return nil
	}
	return m
}

// metadataV writes PHP's json_encode([]) = "[]" for an empty set.
func metadataV(d db.Dialect, m map[string]any) (any, error) {
	if len(m) == 0 {
		return jsonv(d, []any{})
	}
	return jsonv(d, m)
}

func (r verifyRow) record() *store.EmailVerificationRecord {
	return &store.EmailVerificationRecord{
		ID: r.ID, UserType: r.UserType, UserID: r.UserID, EmailHash: r.EmailHash, EmailMasked: r.EmailMasked, TokenHash: r.TokenHash,
		HashKeyID: str(r.HashKeyID), Metadata: decodeMetadata(r.Metadata), SentAt: utc(r.SentAt), VerifiedAt: utc(r.VerifiedAt),
		ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created(r.CreatedAt),
	}
}

func (r resetRow) record() *store.PasswordResetRecord {
	return &store.PasswordResetRecord{
		ID: r.ID, UserType: r.UserType, UserID: r.UserID, EmailHash: r.EmailHash, EmailMasked: r.EmailMasked, TokenHash: r.TokenHash,
		HashKeyID: str(r.HashKeyID), Attempts: r.Attempts, MaxAttempts: r.MaxAttempts, Metadata: decodeMetadata(r.Metadata),
		SentAt: utc(r.SentAt), UsedAt: utc(r.UsedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created(r.CreatedAt),
	}
}

// InsertEmailVerification implements store.AccountStore.
func (s *Store) InsertEmailVerification(ctx context.Context, r store.EmailVerificationRecord) error {
	d := dialect(ctx)
	meta, err := metadataV(d, r.Metadata)
	if err != nil {
		return err
	}
	now := tsNow(r.CreatedAt)
	return db.Table(verifyTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID), "email_hash": r.EmailHash,
		"email_masked": r.EmailMasked, "token_hash": r.TokenHash, "hash_key_id": nz(r.HashKeyID), "metadata": meta,
		"sent_at": tsPtr(d, r.SentAt), "verified_at": tsPtr(d, r.VerifiedAt), "expires_at": tsv(d, r.ExpiresAt),
		"created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
}

// FindEmailVerification implements store.AccountStore.
func (s *Store) FindEmailVerification(ctx context.Context, id string) (*store.EmailVerificationRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(verifyTable), "id", id).Get[verifyRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// VerifyEmailVerification implements store.AccountStore.
func (s *Store) VerifyEmailVerification(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(verifyTable), "id", id).WhereNull("verified_at").
		WhereRaw("expires_at > "+tsExpr(d), at.UTC().Format(tsLayout)).
		Update(ctx, db.Values{"verified_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// RevokeEmailVerifications implements store.AccountStore.
func (s *Store) RevokeEmailVerifications(ctx context.Context, userType, userID string, at time.Time) (int, error) {
	d := dialect(ctx)
	n, err := s.whereSubject(d, db.Table(verifyTable), userType, userID).WhereNull("verified_at").
		Update(ctx, db.Values{"verified_at": tsv(d, at), "updated_at": tsv(d, at)})
	return int(n), err
}

// InsertPasswordReset implements store.AccountStore.
func (s *Store) InsertPasswordReset(ctx context.Context, r store.PasswordResetRecord) error {
	d := dialect(ctx)
	meta, err := metadataV(d, r.Metadata)
	if err != nil {
		return err
	}
	now := tsNow(r.CreatedAt)
	return db.Table(resetTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID), "email_hash": r.EmailHash,
		"email_masked": r.EmailMasked, "token_hash": r.TokenHash, "hash_key_id": nz(r.HashKeyID), "attempts": r.Attempts,
		"max_attempts": r.MaxAttempts, "metadata": meta, "sent_at": tsPtr(d, r.SentAt), "used_at": tsPtr(d, r.UsedAt),
		"expires_at": tsv(d, r.ExpiresAt), "created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
}

// FindPasswordReset implements store.AccountStore.
func (s *Store) FindPasswordReset(ctx context.Context, id string) (*store.PasswordResetRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(resetTable), "id", id).Get[resetRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// ReservePasswordResetAttempt implements store.AccountStore: one conditional UPDATE, then
// the row it produced (read inside the caller's transaction, on a row it holds).
func (s *Store) ReservePasswordResetAttempt(ctx context.Context, id string, at time.Time) (*store.PasswordResetRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(resetTable), "id", id).WhereNull("used_at").
		WhereRaw("expires_at > "+tsExpr(d), at.UTC().Format(tsLayout)).WhereRaw("attempts < max_attempts").
		Update(ctx, db.Values{"attempts": db.Raw("attempts + 1"), "updated_at": tsv(d, at)})
	if err != nil || n != 1 {
		return nil, err
	}
	return s.FindPasswordReset(ctx, id)
}

// ReleasePasswordResetAttempt implements store.AccountStore.
func (s *Store) ReleasePasswordResetAttempt(ctx context.Context, id string) error {
	if !isUUID(id) {
		return nil
	}
	_, err := whereUUID(dialect(ctx), db.Table(resetTable), "id", id).WhereRaw("attempts > 0").
		Update(ctx, db.Values{"attempts": db.Raw("attempts - 1")})
	return err
}

// ConsumePasswordReset implements store.AccountStore.
func (s *Store) ConsumePasswordReset(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(resetTable), "id", id).WhereNull("used_at").
		Update(ctx, db.Values{"used_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// RevokePasswordResets implements store.AccountStore.
func (s *Store) RevokePasswordResets(ctx context.Context, userType, userID string, at time.Time) (int, error) {
	d := dialect(ctx)
	n, err := s.whereSubject(d, db.Table(resetTable), userType, userID).WhereNull("used_at").
		Update(ctx, db.Values{"used_at": tsv(d, at), "updated_at": tsv(d, at)})
	return int(n), err
}
