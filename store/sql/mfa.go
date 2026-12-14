package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.MFAStore = (*Store)(nil)

const (
	challengeTable = "sp_jwt_mfa_challenges"
	otpTable       = "sp_jwt_mfa_otp_codes"
	factorTable    = "sp_jwt_totp_factors"
	recoveryTable  = "sp_jwt_totp_recovery_codes"
)

type challengeRow struct {
	ID          string     `db:"id"`
	UserType    string     `db:"user_type"`
	UserID      string     `db:"user_id"`
	SessionID   string     `db:"session_id"`
	Context     string     `db:"context"`
	Methods     string     `db:"methods"`
	CompletedAt *time.Time `db:"completed_at"`
	ExpiresAt   time.Time  `db:"expires_at"`
	CreatedAt   *time.Time `db:"created_at"`
}

type otpRow struct {
	ID                string     `db:"id"`
	ChallengeID       string     `db:"challenge_id"`
	Channel           string     `db:"channel"`
	DestinationHash   string     `db:"destination_hash"`
	DestinationMasked string     `db:"destination_masked"`
	CodeHash          string     `db:"code_hash"`
	HashKeyID         *string    `db:"hash_key_id"`
	Attempts          int        `db:"attempts"`
	MaxAttempts       int        `db:"max_attempts"`
	ResendCount       int        `db:"resend_count"`
	LastSentAt        *time.Time `db:"last_sent_at"`
	VerifiedAt        *time.Time `db:"verified_at"`
	ExpiresAt         time.Time  `db:"expires_at"`
	CreatedAt         *time.Time `db:"created_at"`
}

type factorRow struct {
	ID              string     `db:"id"`
	UserType        string     `db:"user_type"`
	UserID          string     `db:"user_id"`
	SecretEncrypted string     `db:"secret_encrypted"`
	ConfirmedAt     *time.Time `db:"confirmed_at"`
	LastUsedStep    *int64     `db:"last_used_step"`
	FailedAttempts  int        `db:"failed_attempts"`
	LockedUntil     *time.Time `db:"locked_until"`
	CreatedAt       *time.Time `db:"created_at"`
}

type recoveryRow struct {
	ID        string     `db:"id"`
	FactorID  string     `db:"factor_id"`
	CodeHash  string     `db:"code_hash"`
	HashKeyID *string    `db:"hash_key_id"`
	UsedAt    *time.Time `db:"used_at"`
	CreatedAt *time.Time `db:"created_at"`
}

func created(p *time.Time) time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.UTC()
}

func (r challengeRow) record() *store.ChallengeRecord {
	var methods []string
	_ = json.Unmarshal([]byte(r.Methods), &methods)
	return &store.ChallengeRecord{
		ID: r.ID, UserType: r.UserType, UserID: r.UserID, SessionID: r.SessionID, Context: []byte(r.Context),
		Methods: methods, CompletedAt: utc(r.CompletedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created(r.CreatedAt),
	}
}

func (r otpRow) record() *store.OTPRecord {
	return &store.OTPRecord{
		ID: r.ID, ChallengeID: r.ChallengeID, Channel: r.Channel, DestinationHash: r.DestinationHash,
		DestinationMasked: r.DestinationMasked, CodeHash: r.CodeHash, HashKeyID: str(r.HashKeyID),
		Attempts: r.Attempts, MaxAttempts: r.MaxAttempts, ResendCount: r.ResendCount,
		LastSentAt: utc(r.LastSentAt), VerifiedAt: utc(r.VerifiedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created(r.CreatedAt),
	}
}

func (r factorRow) record() *store.FactorRecord {
	return &store.FactorRecord{
		ID: r.ID, UserType: r.UserType, UserID: r.UserID, SecretEncrypted: r.SecretEncrypted,
		ConfirmedAt: utc(r.ConfirmedAt), LastUsedStep: r.LastUsedStep, FailedAttempts: r.FailedAttempts,
		LockedUntil: utc(r.LockedUntil), CreatedAt: created(r.CreatedAt),
	}
}

func (r recoveryRow) record() store.RecoveryCodeRecord {
	return store.RecoveryCodeRecord{
		ID: r.ID, FactorID: r.FactorID, CodeHash: r.CodeHash, HashKeyID: str(r.HashKeyID),
		UsedAt: utc(r.UsedAt), CreatedAt: created(r.CreatedAt),
	}
}

func tsPtr(d db.Dialect, t *time.Time) any {
	if t == nil {
		return nil
	}
	return tsv(d, *t)
}

func tsNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}

// InsertChallenge implements store.MFAStore.
func (s *Store) InsertChallenge(ctx context.Context, r store.ChallengeRecord) error {
	d := dialect(ctx)
	methods, err := jsonv(d, nonNilScopes(r.Methods))
	if err != nil {
		return err
	}
	var ctxJSON any = string(r.Context)
	if d == db.Postgres {
		ctxJSON = db.Raw("CAST(? AS json)", string(r.Context))
	}
	now := tsNow(r.CreatedAt)
	return db.Table(challengeTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID),
		"session_id": uuidv(d, r.SessionID), "context": ctxJSON, "methods": methods,
		"completed_at": tsPtr(d, r.CompletedAt), "expires_at": tsv(d, r.ExpiresAt),
		"created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
}

// FindChallenge implements store.MFAStore.
func (s *Store) FindChallenge(ctx context.Context, id string) (*store.ChallengeRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(challengeTable), "id", id).Get[challengeRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// CompleteChallenge implements store.MFAStore.
func (s *Store) CompleteChallenge(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(challengeTable), "id", id).WhereNull("completed_at").
		WhereRaw("expires_at > "+tsExpr(d), at.UTC().Format(tsLayout)).
		Update(ctx, db.Values{"completed_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// ExpireChallenge implements store.MFAStore.
func (s *Store) ExpireChallenge(ctx context.Context, id string, at time.Time) error {
	if !isUUID(id) {
		return nil
	}
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(challengeTable), "id", id).Update(ctx, db.Values{"expires_at": tsv(d, at), "updated_at": tsv(d, at)})
	return err
}

// InsertOTP implements store.MFAStore.
func (s *Store) InsertOTP(ctx context.Context, r store.OTPRecord) error {
	d := dialect(ctx)
	now := tsNow(r.CreatedAt)
	return db.Table(otpTable).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "challenge_id": uuidv(d, r.ChallengeID), "channel": r.Channel,
		"destination_hash": r.DestinationHash, "destination_masked": r.DestinationMasked,
		"code_hash": r.CodeHash, "hash_key_id": nz(r.HashKeyID), "attempts": r.Attempts,
		"max_attempts": r.MaxAttempts, "resend_count": r.ResendCount, "last_sent_at": tsPtr(d, r.LastSentAt),
		"verified_at": tsPtr(d, r.VerifiedAt), "expires_at": tsv(d, r.ExpiresAt),
		"created_at": tsv(d, now), "updated_at": tsv(d, now),
	})
}

// FindOTP implements store.MFAStore.
func (s *Store) FindOTP(ctx context.Context, id string) (*store.OTPRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(otpTable), "id", id).Get[otpRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// LatestOpenOTP implements store.MFAStore.
func (s *Store) LatestOpenOTP(ctx context.Context, challengeID string) (*store.OTPRecord, error) {
	if !isUUID(challengeID) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(otpTable), "challenge_id", challengeID).WhereNull("verified_at").
		OrderByDesc("created_at").OrderByDesc("last_sent_at").OrderBy("id").Limit(1).Get[otpRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// ReserveOTPAttempt implements store.MFAStore: one conditional UPDATE, then the
// counter it produced (read inside the caller's transaction, on a row it holds).
func (s *Store) ReserveOTPAttempt(ctx context.Context, id string, at time.Time) (int, bool, error) {
	if !isUUID(id) {
		return 0, false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(otpTable), "id", id).WhereNull("verified_at").
		WhereRaw("expires_at > "+tsExpr(d), at.UTC().Format(tsLayout)).WhereRaw("attempts < max_attempts").
		Update(ctx, db.Values{"attempts": db.Raw("attempts + 1"), "updated_at": tsv(d, at)})
	if err != nil || n != 1 {
		return 0, false, err
	}
	attempts, err := whereUUID(d, db.Table(otpTable), "id", id).Value[int](ctx, "attempts")
	return attempts, err == nil, err
}

// VerifyOTP implements store.MFAStore.
func (s *Store) VerifyOTP(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(otpTable), "id", id).WhereNull("verified_at").
		Update(ctx, db.Values{"verified_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// ExpireOTP implements store.MFAStore.
func (s *Store) ExpireOTP(ctx context.Context, id string, at time.Time) error {
	if !isUUID(id) {
		return nil
	}
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(otpTable), "id", id).Update(ctx, db.Values{"expires_at": tsv(d, at), "updated_at": tsv(d, at)})
	return err
}

// DeleteOTP implements store.MFAStore.
func (s *Store) DeleteOTP(ctx context.Context, id string) error {
	if !isUUID(id) {
		return nil
	}
	_, err := whereUUID(dialect(ctx), db.Table(otpTable), "id", id).Delete(ctx)
	return err
}

// FindFactor implements store.MFAStore.
func (s *Store) FindFactor(ctx context.Context, userType, userID string) (*store.FactorRecord, error) {
	d := dialect(ctx)
	rows, err := s.whereSubject(d, db.Table(factorTable), userType, userID).Limit(1).Get[factorRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// FindFactorByID implements store.MFAStore.
func (s *Store) FindFactorByID(ctx context.Context, id string) (*store.FactorRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(factorTable), "id", id).Get[factorRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

func (s *Store) deleteFactor(ctx context.Context, d db.Dialect, id string) error {
	// Explicit, not left to the foreign key: SQLite does not enforce it unless asked to.
	if _, err := whereUUID(d, db.Table(recoveryTable), "factor_id", id).Delete(ctx); err != nil {
		return err
	}
	_, err := whereUUID(d, db.Table(factorTable), "id", id).Delete(ctx)
	return err
}

// ReplaceUnconfirmedFactor implements store.MFAStore.
func (s *Store) ReplaceUnconfirmedFactor(ctx context.Context, r store.FactorRecord) error {
	return s.Atomically(ctx, func(ctx context.Context) error {
		d := dialect(ctx)
		old, err := s.whereSubject(d, db.Table(factorTable), r.UserType, r.UserID).WhereNull("confirmed_at").Pluck[string](ctx, "id")
		if err != nil {
			return err
		}
		for _, id := range old {
			if err := s.deleteFactor(ctx, d, id); err != nil {
				return err
			}
		}
		now := tsNow(r.CreatedAt)
		return db.Table(factorTable).Insert(ctx, db.Values{
			"id": uuidv(d, r.ID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID),
			"secret_encrypted": r.SecretEncrypted, "confirmed_at": tsPtr(d, r.ConfirmedAt),
			"last_used_step": r.LastUsedStep, "failed_attempts": r.FailedAttempts, "locked_until": tsPtr(d, r.LockedUntil),
			"created_at": tsv(d, now), "updated_at": tsv(d, now),
		})
	})
}

// DeleteFactor implements store.MFAStore.
func (s *Store) DeleteFactor(ctx context.Context, id string) error {
	if !isUUID(id) {
		return nil
	}
	return s.Atomically(ctx, func(ctx context.Context) error { return s.deleteFactor(ctx, dialect(ctx), id) })
}

// ReserveFactorAttempt implements store.MFAStore.
func (s *Store) ReserveFactorAttempt(ctx context.Context, id string, max int, at time.Time) (int, bool, error) {
	if !isUUID(id) {
		return 0, false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(factorTable), "id", id).
		WhereRaw("(locked_until IS NULL OR locked_until <= "+tsExpr(d)+")", at.UTC().Format(tsLayout)).
		WhereRaw("failed_attempts < ?", max).
		Update(ctx, db.Values{"failed_attempts": db.Raw("failed_attempts + 1"), "updated_at": tsv(d, at)})
	if err != nil || n != 1 {
		return 0, false, err
	}
	attempts, err := whereUUID(d, db.Table(factorTable), "id", id).Value[int](ctx, "failed_attempts")
	return attempts, err == nil, err
}

// AcceptFactorStep implements store.MFAStore.
func (s *Store) AcceptFactorStep(ctx context.Context, id string, step int64, confirm bool, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	v := db.Values{"last_used_step": step, "failed_attempts": 0, "locked_until": nil, "updated_at": tsv(d, at)}
	if confirm {
		v["confirmed_at"] = tsv(d, at)
	}
	n, err := whereUUID(d, db.Table(factorTable), "id", id).
		WhereRaw("(last_used_step IS NULL OR last_used_step < ?)", step).Update(ctx, v)
	return n == 1, err
}

// ResetFactorAttempts implements store.MFAStore.
func (s *Store) ResetFactorAttempts(ctx context.Context, id string) error {
	if !isUUID(id) {
		return nil
	}
	_, err := whereUUID(dialect(ctx), db.Table(factorTable), "id", id).Update(ctx, db.Values{"failed_attempts": 0, "locked_until": nil})
	return err
}

// LockFactor implements store.MFAStore: locked_until and the counter reset in one UPDATE.
func (s *Store) LockFactor(ctx context.Context, id string, until time.Time, max int, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(factorTable), "id", id).
		WhereRaw("failed_attempts >= ?", max).
		WhereRaw("(locked_until IS NULL OR locked_until <= "+tsExpr(d)+")", at.UTC().Format(tsLayout)).
		Update(ctx, db.Values{"locked_until": tsv(d, until), "failed_attempts": 0, "updated_at": tsv(d, at)})
	return n == 1, err
}

// UnusedRecoveryCodes implements store.MFAStore.
func (s *Store) UnusedRecoveryCodes(ctx context.Context, factorID string) ([]store.RecoveryCodeRecord, error) {
	if !isUUID(factorID) {
		return nil, nil
	}
	rows, err := whereUUID(dialect(ctx), db.Table(recoveryTable), "factor_id", factorID).WhereNull("used_at").OrderBy("id").Get[recoveryRow](ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.RecoveryCodeRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

// SpendRecoveryCode implements store.MFAStore.
func (s *Store) SpendRecoveryCode(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(recoveryTable), "id", id).WhereNull("used_at").
		Update(ctx, db.Values{"used_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// ReplaceRecoveryCodes implements store.MFAStore.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, factorID string, rows []store.RecoveryCodeRecord) error {
	return s.Atomically(ctx, func(ctx context.Context) error {
		d := dialect(ctx)
		if _, err := whereUUID(d, db.Table(recoveryTable), "factor_id", factorID).Delete(ctx); err != nil {
			return err
		}
		for _, r := range rows {
			now := tsNow(r.CreatedAt)
			if err := db.Table(recoveryTable).Insert(ctx, db.Values{
				"id": uuidv(d, r.ID), "factor_id": uuidv(d, factorID), "code_hash": r.CodeHash,
				"hash_key_id": nz(r.HashKeyID), "used_at": tsPtr(d, r.UsedAt),
				"created_at": tsv(d, now), "updated_at": tsv(d, now),
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
