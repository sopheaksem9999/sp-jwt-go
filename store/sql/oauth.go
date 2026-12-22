package sqlstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.OAuthStore = (*Store)(nil)

const (
	oauthClients = "sp_oauth_clients"
	oauthCodes   = "sp_oauth_auth_codes"
	oauthAccess  = "sp_oauth_access_tokens"
	oauthRefresh = "sp_oauth_refresh_tokens"
	oauthDevice  = "sp_oauth_device_codes"
)

type oauthClientRow struct {
	ID                     string     `db:"id"`
	OwnerType              *string    `db:"owner_type"`
	OwnerID                *string    `db:"owner_id"`
	Name                   string     `db:"name"`
	Confidential           bool       `db:"confidential"`
	FirstParty             bool       `db:"first_party"`
	RedirectURIs           string     `db:"redirect_uris"`
	AllowedGrants          string     `db:"allowed_grants"`
	AllowedScopes          string     `db:"allowed_scopes"`
	ExchangeSubjectClients *string    `db:"exchange_subject_clients"`
	SecretHash             *string    `db:"secret_hash"`
	HashKeyID              *string    `db:"hash_key_id"`
	SecretPreview          *string    `db:"secret_preview"`
	RevokedAt              *time.Time `db:"revoked_at"`
	CreatedAt              *time.Time `db:"created_at"`
}

func (r oauthClientRow) record() *store.OAuthClientRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	exch := []string{}
	if r.ExchangeSubjectClients != nil {
		exch = decodeScopes(*r.ExchangeSubjectClients) // NULL, [] and a list all mean "a list"
	}
	return &store.OAuthClientRecord{
		ID: r.ID, OwnerType: str(r.OwnerType), OwnerID: str(r.OwnerID), Name: r.Name, Confidential: r.Confidential, FirstParty: r.FirstParty,
		RedirectURIs: decodeScopes(r.RedirectURIs), AllowedGrants: decodeScopes(r.AllowedGrants), AllowedScopes: decodeScopes(r.AllowedScopes),
		ExchangeSubjectClients: exch, SecretHash: str(r.SecretHash), HashKeyID: str(r.HashKeyID), SecretPreview: str(r.SecretPreview),
		RevokedAt: utc(r.RevokedAt), CreatedAt: created,
	}
}

type oauthCodeRow struct {
	ID                  string     `db:"id"`
	ClientID            string     `db:"client_id"`
	UserType            string     `db:"user_type"`
	UserID              string     `db:"user_id"`
	CodeHash            string     `db:"code_hash"`
	HashKeyID           *string    `db:"hash_key_id"`
	RedirectURI         string     `db:"redirect_uri"`
	Scopes              string     `db:"scopes"`
	Claims              string     `db:"claims"`
	CodeChallenge       *string    `db:"code_challenge"`
	CodeChallengeMethod *string    `db:"code_challenge_method"`
	RevokedAt           *time.Time `db:"revoked_at"`
	ExpiresAt           time.Time  `db:"expires_at"`
	CreatedAt           *time.Time `db:"created_at"`
	Resource            *string    `db:"resource"`
}

func (r oauthCodeRow) record() *store.OAuthAuthCodeRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.OAuthAuthCodeRecord{
		ID: r.ID, ClientID: r.ClientID, UserType: r.UserType, UserID: r.UserID, CodeHash: r.CodeHash, HashKeyID: str(r.HashKeyID),
		RedirectURI: r.RedirectURI, Resource: str(r.Resource), Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims), CodeChallenge: str(r.CodeChallenge),
		CodeChallengeMethod: str(r.CodeChallengeMethod), RevokedAt: utc(r.RevokedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

type oauthAccessRow struct {
	ID         string     `db:"id"`
	ClientID   string     `db:"client_id"`
	UserType   *string    `db:"user_type"`
	UserID     *string    `db:"user_id"`
	GrantType  string     `db:"grant_type"`
	PublicID   string     `db:"public_id"`
	SecretHash string     `db:"secret_hash"`
	HashKeyID  *string    `db:"hash_key_id"`
	Scopes     string     `db:"scopes"`
	Claims     string     `db:"claims"`
	LastUsedAt *time.Time `db:"last_used_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
	ExpiresAt  time.Time  `db:"expires_at"`
	CreatedAt  *time.Time `db:"created_at"`
	Resource   *string    `db:"resource"`
}

func (r oauthAccessRow) record() *store.OAuthAccessRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.OAuthAccessRecord{
		ID: r.ID, ClientID: r.ClientID, UserType: str(r.UserType), UserID: str(r.UserID), GrantType: r.GrantType, PublicID: r.PublicID,
		SecretHash: r.SecretHash, HashKeyID: str(r.HashKeyID), Resource: str(r.Resource), Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims),
		LastUsedAt: utc(r.LastUsedAt), RevokedAt: utc(r.RevokedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

type oauthRefreshRow struct {
	ID            string     `db:"id"`
	AccessTokenID string     `db:"access_token_id"`
	ClientID      string     `db:"client_id"`
	UserType      *string    `db:"user_type"`
	UserID        *string    `db:"user_id"`
	PublicID      string     `db:"public_id"`
	SecretHash    string     `db:"secret_hash"`
	HashKeyID     *string    `db:"hash_key_id"`
	Scopes        string     `db:"scopes"`
	Claims        string     `db:"claims"`
	RevokedAt     *time.Time `db:"revoked_at"`
	ExpiresAt     time.Time  `db:"expires_at"`
	CreatedAt     *time.Time `db:"created_at"`
	Resource      *string    `db:"resource"`
}

func (r oauthRefreshRow) record() *store.OAuthRefreshRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.OAuthRefreshRecord{
		ID: r.ID, AccessTokenID: r.AccessTokenID, ClientID: r.ClientID, UserType: str(r.UserType), UserID: str(r.UserID), PublicID: r.PublicID,
		SecretHash: r.SecretHash, HashKeyID: str(r.HashKeyID), Resource: str(r.Resource), Scopes: decodeScopes(r.Scopes), Claims: decodeClaims(r.Claims),
		RevokedAt: utc(r.RevokedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

type oauthDeviceRow struct {
	ID               string     `db:"id"`
	ClientID         string     `db:"client_id"`
	DevicePublicID   string     `db:"device_public_id"`
	DeviceSecretHash string     `db:"device_secret_hash"`
	UserCodeHash     string     `db:"user_code_hash"`
	HashKeyID        *string    `db:"hash_key_id"`
	Scopes           string     `db:"scopes"`
	Status           string     `db:"status"`
	UserType         *string    `db:"user_type"`
	UserID           *string    `db:"user_id"`
	IntervalSeconds  int        `db:"interval_seconds"`
	LastPolledAt     *time.Time `db:"last_polled_at"`
	ConsumedAt       *time.Time `db:"consumed_at"`
	ExpiresAt        time.Time  `db:"expires_at"`
	CreatedAt        *time.Time `db:"created_at"`
}

func (r oauthDeviceRow) record() *store.OAuthDeviceCodeRecord {
	created := time.Time{}
	if r.CreatedAt != nil {
		created = r.CreatedAt.UTC()
	}
	return &store.OAuthDeviceCodeRecord{
		ID: r.ID, ClientID: r.ClientID, DevicePublicID: r.DevicePublicID, DeviceSecretHash: r.DeviceSecretHash, UserCodeHash: r.UserCodeHash,
		HashKeyID: str(r.HashKeyID), Scopes: decodeScopes(r.Scopes), Status: r.Status, UserType: str(r.UserType), UserID: str(r.UserID),
		IntervalSeconds: r.IntervalSeconds, LastPolledAt: utc(r.LastPolledAt), ConsumedAt: utc(r.ConsumedAt), ExpiresAt: r.ExpiresAt.UTC(), CreatedAt: created,
	}
}

// userOrNil is the typed user_id bind, NULL for a token without a user.
func (s *Store) userOrNil(d db.Dialect, id string) any {
	if id == "" {
		return nil
	}
	return s.userIDv(d, id)
}

// uuidIn matches a uuid column against ids in chunks (typed binds on PostgreSQL); ids must be uuids.
func uuidIn(d db.Dialect, q *db.Query, col string, ids []string) *db.Query {
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i], args[i] = "?", id
		if d == db.Postgres {
			marks[i] = "CAST(? AS uuid)"
		}
	}
	return q.WhereRaw(col+" IN ("+strings.Join(marks, ", ")+")", args...)
}

func oauthJSON(d db.Dialect, v any) (any, error) { return jsonv(d, v) }

// InsertOAuthClient implements store.OAuthStore.
func (s *Store) InsertOAuthClient(ctx context.Context, r store.OAuthClientRecord) error {
	d := dialect(ctx)
	redirect, err := oauthJSON(d, nonNilScopes(r.RedirectURIs))
	if err != nil {
		return err
	}
	grants, err := oauthJSON(d, nonNilScopes(r.AllowedGrants))
	if err != nil {
		return err
	}
	scopes, err := oauthJSON(d, nonNilScopes(r.AllowedScopes))
	if err != nil {
		return err
	}
	exch, err := oauthJSON(d, nonNilScopes(r.ExchangeSubjectClients))
	if err != nil {
		return err
	}
	return db.Table(oauthClients).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "owner_type": nz(r.OwnerType), "owner_id": nz(r.OwnerID), "name": r.Name,
		"confidential": r.Confidential, "first_party": r.FirstParty, "redirect_uris": redirect, "allowed_grants": grants,
		"allowed_scopes": scopes, "exchange_subject_clients": exch, "secret_hash": nz(r.SecretHash), "hash_key_id": nz(r.HashKeyID),
		"secret_preview": nz(r.SecretPreview), "created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	})
}

// FindOAuthClient implements store.OAuthStore.
func (s *Store) FindOAuthClient(ctx context.Context, id string) (*store.OAuthClientRecord, error) {
	if !isUUID(id) {
		return nil, nil
	}
	d := dialect(ctx)
	q := whereUUID(d, db.Table(oauthClients), "id", id)
	if mysqlLike(d) {
		q = q.WhereRaw("id = BINARY ?", id)
	}
	rows, err := q.Get[oauthClientRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// SetOAuthClientSecret implements store.OAuthStore.
func (s *Store) SetOAuthClientSecret(ctx context.Context, id, secretHash, hashKeyID, preview string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(oauthClients), "id", id).Update(ctx, db.Values{
		"confidential": true, "secret_hash": secretHash, "hash_key_id": hashKeyID, "secret_preview": preview, "updated_at": tsv(d, at),
	})
	return n > 0, err
}

// RevokeOAuthClient implements store.OAuthStore.
func (s *Store) RevokeOAuthClient(ctx context.Context, id string, at time.Time) (bool, error) {
	if !isUUID(id) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(oauthClients), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n > 0, err
}

// InsertOAuthAuthCode implements store.OAuthStore.
func (s *Store) InsertOAuthAuthCode(ctx context.Context, r store.OAuthAuthCodeRecord) error {
	d := dialect(ctx)
	scopes, err := oauthJSON(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := oauthJSON(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	values := bind(db.Values{
		"id": uuidv(d, r.ID), "client_id": uuidv(d, r.ClientID), "user_type": r.UserType, "user_id": s.userIDv(d, r.UserID),
		"code_hash": r.CodeHash, "hash_key_id": nz(r.HashKeyID), "redirect_uri": r.RedirectURI, "scopes": scopes, "claims": claims,
		"code_challenge": nz(r.CodeChallenge), "code_challenge_method": nz(r.CodeChallengeMethod),
		"expires_at": tsv(d, r.ExpiresAt), "created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	}, r.Resource)
	return db.Table(oauthCodes).Insert(ctx, values)
}

// FindLiveOAuthAuthCode implements store.OAuthStore.
func (s *Store) FindLiveOAuthAuthCode(ctx context.Context, clientID string, hashes []string, now time.Time, lock bool) (*store.OAuthAuthCodeRecord, error) {
	if !isUUID(clientID) || len(hashes) == 0 {
		return nil, nil
	}
	d := dialect(ctx)
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(hashes)), ", ")
	args := make([]any, len(hashes))
	for i, h := range hashes {
		args[i] = h
	}
	q := whereUUID(d, db.Table(oauthCodes), "client_id", clientID).WhereNull("revoked_at").
		WhereRaw("expires_at > "+tsExpr(d), now.UTC().Format(tsLayout)).WhereRaw("code_hash IN ("+marks+")", args...)
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[oauthCodeRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// ClaimOAuthAuthCode implements store.OAuthStore.
func (s *Store) ClaimOAuthAuthCode(ctx context.Context, id string, at time.Time) (bool, error) {
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(oauthCodes), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n == 1, err
}

// InsertOAuthAccess implements store.OAuthStore.
func (s *Store) InsertOAuthAccess(ctx context.Context, r store.OAuthAccessRecord) error {
	d := dialect(ctx)
	scopes, err := oauthJSON(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := oauthJSON(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	values := bind(db.Values{
		"id": uuidv(d, r.ID), "client_id": uuidv(d, r.ClientID), "user_type": nz(r.UserType), "user_id": s.userOrNil(d, r.UserID),
		"grant_type": r.GrantType, "public_id": r.PublicID, "secret_hash": r.SecretHash, "hash_key_id": nz(r.HashKeyID),
		"scopes": scopes, "claims": claims, "expires_at": tsv(d, r.ExpiresAt), "created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	}, r.Resource)
	err = db.Table(oauthAccess).Insert(ctx, values)
	if db.IsUniqueViolation(err) {
		return store.ErrDuplicate
	}
	return err
}

// FindOAuthAccess implements store.OAuthStore.
func (s *Store) FindOAuthAccess(ctx context.Context, publicID string) (*store.OAuthAccessRecord, error) {
	rows, err := exact(dialect(ctx), db.Table(oauthAccess), "public_id", publicID).Get[oauthAccessRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// TouchOAuthAccess implements store.OAuthStore.
func (s *Store) TouchOAuthAccess(ctx context.Context, id string, at time.Time) error {
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(oauthAccess), "id", id).Update(ctx, db.Values{"last_used_at": tsv(d, at)})
	return err
}

// RevokeOAuthAccess implements store.OAuthStore.
func (s *Store) RevokeOAuthAccess(ctx context.Context, clientID, publicID string, at time.Time) (bool, error) {
	if !isUUID(clientID) {
		return false, nil
	}
	d := dialect(ctx)
	q := exact(d, whereUUID(d, db.Table(oauthAccess), "client_id", clientID), "public_id", publicID).WhereNull("revoked_at")
	n, err := q.Update(ctx, revoked(d, at))
	return n > 0, err
}

// RevokeOAuthAccessByID implements store.OAuthStore.
func (s *Store) RevokeOAuthAccessByID(ctx context.Context, id string, at time.Time) error {
	if !isUUID(id) {
		return nil
	}
	d := dialect(ctx)
	_, err := whereUUID(d, db.Table(oauthAccess), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return err
}

// InsertOAuthRefresh implements store.OAuthStore.
func (s *Store) InsertOAuthRefresh(ctx context.Context, r store.OAuthRefreshRecord) error {
	d := dialect(ctx)
	scopes, err := oauthJSON(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	claims, err := oauthJSON(d, nonNilClaims(r.Claims))
	if err != nil {
		return err
	}
	values := bind(db.Values{
		"id": uuidv(d, r.ID), "access_token_id": uuidv(d, r.AccessTokenID), "client_id": uuidv(d, r.ClientID), "user_type": nz(r.UserType),
		"user_id": s.userOrNil(d, r.UserID), "public_id": r.PublicID, "secret_hash": r.SecretHash, "hash_key_id": nz(r.HashKeyID),
		"scopes": scopes, "claims": claims, "expires_at": tsv(d, r.ExpiresAt), "created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	}, r.Resource)
	err = db.Table(oauthRefresh).Insert(ctx, values)
	if db.IsUniqueViolation(err) {
		return store.ErrDuplicate
	}
	return err
}

// FindOAuthRefresh implements store.OAuthStore.
func (s *Store) FindOAuthRefresh(ctx context.Context, publicID string, lock bool) (*store.OAuthRefreshRecord, error) {
	q := exact(dialect(ctx), db.Table(oauthRefresh), "public_id", publicID)
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[oauthRefreshRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// ClaimOAuthRefresh implements store.OAuthStore.
func (s *Store) ClaimOAuthRefresh(ctx context.Context, id string, at time.Time) (bool, error) {
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(oauthRefresh), "id", id).WhereNull("revoked_at").Update(ctx, revoked(d, at))
	return n == 1, err
}

type idClaims struct {
	ID     string `db:"id"`
	Claims string `db:"claims"`
}

// RevokeOAuthFamily implements store.OAuthStore. The family marker lives in the claims JSON (the
// PHP tables have no family column), so the live rows of the client and subject are read under
// a lock, in id order, and filtered here; revoking them is then one UPDATE per chunk.
func (s *Store) RevokeOAuthFamily(ctx context.Context, clientID, userType, userID, family string, at time.Time) (int, error) {
	if !isUUID(clientID) || userType == "" || !s.validDeviceID(userID) {
		return 0, nil
	}
	d := dialect(ctx)
	total := 0
	for _, table := range []string{oauthRefresh, oauthAccess} {
		q := s.whereSubject(d, whereUUID(d, db.Table(table), "client_id", clientID), userType, userID).WhereNull("revoked_at").OrderBy("id").LockForUpdate()
		rows, err := q.Get[idClaims](ctx)
		if err != nil {
			return total, err
		}
		var ids []string
		for _, r := range rows {
			if f, _ := decodeClaims(r.Claims)[store.FamilyClaim].(string); f == family {
				ids = append(ids, r.ID)
			}
		}
		for chunk := range slices.Chunk(ids, maxIDList) {
			n, err := uuidIn(d, db.Table(table), "id", chunk).WhereNull("revoked_at").Update(ctx, revoked(d, at))
			if err != nil {
				return total, err
			}
			total += int(n)
		}
	}
	return total, nil
}

// InsertOAuthDeviceCode implements store.OAuthStore.
func (s *Store) InsertOAuthDeviceCode(ctx context.Context, r store.OAuthDeviceCodeRecord) error {
	d := dialect(ctx)
	scopes, err := oauthJSON(d, nonNilScopes(r.Scopes))
	if err != nil {
		return err
	}
	err = db.Table(oauthDevice).Insert(ctx, db.Values{
		"id": uuidv(d, r.ID), "client_id": uuidv(d, r.ClientID), "device_public_id": r.DevicePublicID, "device_secret_hash": r.DeviceSecretHash,
		"user_code_hash": r.UserCodeHash, "hash_key_id": nz(r.HashKeyID), "scopes": scopes, "status": r.Status,
		"interval_seconds": r.IntervalSeconds, "expires_at": tsv(d, r.ExpiresAt), "created_at": tsv(d, r.CreatedAt), "updated_at": tsv(d, r.CreatedAt),
	})
	if db.IsUniqueViolation(err) {
		return store.ErrDuplicate
	}
	return err
}

// FindOAuthDeviceCode implements store.OAuthStore.
func (s *Store) FindOAuthDeviceCode(ctx context.Context, publicID string, lock bool) (*store.OAuthDeviceCodeRecord, error) {
	q := exact(dialect(ctx), db.Table(oauthDevice), "device_public_id", publicID)
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[oauthDeviceRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// FindPendingOAuthDeviceCode implements store.OAuthStore.
func (s *Store) FindPendingOAuthDeviceCode(ctx context.Context, userCodeHash string, now time.Time, lock bool) (*store.OAuthDeviceCodeRecord, error) {
	d := dialect(ctx)
	q := exact(d, db.Table(oauthDevice), "user_code_hash", userCodeHash).WhereEq("status", store.DeviceCodePending).WhereNull("consumed_at").
		WhereRaw("expires_at > "+tsExpr(d), now.UTC().Format(tsLayout))
	if lock {
		q = q.LockForUpdate()
	}
	rows, err := q.Get[oauthDeviceRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// PollOAuthDeviceCode implements store.OAuthStore.
func (s *Store) PollOAuthDeviceCode(ctx context.Context, id string, interval int, at time.Time) error {
	d := dialect(ctx)
	vals := db.Values{"last_polled_at": tsv(d, at), "updated_at": tsv(d, at)}
	if interval > 0 {
		vals["interval_seconds"] = interval
	}
	_, err := whereUUID(d, db.Table(oauthDevice), "id", id).Update(ctx, vals)
	return err
}

// DecideOAuthDeviceCode implements store.OAuthStore.
func (s *Store) DecideOAuthDeviceCode(ctx context.Context, id, status, userType, userID string, scopes []string, at time.Time) (bool, error) {
	d := dialect(ctx)
	vals := db.Values{"status": status, "updated_at": tsv(d, at)}
	if status == store.DeviceCodeApproved {
		js, err := oauthJSON(d, nonNilScopes(scopes))
		if err != nil {
			return false, err
		}
		vals["user_type"], vals["user_id"], vals["scopes"] = userType, s.userIDv(d, userID), js
	}
	n, err := whereUUID(d, db.Table(oauthDevice), "id", id).WhereEq("status", store.DeviceCodePending).WhereNull("consumed_at").Update(ctx, vals)
	return n == 1, err
}

// ConsumeOAuthDeviceCode implements store.OAuthStore.
func (s *Store) ConsumeOAuthDeviceCode(ctx context.Context, id string, at time.Time) (bool, error) {
	d := dialect(ctx)
	n, err := whereUUID(d, db.Table(oauthDevice), "id", id).WhereNull("consumed_at").Update(ctx, db.Values{"consumed_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n == 1, err
}

// CountLiveOAuth implements store.OAuthStore.
func (s *Store) CountLiveOAuth(ctx context.Context, clientID string, now time.Time) (store.OAuthCounts, error) {
	var n store.OAuthCounts
	if !isUUID(clientID) {
		return n, nil
	}
	d := dialect(ctx)
	live := func(t string) *db.Query {
		return whereUUID(d, db.Table(t), "client_id", clientID).WhereNull("revoked_at")
	}
	var err error
	if n.Access, err = live(oauthAccess).Count(ctx); err != nil {
		return n, err
	}
	if n.Refresh, err = live(oauthRefresh).Count(ctx); err != nil {
		return n, err
	}
	n.AuthCodes, err = live(oauthCodes).WhereRaw("expires_at > "+tsExpr(d), now.UTC().Format(tsLayout)).Count(ctx)
	return n, err
}

// bind adds the resource column only to a bound row: an application that has not run the
// migration keeps working while it uses no resource indicators.
func bind(values db.Values, resource string) db.Values {
	if resource != "" {
		values["resource"] = resource
	}
	return values
}
