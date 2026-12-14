package sqlstore

import (
	"context"
	"errors"
	"time"

	"go.laravel.com/db"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var _ store.OAuthConsentStore = (*Store)(nil)

const oauthConsents = "sp_oauth_consents"

type consentRow struct {
	ID        string     `db:"id"`
	ClientID  string     `db:"client_id"`
	UserType  string     `db:"user_type"`
	UserID    string     `db:"user_id"`
	Scopes    string     `db:"scopes"`
	RevokedAt *time.Time `db:"revoked_at"`
	CreatedAt *time.Time `db:"created_at"`
	UpdatedAt *time.Time `db:"updated_at"`
}

func (r consentRow) record() *store.OAuthConsentRecord {
	return &store.OAuthConsentRecord{
		ID: r.ID, ClientID: r.ClientID, UserType: r.UserType, UserID: r.UserID, Scopes: decodeScopes(r.Scopes),
		RevokedAt: utc(r.RevokedAt), CreatedAt: created(r.CreatedAt), UpdatedAt: created(r.UpdatedAt),
	}
}

func (s *Store) consentQuery(d db.Dialect, clientID, userType, userID string) *db.Query {
	return s.whereSubject(d, whereUUID(d, db.Table(oauthConsents), "client_id", clientID), userType, userID)
}

// FindOAuthConsent implements store.OAuthConsentStore.
func (s *Store) FindOAuthConsent(ctx context.Context, clientID, userType, userID string) (*store.OAuthConsentRecord, error) {
	if !isUUID(clientID) || !s.validUserID(userID) {
		return nil, nil
	}
	rows, err := s.consentQuery(dialect(ctx), clientID, userType, userID).Get[consentRow](ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0].record(), nil
}

// SaveOAuthConsent implements store.OAuthConsentStore. An UPDATE decides first (it holds no gap
// lock when the row is missing); a missing row is inserted, and an insert that loses to a
// concurrent first save on the unique index runs again as an update.
func (s *Store) SaveOAuthConsent(ctx context.Context, clientID, userType, userID string, scopes []string, at time.Time) error {
	if !isUUID(clientID) || !s.validUserID(userID) {
		return errors.New("sp-jwt: the consent subject is not valid")
	}
	d := dialect(ctx)
	encoded, err := jsonv(d, nonNilScopes(scopes))
	if err != nil {
		return err
	}
	for range 5 {
		n, err := s.consentQuery(d, clientID, userType, userID).Update(ctx, db.Values{"scopes": encoded, "revoked_at": nil, "updated_at": tsv(d, at)})
		if err != nil || n > 0 {
			return err
		}
		err = db.Table(oauthConsents).Insert(ctx, db.Values{
			"id": uuidv(d, token.NewUUID()), "client_id": uuidv(d, clientID), "user_type": userType, "user_id": s.userIDv(d, userID),
			"scopes": encoded, "revoked_at": nil, "created_at": tsv(d, at), "updated_at": tsv(d, at),
		})
		if !db.IsUniqueViolation(err) {
			return err
		}
	}
	return store.ErrDuplicate
}

// RevokeOAuthConsent implements store.OAuthConsentStore.
func (s *Store) RevokeOAuthConsent(ctx context.Context, clientID, userType, userID string, at time.Time) (bool, error) {
	if !isUUID(clientID) || !s.validUserID(userID) {
		return false, nil
	}
	d := dialect(ctx)
	n, err := s.consentQuery(d, clientID, userType, userID).Update(ctx, db.Values{"revoked_at": tsv(d, at), "updated_at": tsv(d, at)})
	return n > 0, err
}
