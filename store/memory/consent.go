package memory

import (
	"context"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var _ store.OAuthConsentStore = (*Store)(nil)

type consentKey struct{ clientID, userType, userID string }

func (o *oauthState) consentMap() map[consentKey]store.OAuthConsentRecord {
	if o.consents == nil {
		o.consents = map[consentKey]store.OAuthConsentRecord{}
	}
	return o.consents
}

func cloneConsent(r store.OAuthConsentRecord) store.OAuthConsentRecord {
	r.Scopes = slices.Clone(r.Scopes)
	if r.RevokedAt != nil {
		t := *r.RevokedAt
		r.RevokedAt = &t
	}
	return r
}

// FindOAuthConsent implements store.OAuthConsentStore.
func (s *Store) FindOAuthConsent(_ context.Context, clientID, userType, userID string) (*store.OAuthConsentRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.oa().consentMap()[consentKey{clientID, userType, userID}]
	if !ok {
		return nil, nil
	}
	c := cloneConsent(r)
	return &c, nil
}

// SaveOAuthConsent implements store.OAuthConsentStore.
func (s *Store) SaveOAuthConsent(_ context.Context, clientID, userType, userID string, scopes []string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.oa().consentMap()
	key := consentKey{clientID, userType, userID}
	r, ok := m[key]
	if !ok {
		r = store.OAuthConsentRecord{ID: token.NewUUID(), ClientID: clientID, UserType: userType, UserID: userID, CreatedAt: at}
	}
	r.Scopes, r.RevokedAt, r.UpdatedAt = slices.Clone(scopes), nil, at
	m[key] = r
	return nil
}

// RevokeOAuthConsent implements store.OAuthConsentStore.
func (s *Store) RevokeOAuthConsent(_ context.Context, clientID, userType, userID string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.oa().consentMap()
	key := consentKey{clientID, userType, userID}
	r, ok := m[key]
	if !ok {
		return false, nil
	}
	r.RevokedAt, r.UpdatedAt = &at, at
	m[key] = r
	return true, nil
}
