// Package memory is an in-process token store for local development and tests.
// It is refused outside local|testing|dev|development, keeps no data across
// restarts and has no rollback: Atomically only serializes.
package memory

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// Store implements store.TokenStore in memory.
type Store struct {
	tx      sync.Mutex // held by Atomically
	mu      sync.Mutex // guards the maps
	access  map[string]store.AccessRecord
	refresh map[string]store.RefreshRecord
	m       *mfaState   // the MFA tables, created on first use (guarded by mu)
	f       *ffotpState // the first-factor OTP table, created on first use (guarded by mu)
	a       *accountState
	k       *apikeyState
	d       *deviceState
	o       *oauthState
	e       map[externalKey]store.ExternalIdentityRecord
	idType  string // SP_JWT_ID_TYPE: the form of device row keys
}

type txKey struct{}

// New returns a store, or an error when appEnv is not a development environment.
func New(appEnv string) (*Store, error) {
	switch strings.ToLower(appEnv) {
	case "local", "testing", "dev", "development":
		return &Store{access: map[string]store.AccessRecord{}, refresh: map[string]store.RefreshRecord{}}, nil
	}
	return nil, errors.New("sp-jwt: the memory store is only allowed when APP_ENV is local, testing, dev or development")
}

// SetIDType sets the form of device row keys: "uuid", else sequential integers.
func (s *Store) SetIDType(idType string) {
	s.mu.Lock()
	s.idType = idType
	s.mu.Unlock()
}

// Atomically serializes fn against every other Atomically call. Nested calls run
// inline.
func (s *Store) Atomically(ctx context.Context, fn func(ctx context.Context) error) error {
	if ctx.Value(txKey{}) != nil {
		return fn(ctx)
	}
	s.tx.Lock()
	defer s.tx.Unlock()
	return fn(context.WithValue(ctx, txKey{}, true))
}

func cloneAccess(r store.AccessRecord) store.AccessRecord {
	r.Scopes, r.Claims = slices.Clone(r.Scopes), maps.Clone(r.Claims)
	return r
}

func cloneRefresh(r store.RefreshRecord) store.RefreshRecord {
	r.Scopes, r.Claims = slices.Clone(r.Scopes), maps.Clone(r.Claims)
	return r
}

// InsertAccess stores a row.
func (s *Store) InsertAccess(_ context.Context, r store.AccessRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.access[r.ID]; dup {
		return errors.New("sp-jwt: duplicate access token id")
	}
	s.access[r.ID] = cloneAccess(r)
	return nil
}

// InsertRefresh stores a row.
func (s *Store) InsertRefresh(_ context.Context, r store.RefreshRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.refresh[r.ID]; dup {
		return errors.New("sp-jwt: duplicate refresh token id")
	}
	s.refresh[r.ID] = cloneRefresh(r)
	return nil
}

// FindRefresh returns a copy, or nil when unknown (lock is a no-op: Atomically serializes).
func (s *Store) FindRefresh(_ context.Context, id string, _ bool) (*store.RefreshRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.refresh[id]
	if !ok {
		return nil, nil
	}
	c := cloneRefresh(r)
	return &c, nil
}

// FindAccess returns a copy, or nil when unknown.
func (s *Store) FindAccess(_ context.Context, id string) (*store.AccessRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.access[id]
	if !ok {
		return nil, nil
	}
	c := cloneAccess(r)
	return &c, nil
}

// ClaimRefresh is the conditional revoke.
func (s *Store) ClaimRefresh(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.refresh[id]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = &at
	s.refresh[id] = r
	return true, nil
}

// LinkReplacement records the successor.
func (s *Store) LinkReplacement(_ context.Context, oldID, newID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.refresh[oldID]; ok {
		r.ReplacedByID = newID
		s.refresh[oldID] = r
	}
	return nil
}

// RevokeAccess revokes a live access row.
func (s *Store) RevokeAccess(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.access[id]; ok && r.RevokedAt == nil {
		r.RevokedAt = &at
		s.access[id] = r
	}
	return nil
}

func (s *Store) revokeWhere(at time.Time, access func(store.AccessRecord) bool, refresh func(store.RefreshRecord) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.access {
		if r.RevokedAt == nil && access(r) {
			r.RevokedAt = &at
			s.access[id] = r
		}
	}
	for id, r := range s.refresh {
		if r.RevokedAt == nil && refresh(r) {
			r.RevokedAt = &at
			s.refresh[id] = r
		}
	}
}

// RevokeByAccessToken revokes the access row and its refresh rows.
func (s *Store) RevokeByAccessToken(_ context.Context, accessID string, at time.Time) error {
	s.revokeWhere(at,
		func(r store.AccessRecord) bool { return r.ID == accessID },
		func(r store.RefreshRecord) bool { return r.AccessTokenID == accessID })
	return nil
}

// RevokeSession revokes every live row of the session.
func (s *Store) RevokeSession(_ context.Context, sessionID string, at time.Time) error {
	s.revokeWhere(at,
		func(r store.AccessRecord) bool { return r.SessionID == sessionID },
		func(r store.RefreshRecord) bool { return r.SessionID == sessionID })
	return nil
}

// RevokeSubject revokes every live row of the subject (exact, case-sensitive match).
func (s *Store) RevokeSubject(_ context.Context, userType, userID, except string, at time.Time) error {
	s.revokeWhere(at,
		func(r store.AccessRecord) bool {
			return r.UserType == userType && r.UserID == userID && (except == "" || r.SessionID != except)
		},
		func(r store.RefreshRecord) bool {
			return r.UserType == userType && r.UserID == userID && (except == "" || r.SessionID != except)
		})
	return nil
}

// TouchAccess sets last_used_at.
func (s *Store) TouchAccess(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.access[id]; ok {
		r.LastUsedAt = &at
		s.access[id] = r
	}
	return nil
}

// CountLive counts a subject's live rows.
func (s *Store) CountLive(_ context.Context, userType, userID string) (store.Counts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n store.Counts
	for _, r := range s.access {
		if r.RevokedAt == nil && r.UserType == userType && r.UserID == userID {
			n.Access++
		}
	}
	for _, r := range s.refresh {
		if r.RevokedAt == nil && r.UserType == userType && r.UserID == userID {
			n.Refresh++
		}
	}
	return n, nil
}

// RowCounts is the total number of rows, live or not (tests).
func (s *Store) RowCounts() store.Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return store.Counts{Access: len(s.access), Refresh: len(s.refresh)}
}

// Mutate edits an access row in place (tests).
func (s *Store) Mutate(id string, edit func(*store.AccessRecord)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.access[id]; ok {
		edit(&r)
		s.access[id] = r
	}
}
