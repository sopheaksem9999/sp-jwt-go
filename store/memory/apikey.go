package memory

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.APIKeyStore = (*Store)(nil)

// apikeyState holds the API key table; order is insertion order (the newest is last).
type apikeyState struct {
	rows  map[string]store.APIKeyRecord
	order []string
}

func (s *Store) keys() *apikeyState {
	if s.k == nil {
		s.k = &apikeyState{rows: map[string]store.APIKeyRecord{}}
	}
	return s.k
}

// cloneKey keeps nil AllowedIPs (any address) apart from an empty list (none).
func cloneKey(r store.APIKeyRecord) store.APIKeyRecord {
	if r.AllowedIPs != nil {
		r.AllowedIPs = append([]string{}, r.AllowedIPs...)
	}
	r.Scopes, r.Claims = slices.Clone(r.Scopes), maps.Clone(r.Claims)
	return r
}

// InsertAPIKey implements store.APIKeyStore.
func (s *Store) InsertAPIKey(_ context.Context, r store.APIKeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.keys().rows {
		if o.PublicID == r.PublicID {
			return store.ErrDuplicate
		}
	}
	s.keys().rows[r.ID] = cloneKey(r)
	s.keys().order = append(s.keys().order, r.ID)
	return nil
}

// FindAPIKey implements store.APIKeyStore.
func (s *Store) FindAPIKey(_ context.Context, id string) (*store.APIKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.keys().rows[id]
	if !ok {
		return nil, nil
	}
	r = cloneKey(r)
	return &r, nil
}

// FindAPIKeyByPublicID implements store.APIKeyStore (exact, case-sensitive).
func (s *Store) FindAPIKeyByPublicID(_ context.Context, publicID string) (*store.APIKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.keys().rows {
		if r.PublicID == publicID {
			r = cloneKey(r)
			return &r, nil
		}
	}
	return nil, nil
}

// ListAPIKeys implements store.APIKeyStore.
func (s *Store) ListAPIKeys(_ context.Context, ownerType, ownerID string) ([]store.APIKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.APIKeyRecord
	for i := len(s.keys().order) - 1; i >= 0; i-- {
		r := s.keys().rows[s.keys().order[i]]
		if r.OwnerType == ownerType && r.OwnerID == ownerID {
			out = append(out, cloneKey(r))
		}
	}
	slices.SortStableFunc(out, func(a, b store.APIKeyRecord) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

// RevokeAPIKey implements store.APIKeyStore.
func (s *Store) RevokeAPIKey(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.keys().rows[id]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = tp(at.UTC())
	s.keys().rows[id] = r
	return true, nil
}

// LiveAPIKeyIDs implements store.APIKeyStore.
func (s *Store) LiveAPIKeyIDs(_ context.Context, ownerType, ownerID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, id := range s.keys().order {
		if r := s.keys().rows[id]; r.OwnerType == ownerType && r.OwnerID == ownerID && r.RevokedAt == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// TouchAPIKey implements store.APIKeyStore.
func (s *Store) TouchAPIKey(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.keys().rows[id]; ok {
		r.LastUsedAt = tp(at.UTC())
		s.keys().rows[id] = r
	}
	return nil
}
