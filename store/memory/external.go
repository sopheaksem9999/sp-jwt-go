package memory

import (
	"context"
	"maps"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.ExternalIdentityStore = (*Store)(nil)

type externalKey struct{ provider, id string }

func (s *Store) ext() map[externalKey]store.ExternalIdentityRecord {
	if s.e == nil {
		s.e = map[externalKey]store.ExternalIdentityRecord{}
	}
	return s.e
}

func cloneExternal(r store.ExternalIdentityRecord) store.ExternalIdentityRecord {
	r.RawProfile = maps.Clone(r.RawProfile)
	if r.LastResolvedAt != nil {
		t := *r.LastResolvedAt
		r.LastResolvedAt = &t
	}
	return r
}

// SaveExternalIdentity implements store.ExternalIdentityStore.
func (s *Store) SaveExternalIdentity(_ context.Context, r store.ExternalIdentityRecord, link bool) (store.ExternalIdentityRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := externalKey{r.Provider, r.ProviderUserID}
	if old, ok := s.ext()[key]; ok {
		r.ID, r.CreatedAt = old.ID, old.CreatedAt
		if !link {
			r.UserType, r.UserID = old.UserType, old.UserID
		}
	}
	s.ext()[key] = cloneExternal(r)
	return cloneExternal(r), nil
}

// FindExternalIdentity implements store.ExternalIdentityStore.
func (s *Store) FindExternalIdentity(_ context.Context, provider, providerUserID string) (*store.ExternalIdentityRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.ext()[externalKey{provider, providerUserID}]
	if !ok {
		return nil, nil
	}
	c := cloneExternal(r)
	return &c, nil
}

// UnlinkExternalIdentity implements store.ExternalIdentityStore.
func (s *Store) UnlinkExternalIdentity(_ context.Context, provider, providerUserID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := externalKey{provider, providerUserID}
	if r, ok := s.ext()[key]; ok {
		r.UserType, r.UserID = "", ""
		s.ext()[key] = r
	}
	return nil
}
