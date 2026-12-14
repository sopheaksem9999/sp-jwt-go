package memory

import (
	"context"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.TokenPruneStore = (*Store)(nil)

func staleAt(expires time.Time, revoked *time.Time, expiredCutoff, revokedCutoff time.Time) bool {
	return expires.Before(expiredCutoff) || (revoked != nil && revoked.Before(revokedCutoff))
}

// staleIDs returns the sorted ids of the stale rows of kind (call with s.mu held).
func (s *Store) staleIDs(kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time) []string {
	var ids []string
	if kind == store.TokenRefresh {
		for id, r := range s.refresh {
			if staleAt(r.ExpiresAt, r.RevokedAt, expiredCutoff, revokedCutoff) {
				ids = append(ids, id)
			}
		}
	} else {
		for id, a := range s.access {
			if !staleAt(a.ExpiresAt, a.RevokedAt, expiredCutoff, revokedCutoff) {
				continue
			}
			live := false
			for _, r := range s.refresh {
				if r.AccessTokenID == id && r.RevokedAt == nil && r.ExpiresAt.After(now) {
					live = true
					break
				}
			}
			if !live {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids
}

// StaleTokens implements store.TokenPruneStore.
func (s *Store) StaleTokens(_ context.Context, kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.staleIDs(kind, expiredCutoff, revokedCutoff, now)), nil
}

// PruneTokens implements store.TokenPruneStore.
func (s *Store) PruneTokens(_ context.Context, kind store.TokenKind, expiredCutoff, revokedCutoff, now time.Time, limit int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.staleIDs(kind, expiredCutoff, revokedCutoff, now)
	if limit = max(1, limit); len(ids) > limit {
		ids = ids[:limit]
	}
	for _, id := range ids {
		if kind == store.TokenRefresh {
			delete(s.refresh, id)
			continue
		}
		delete(s.access, id)
		for rid, r := range s.refresh { // the foreign key cascade
			if r.AccessTokenID == id {
				delete(s.refresh, rid)
			}
		}
	}
	return len(ids), nil
}
