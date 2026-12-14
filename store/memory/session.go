package memory

import (
	"context"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.SessionStore = (*Store)(nil)

// ActiveSessions returns the access row of the newest live, unexpired refresh
// row of each session of the subject.
func (s *Store) ActiveSessions(_ context.Context, userType, userID string, now time.Time) ([]store.AccessRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	newest := map[string]store.RefreshRecord{}
	for _, r := range s.refresh {
		if r.UserType != userType || r.UserID != userID || r.RevokedAt != nil || !r.ExpiresAt.After(now) {
			continue
		}
		if cur, ok := newest[r.SessionID]; !ok || r.CreatedAt.After(cur.CreatedAt) || (r.CreatedAt.Equal(cur.CreatedAt) && r.ID > cur.ID) {
			newest[r.SessionID] = r
		}
	}
	var out []store.AccessRecord
	for _, r := range newest {
		if a, ok := s.access[r.AccessTokenID]; ok {
			out = append(out, cloneAccess(a))
		}
	}
	return out, nil
}

// DeviceSessions lists the sessions started on the device.
func (s *Store) DeviceSessions(_ context.Context, userType, userID, deviceID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[string]bool{}
	for _, r := range s.access {
		if r.UserType == userType && r.UserID == userID && r.DeviceID == deviceID && deviceID != "" {
			set[r.SessionID] = true
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// OwnsSession reports whether the subject has an access row of the session in any state.
func (s *Store) OwnsSession(_ context.Context, userType, userID, sessionID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.access {
		if r.UserType == userType && r.UserID == userID && r.SessionID == sessionID {
			return true, nil
		}
	}
	return false, nil
}

// RevokeSessions revokes the live rows of the subject's sessions.
func (s *Store) RevokeSessions(_ context.Context, userType, userID string, sessionIDs []string, at time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, id := range sessionIDs {
		want[id] = true
	}
	live := map[string]bool{}
	for id, r := range s.access {
		if want[r.SessionID] && r.UserType == userType && r.UserID == userID && r.RevokedAt == nil {
			r.RevokedAt = &at
			s.access[id] = r
			live[r.SessionID] = true
		}
	}
	for id, r := range s.refresh {
		if want[r.SessionID] && r.UserType == userType && r.UserID == userID && r.RevokedAt == nil {
			r.RevokedAt = &at
			s.refresh[id] = r
			live[r.SessionID] = true
		}
	}
	out := make([]string, 0, len(live))
	for id := range live {
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// DeviceHistory answers the new-device question for the subject.
func (s *Store) DeviceHistory(_ context.Context, q store.DeviceQuery) (hasAny, matched bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.access {
		if r.UserType != q.UserType || r.UserID != q.UserID {
			continue
		}
		hasAny = true
		if q.DeviceID != "" {
			matched = matched || r.DeviceID == q.DeviceID
		} else {
			matched = matched || (r.IPAddress == q.IPAddress && r.UserAgent == q.UserAgent)
		}
	}
	return hasAny, matched, nil
}
