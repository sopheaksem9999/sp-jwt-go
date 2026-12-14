package memory

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

var _ store.DeviceStore = (*Store)(nil)

type deviceLink struct {
	id                string
	lastAuthenticated time.Time
	revoked           *time.Time
}

// deviceState holds the device tables; it lives in Store so one memory store serves every module.
type deviceState struct {
	rows  map[string]store.DeviceRecord // by row key
	links map[[3]string]*deviceLink     // device row key, user type, user id
	seq   int
}

func (s *Store) dev() *deviceState {
	if s.d == nil {
		s.d = &deviceState{rows: map[string]store.DeviceRecord{}, links: map[[3]string]*deviceLink{}}
	}
	return s.d
}

func cloneDevice(r store.DeviceRecord) store.DeviceRecord {
	r.Metadata = maps.Clone(r.Metadata)
	return r
}

// InsertDevice implements store.DeviceStore.
func (s *Store) InsertDevice(_ context.Context, r store.DeviceRecord) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.dev()
	for _, e := range d.rows {
		if e.PublicID == r.PublicID {
			return "", store.ErrDuplicate
		}
	}
	if s.idType == "uuid" {
		if r.ID == "" {
			r.ID = token.NewUUID()
		}
	} else {
		d.seq++
		r.ID = strconv.Itoa(d.seq)
	}
	d.rows[r.ID] = cloneDevice(r)
	return r.ID, nil
}

// FindDeviceByPublicID implements store.DeviceStore.
func (s *Store) FindDeviceByPublicID(_ context.Context, publicID string) (*store.DeviceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.dev().rows {
		if r.PublicID == publicID {
			c := cloneDevice(r)
			return &c, nil
		}
	}
	return nil, nil
}

// FindDeviceByID implements store.DeviceStore.
func (s *Store) FindDeviceByID(_ context.Context, id string) (*store.DeviceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.dev().rows[id]
	if !ok {
		return nil, nil
	}
	c := cloneDevice(r)
	return &c, nil
}

// TouchDevice implements store.DeviceStore.
func (s *Store) TouchDevice(_ context.Context, id string, seen time.Time, attested bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.dev().rows[id]
	if !ok {
		return nil
	}
	r.LastSeenAt = &seen
	if attested {
		r.AttestedAt = &seen
	}
	s.dev().rows[id] = r
	return nil
}

// HoldDevice implements store.DeviceStore.
func (s *Store) HoldDevice(_ context.Context, id string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.dev().rows[id]
	return ok && r.RevokedAt == nil, nil
}

// RevokeDevice implements store.DeviceStore.
func (s *Store) RevokeDevice(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.dev().rows[id]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = &at
	s.dev().rows[id] = r
	return true, nil
}

func isDeviceOwner(userType string) bool {
	return userType == token.DeviceUserType || userType == token.DeviceSubjectType
}

// AppSessions implements store.DeviceStore.
func (s *Store) AppSessions(_ context.Context, publicID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[string]bool{}
	for _, r := range s.access {
		if r.DeviceID == publicID && publicID != "" && !isDeviceOwner(r.UserType) {
			set[r.SessionID] = true
		}
	}
	return slices.Sorted(maps.Keys(set)), nil
}

// RevokeSessionIDs implements store.DeviceStore.
func (s *Store) RevokeSessionIDs(_ context.Context, sessionIDs []string, at time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, id := range sessionIDs {
		want[id] = true
	}
	live := map[string]bool{}
	for id, r := range s.access {
		if want[r.SessionID] && r.RevokedAt == nil {
			r.RevokedAt = &at
			s.access[id] = r
			live[r.SessionID] = true
		}
	}
	for id, r := range s.refresh {
		if want[r.SessionID] && r.RevokedAt == nil {
			r.RevokedAt = &at
			s.refresh[id] = r
			live[r.SessionID] = true
		}
	}
	return slices.Sorted(maps.Keys(live)), nil
}

// RevokeDeviceUsers implements store.DeviceStore.
func (s *Store) RevokeDeviceUsers(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, l := range s.dev().links {
		if k[0] == id && l.revoked == nil {
			l.revoked = &at
		}
	}
	return nil
}

// LinkDeviceUser implements store.DeviceStore.
func (s *Store) LinkDeviceUser(_ context.Context, deviceID, userType, userID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [3]string{deviceID, userType, userID}
	if l, ok := s.dev().links[k]; ok {
		l.lastAuthenticated, l.revoked = at, nil
		return nil
	}
	s.dev().links[k] = &deviceLink{id: token.NewUUID(), lastAuthenticated: at}
	return nil
}

// RevokeDeviceUser implements store.DeviceStore.
func (s *Store) RevokeDeviceUser(_ context.Context, deviceID, userType, userID string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l, ok := s.dev().links[[3]string{deviceID, userType, userID}]; ok && l.revoked == nil {
		l.revoked = &at
		return true, nil
	}
	return false, nil
}

// DevicesForUser implements store.DeviceStore.
func (s *Store) DevicesForUser(_ context.Context, userType, userID string, limit int) ([]store.DeviceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.DeviceRecord
	for k, l := range s.dev().links {
		if k[1] != userType || k[2] != userID || l.revoked != nil {
			continue
		}
		if r, ok := s.dev().rows[k[0]]; ok && r.RevokedAt == nil {
			out = append(out, cloneDevice(r))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].LastSeenAt, out[j].LastSeenAt
		switch {
		case a == nil || b == nil:
			return a != nil && b == nil
		case !a.Equal(*b):
			return a.After(*b)
		}
		return out[i].ID < out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func stale(r store.DeviceRecord, cutoff time.Time) bool {
	switch {
	case r.LastSeenAt != nil && r.LastSeenAt.Before(cutoff):
		return true
	case r.LastSeenAt == nil && r.CreatedAt.Before(cutoff):
		return true
	}
	return r.RevokedAt != nil && r.RevokedAt.Before(cutoff)
}

// StaleDevices implements store.DeviceStore.
func (s *Store) StaleDevices(_ context.Context, cutoff time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.dev().rows {
		if stale(r, cutoff) {
			n++
		}
	}
	return n, nil
}

// PruneDevices implements store.DeviceStore.
func (s *Store) PruneDevices(_ context.Context, cutoff time.Time, limit int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, r := range s.dev().rows {
		if stale(r, cutoff) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	for _, id := range ids {
		for rid, r := range s.refresh {
			if r.UserType == token.DeviceUserType && r.UserID == id {
				delete(s.refresh, rid)
			}
		}
		for aid, a := range s.access {
			if a.UserType == token.DeviceUserType && a.UserID == id {
				delete(s.access, aid)
			}
		}
		for k := range s.dev().links {
			if k[0] == id {
				delete(s.dev().links, k)
			}
		}
		delete(s.dev().rows, id)
	}
	return len(ids), nil
}
