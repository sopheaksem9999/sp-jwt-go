package memory

import (
	"context"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.FFOTPStore = (*Store)(nil)

// ffotpState holds the first-factor OTP table; it lives in Store so one memory
// store serves every module. order is insertion order: the newest row of a tie is last.
type ffotpState struct {
	rows  map[string]store.FFOTPRecord
	order []string
}

func (s *Store) ff() *ffotpState {
	if s.f == nil {
		s.f = &ffotpState{rows: map[string]store.FFOTPRecord{}}
	}
	return s.f
}

// InsertFFOTP implements store.FFOTPStore.
func (s *Store) InsertFFOTP(_ context.Context, r store.FFOTPRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ff().rows[r.ID] = r
	s.ff().order = append(s.ff().order, r.ID)
	return nil
}

// FindFFOTP implements store.FFOTPStore.
func (s *Store) FindFFOTP(_ context.Context, id string) (*store.FFOTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.ff().rows[id]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func active(r store.FFOTPRecord, hash, purpose string, at time.Time) bool {
	return r.DestinationHash == hash && r.Purpose == purpose && r.VerifiedAt == nil && r.ExpiresAt.After(at)
}

// LatestActiveFFOTP implements store.FFOTPStore.
func (s *Store) LatestActiveFFOTP(_ context.Context, hash, purpose string, at time.Time) (*store.FFOTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *store.FFOTPRecord
	for _, id := range s.ff().order {
		r, ok := s.ff().rows[id]
		if !ok || !active(r, hash, purpose, at) {
			continue
		}
		if best == nil || !r.CreatedAt.Before(best.CreatedAt) {
			c := r
			best = &c
		}
	}
	return best, nil
}

// RetireFFOTP implements store.FFOTPStore.
func (s *Store) RetireFFOTP(_ context.Context, hash, purpose, exceptID string, at time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, id := range s.ff().order {
		r, ok := s.ff().rows[id]
		if !ok || id == exceptID || !active(r, hash, purpose, at) {
			continue
		}
		r.ExpiresAt = at.UTC()
		s.ff().rows[id] = r
		ids = append(ids, id)
	}
	return ids, nil
}

// DeleteFFOTP implements store.FFOTPStore.
func (s *Store) DeleteFFOTP(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ff().rows, id)
	return nil
}

// ReserveFFOTPAttempt implements store.FFOTPStore.
func (s *Store) ReserveFFOTPAttempt(_ context.Context, id string, at time.Time) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.ff().rows[id]
	if !ok || r.VerifiedAt != nil || !r.ExpiresAt.After(at) || r.Attempts >= r.MaxAttempts {
		return 0, false, nil
	}
	r.Attempts++
	s.ff().rows[id] = r
	return r.Attempts, true, nil
}

// VerifyFFOTP implements store.FFOTPStore.
func (s *Store) VerifyFFOTP(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.ff().rows[id]
	if !ok || r.VerifiedAt != nil {
		return false, nil
	}
	r.VerifiedAt = tp(at.UTC())
	s.ff().rows[id] = r
	return true, nil
}
