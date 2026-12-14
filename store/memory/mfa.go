package memory

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.MFAStore = (*Store)(nil)

// mfaState holds the MFA tables; it lives in Store so one memory store serves both.
type mfaState struct {
	challenges map[string]store.ChallengeRecord
	otps       map[string]store.OTPRecord
	otpOrder   []string
	factors    map[string]store.FactorRecord
	recovery   map[string]store.RecoveryCodeRecord
}

func (s *Store) mfa() *mfaState {
	if s.m == nil {
		s.m = &mfaState{
			challenges: map[string]store.ChallengeRecord{}, otps: map[string]store.OTPRecord{},
			factors: map[string]store.FactorRecord{}, recovery: map[string]store.RecoveryCodeRecord{},
		}
	}
	return s.m
}

func tp(t time.Time) *time.Time { return &t }

func (s *Store) InsertChallenge(_ context.Context, r store.ChallengeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Methods, r.Context = slices.Clone(r.Methods), bytes.Clone(r.Context)
	s.mfa().challenges[r.ID] = r
	return nil
}

func (s *Store) FindChallenge(_ context.Context, id string) (*store.ChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.mfa().challenges[id]
	if !ok {
		return nil, nil
	}
	r.Methods, r.Context = slices.Clone(r.Methods), bytes.Clone(r.Context)
	return &r, nil
}

func (s *Store) CompleteChallenge(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.mfa().challenges[id]
	if !ok || r.CompletedAt != nil || !r.ExpiresAt.After(at) {
		return false, nil
	}
	r.CompletedAt = tp(at.UTC())
	s.mfa().challenges[id] = r
	return true, nil
}

func (s *Store) ExpireChallenge(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.mfa().challenges[id]; ok {
		r.ExpiresAt = at.UTC()
		s.mfa().challenges[id] = r
	}
	return nil
}

func (s *Store) InsertOTP(_ context.Context, r store.OTPRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mfa().otps[r.ID] = r
	s.mfa().otpOrder = append(s.mfa().otpOrder, r.ID)
	return nil
}

func (s *Store) FindOTP(_ context.Context, id string) (*store.OTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.mfa().otps[id]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (s *Store) LatestOpenOTP(_ context.Context, challengeID string) (*store.OTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *store.OTPRecord
	for _, id := range s.mfa().otpOrder { // insertion order breaks created_at ties: newest last
		r, ok := s.mfa().otps[id]
		if !ok || r.ChallengeID != challengeID || r.VerifiedAt != nil {
			continue
		}
		if best == nil || !r.CreatedAt.Before(best.CreatedAt) {
			c := r
			best = &c
		}
	}
	return best, nil
}

func (s *Store) ReserveOTPAttempt(_ context.Context, id string, at time.Time) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.mfa().otps[id]
	if !ok || r.VerifiedAt != nil || !r.ExpiresAt.After(at) || r.Attempts >= r.MaxAttempts {
		return 0, false, nil
	}
	r.Attempts++
	s.mfa().otps[id] = r
	return r.Attempts, true, nil
}

func (s *Store) VerifyOTP(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.mfa().otps[id]
	if !ok || r.VerifiedAt != nil {
		return false, nil
	}
	r.VerifiedAt = tp(at.UTC())
	s.mfa().otps[id] = r
	return true, nil
}

func (s *Store) ExpireOTP(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.mfa().otps[id]; ok {
		r.ExpiresAt = at.UTC()
		s.mfa().otps[id] = r
	}
	return nil
}

func (s *Store) DeleteOTP(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mfa().otps, id)
	return nil
}

func (s *Store) FindFactor(_ context.Context, userType, userID string) (*store.FactorRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.mfa().factors {
		if f.UserType == userType && f.UserID == userID {
			c := f
			return &c, nil
		}
	}
	return nil, nil
}

func (s *Store) FindFactorByID(_ context.Context, id string) (*store.FactorRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.mfa().factors[id]
	if !ok {
		return nil, nil
	}
	return &f, nil
}

func (s *Store) deleteFactorLocked(id string) {
	for rid, c := range s.mfa().recovery {
		if c.FactorID == id {
			delete(s.mfa().recovery, rid)
		}
	}
	delete(s.mfa().factors, id)
}

func (s *Store) ReplaceUnconfirmedFactor(_ context.Context, r store.FactorRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, f := range s.mfa().factors {
		if f.UserType == r.UserType && f.UserID == r.UserID && f.ConfirmedAt == nil {
			s.deleteFactorLocked(id)
		}
	}
	s.mfa().factors[r.ID] = r
	return nil
}

func (s *Store) DeleteFactor(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteFactorLocked(id)
	return nil
}

func (s *Store) ReserveFactorAttempt(_ context.Context, id string, max int, at time.Time) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.mfa().factors[id]
	if !ok || (f.LockedUntil != nil && f.LockedUntil.After(at)) || f.FailedAttempts >= max {
		return 0, false, nil
	}
	f.FailedAttempts++
	s.mfa().factors[id] = f
	return f.FailedAttempts, true, nil
}

func (s *Store) AcceptFactorStep(_ context.Context, id string, step int64, confirm bool, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.mfa().factors[id]
	if !ok || (f.LastUsedStep != nil && *f.LastUsedStep >= step) {
		return false, nil
	}
	f.LastUsedStep, f.FailedAttempts, f.LockedUntil = &step, 0, nil
	if confirm {
		f.ConfirmedAt = tp(at.UTC())
	}
	s.mfa().factors[id] = f
	return true, nil
}

func (s *Store) ResetFactorAttempts(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.mfa().factors[id]; ok {
		f.FailedAttempts, f.LockedUntil = 0, nil
		s.mfa().factors[id] = f
	}
	return nil
}

func (s *Store) LockFactor(_ context.Context, id string, until time.Time, max int, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.mfa().factors[id]
	if !ok || f.FailedAttempts < max || (f.LockedUntil != nil && f.LockedUntil.After(at)) {
		return false, nil
	}
	f.FailedAttempts, f.LockedUntil = 0, tp(until.UTC())
	s.mfa().factors[id] = f
	return true, nil
}

func (s *Store) UnusedRecoveryCodes(_ context.Context, factorID string) ([]store.RecoveryCodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.RecoveryCodeRecord
	for _, c := range s.mfa().recovery {
		if c.FactorID == factorID && c.UsedAt == nil {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) SpendRecoveryCode(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.mfa().recovery[id]
	if !ok || c.UsedAt != nil {
		return false, nil
	}
	c.UsedAt = tp(at.UTC())
	s.mfa().recovery[id] = c
	return true, nil
}

func (s *Store) ReplaceRecoveryCodes(_ context.Context, factorID string, rows []store.RecoveryCodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.mfa().recovery {
		if c.FactorID == factorID {
			delete(s.mfa().recovery, id)
		}
	}
	for _, r := range rows {
		s.mfa().recovery[r.ID] = r
	}
	return nil
}
