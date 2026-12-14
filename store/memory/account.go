package memory

import (
	"context"
	"maps"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var _ store.AccountStore = (*Store)(nil)

// accountState holds the e-mail verification and password reset tables; it lives in Store
// so one memory store serves every module. Guarded by Store.mu.
type accountState struct {
	verify map[string]store.EmailVerificationRecord
	reset  map[string]store.PasswordResetRecord
}

func (s *Store) acct() *accountState {
	if s.a == nil {
		s.a = &accountState{verify: map[string]store.EmailVerificationRecord{}, reset: map[string]store.PasswordResetRecord{}}
	}
	return s.a
}

func cloneVerify(r store.EmailVerificationRecord) store.EmailVerificationRecord {
	r.Metadata = maps.Clone(r.Metadata)
	return r
}

func cloneReset(r store.PasswordResetRecord) store.PasswordResetRecord {
	r.Metadata = maps.Clone(r.Metadata)
	return r
}

// InsertEmailVerification implements store.AccountStore.
func (s *Store) InsertEmailVerification(_ context.Context, r store.EmailVerificationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acct().verify[r.ID] = cloneVerify(r)
	return nil
}

// FindEmailVerification implements store.AccountStore.
func (s *Store) FindEmailVerification(_ context.Context, id string) (*store.EmailVerificationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.acct().verify[id]
	if !ok {
		return nil, nil
	}
	r = cloneVerify(r)
	return &r, nil
}

// VerifyEmailVerification implements store.AccountStore.
func (s *Store) VerifyEmailVerification(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.acct().verify[id]
	if !ok || r.VerifiedAt != nil || !r.ExpiresAt.After(at) {
		return false, nil
	}
	r.VerifiedAt = tp(at.UTC())
	s.acct().verify[id] = r
	return true, nil
}

// RevokeEmailVerifications implements store.AccountStore.
func (s *Store) RevokeEmailVerifications(_ context.Context, userType, userID string, at time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.acct().verify {
		if r.UserType == userType && r.UserID == userID && r.VerifiedAt == nil {
			r.VerifiedAt = tp(at.UTC())
			s.acct().verify[id] = r
			n++
		}
	}
	return n, nil
}

// InsertPasswordReset implements store.AccountStore.
func (s *Store) InsertPasswordReset(_ context.Context, r store.PasswordResetRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acct().reset[r.ID] = cloneReset(r)
	return nil
}

// FindPasswordReset implements store.AccountStore.
func (s *Store) FindPasswordReset(_ context.Context, id string) (*store.PasswordResetRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.acct().reset[id]
	if !ok {
		return nil, nil
	}
	r = cloneReset(r)
	return &r, nil
}

// ReservePasswordResetAttempt implements store.AccountStore.
func (s *Store) ReservePasswordResetAttempt(_ context.Context, id string, at time.Time) (*store.PasswordResetRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.acct().reset[id]
	if !ok || r.UsedAt != nil || !r.ExpiresAt.After(at) || r.Attempts >= r.MaxAttempts {
		return nil, nil
	}
	r.Attempts++
	s.acct().reset[id] = r
	r = cloneReset(r)
	return &r, nil
}

// ReleasePasswordResetAttempt implements store.AccountStore.
func (s *Store) ReleasePasswordResetAttempt(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.acct().reset[id]; ok && r.Attempts > 0 {
		r.Attempts--
		s.acct().reset[id] = r
	}
	return nil
}

// ConsumePasswordReset implements store.AccountStore.
func (s *Store) ConsumePasswordReset(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.acct().reset[id]
	if !ok || r.UsedAt != nil {
		return false, nil
	}
	r.UsedAt = tp(at.UTC())
	s.acct().reset[id] = r
	return true, nil
}

// RevokePasswordResets implements store.AccountStore.
func (s *Store) RevokePasswordResets(_ context.Context, userType, userID string, at time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.acct().reset {
		if r.UserType == userType && r.UserID == userID && r.UsedAt == nil {
			r.UsedAt = tp(at.UTC())
			s.acct().reset[id] = r
			n++
		}
	}
	return n, nil
}
