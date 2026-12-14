// Package sessions lists and revokes a signed-in subject's own sessions
// (GET/DELETE /auth/sessions) and detects logins from new devices.
package sessions

import (
	"context"
	"errors"
	"sort"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// MaxSessions caps a listing.
const MaxSessions = 500

// Subject is the caller: who they are and which session they use now ("" when
// the principal has none).
type Subject struct {
	UserType  string
	UserID    string
	SessionID string
}

// Session is one entry of the listing.
type Session struct {
	ID         string
	Current    bool
	DeviceID   string
	DeviceName string
	IPAddress  string
	UserAgent  string
	LastUsedAt *time.Time
	CreatedAt  *time.Time
}

// Options configure a Service.
type Options struct {
	Store  store.SessionStore
	Tokens *token.Service
	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service is safe for concurrent use.
type Service struct{ o Options }

// New validates the options.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Tokens == nil {
		return nil, errors.New("sp-jwt: the session service needs a store and the token service")
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	return &Service{o: o}, nil
}

func (s *Service) now(ctx context.Context) time.Time { return s.o.Clock(ctx).UTC() }

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// List returns the subject's sessions that can still refresh, newest activity
// first (last_used_at, then created_at), at most MaxSessions.
func (s *Service) List(ctx context.Context, who Subject) ([]Session, error) {
	rows, err := s.o.Store.ActiveSessions(ctx, who.UserType, who.UserID, s.now(ctx))
	if err != nil {
		return nil, err
	}
	key := func(r store.AccessRecord) (int64, int64) {
		var used int64
		if r.LastUsedAt != nil {
			used = r.LastUsedAt.Unix()
		}
		return used, r.CreatedAt.Unix()
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ui, ci := key(rows[i])
		uj, cj := key(rows[j])
		switch {
		case ui != uj:
			return ui > uj
		case ci != cj:
			return ci > cj
		}
		return rows[i].SessionID < rows[j].SessionID
	})
	if len(rows) > MaxSessions {
		rows = rows[:MaxSessions]
	}
	out := make([]Session, len(rows))
	for i, r := range rows {
		created := r.CreatedAt.UTC()
		out[i] = Session{
			ID: r.SessionID, Current: who.SessionID != "" && r.SessionID == who.SessionID,
			DeviceID: r.DeviceID, DeviceName: r.DeviceName, IPAddress: r.IPAddress, UserAgent: r.UserAgent,
			LastUsedAt: utcPtr(r.LastUsedAt), CreatedAt: &created,
		}
	}
	return out, nil
}

// RevokeOthers revokes every session of the subject except the caller's own.
func (s *Service) RevokeOthers(ctx context.Context, who Subject) error {
	return s.o.Tokens.RevokeAllForSubject(ctx, who.UserType, who.UserID, who.SessionID)
}

// Revoke revokes one session of the subject. It reports false, touching nothing, for a session
// that is unknown, malformed or someone else's. A session of the subject that is already revoked
// reports true again, as PHP does (its ownSession finds the access row in any state), without
// revoking or dispatching anything a second time.
func (s *Service) Revoke(ctx context.Context, who Subject, sessionID string) (bool, error) {
	found, err := s.revoke(ctx, who, []string{sessionID})
	if err != nil || found {
		return found, err
	}
	return s.o.Store.OwnsSession(ctx, who.UserType, who.UserID, sessionID)
}

// RevokeDevice revokes every live session the subject started on deviceID, the
// caller's own included when it is on that device. It reports false for a device that is
// unknown or someone else's; a device whose sessions are all revoked already reports true
// (PHP answers 404 only when no access row exists for the device).
func (s *Service) RevokeDevice(ctx context.Context, who Subject, deviceID string) (bool, error) {
	exists, _, err := s.RevokeDeviceSessions(ctx, who, deviceID)
	return exists, err
}

// RevokeDeviceSessions is RevokeDevice that also reports whether any live session was revoked
// (false when they were all revoked before): the sign-out of a device link needs that.
func (s *Service) RevokeDeviceSessions(ctx context.Context, who Subject, deviceID string) (exists, revoked bool, err error) {
	// A plain read before the transaction: the revoke below must open with its lock.
	ids, err := s.o.Store.DeviceSessions(ctx, who.UserType, who.UserID, deviceID)
	if err != nil || len(ids) == 0 {
		return false, false, err
	}
	revoked, err = s.revoke(ctx, who, ids)
	return true, revoked, err
}

func (s *Service) revoke(ctx context.Context, who Subject, ids []string) (bool, error) {
	var found bool
	err := s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		found = false
		revoked, err := s.o.Store.RevokeSessions(ctx, who.UserType, who.UserID, ids, s.now(ctx))
		if err != nil || len(revoked) == 0 {
			return err
		}
		found = true
		for _, id := range revoked {
			if err := s.o.Dispatch(ctx, events.SessionRevoked{SessionID: id}); err != nil {
				return err
			}
		}
		return nil
	})
	return found && err == nil, err
}
