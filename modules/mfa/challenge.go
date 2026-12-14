package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// errLost is returned inside a transaction when a conditional write lost its
// race; it rolls the transaction back and never leaves the package.
var errLost = errors.New("sp-jwt: conditional write lost")

// Context is what a challenge carries to the final token issue (PHP TokenContext).
// It serializes with the PHP key names so challenges interoperate.
type Context struct {
	Scopes      []string
	Claims      map[string]any
	SubjectType string
	SubjectID   string
	Audience    string
	DeviceID    string
	DeviceName  string
	SessionID   string
	Metadata    map[string]any
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// phpList is what PHP json_encode writes for an array: a list is [], a map {}.
func phpMap(m map[string]any) any {
	if len(m) == 0 {
		return []any{}
	}
	return m
}

// MarshalJSON writes the PHP shape (null for an absent value, [] for an empty array).
func (c Context) MarshalJSON() ([]byte, error) {
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return json.Marshal(struct {
		Scopes      []string `json:"scopes"`
		Claims      any      `json:"claims"`
		SubjectType *string  `json:"subject_type"`
		SubjectID   *string  `json:"subject_id"`
		Audience    *string  `json:"audience"`
		DeviceID    *string  `json:"device_id"`
		DeviceName  *string  `json:"device_name"`
		SessionID   *string  `json:"session_id"`
		Metadata    any      `json:"metadata"`
	}{scopes, phpMap(c.Claims), nullable(c.SubjectType), nullable(c.SubjectID), nullable(c.Audience),
		nullable(c.DeviceID), nullable(c.DeviceName), nullable(c.SessionID), phpMap(c.Metadata)})
}

// UnmarshalJSON reads the PHP shape leniently: missing keys, null, and [] where a map is expected.
func (c *Context) UnmarshalJSON(b []byte) error {
	var w struct {
		Scopes      []string        `json:"scopes"`
		Claims      json.RawMessage `json:"claims"`
		SubjectType *string         `json:"subject_type"`
		SubjectID   *string         `json:"subject_id"`
		Audience    *string         `json:"audience"`
		DeviceID    *string         `json:"device_id"`
		DeviceName  *string         `json:"device_name"`
		SessionID   *string         `json:"session_id"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	obj := func(raw json.RawMessage) map[string]any {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] != '{' {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		return m
	}
	val := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	*c = Context{Scopes: w.Scopes, Claims: obj(w.Claims), SubjectType: val(w.SubjectType), SubjectID: val(w.SubjectID),
		Audience: val(w.Audience), DeviceID: val(w.DeviceID), DeviceName: val(w.DeviceName),
		SessionID: val(w.SessionID), Metadata: obj(w.Metadata)}
	return nil
}

// IssueRequest turns the context into the token service request for the user
// (the host adds IPAddress and UserAgent).
func (c Context) IssueRequest(userType, userID string) token.IssueRequest {
	return token.IssueRequest{
		UserType: userType, UserID: userID, SessionID: c.SessionID, Scopes: c.Scopes, Claims: c.Claims,
		SubjectType: c.SubjectType, SubjectID: c.SubjectID, Audience: c.Audience,
		DeviceID: c.DeviceID, DeviceName: c.DeviceName,
	}
}

// Challenge is an open second-factor challenge.
type Challenge struct {
	ID, UserType, UserID, SessionID string
	Methods                         []string
	Context                         Context
	ExpiresAt                       time.Time
}

// Completion is the outcome of an answered challenge: whose it was and the
// context to issue tokens with (Context.IssueRequest).
type Completion struct {
	ChallengeID, UserType, UserID, SessionID string
	Context                                  Context
}

// MfaChallengeBroker creates, resolves and completes challenges.
type MfaChallengeBroker struct {
	o       Options
	hasTOTP func(ctx context.Context, s Subject) (bool, error)
}

func (b *MfaChallengeBroker) now(ctx context.Context) time.Time { return b.o.Clock(ctx).UTC() }

// Create opens a challenge for the subject. The session id is generated when the
// context has none. Methods is "otp", plus "totp" when the subject has a
// confirmed authenticator.
func (b *MfaChallengeBroker) Create(ctx context.Context, s Subject, c Context) (*Challenge, error) {
	if c.SessionID == "" {
		c.SessionID = token.NewUUID()
	}
	methods := []string{"otp"}
	if b.hasTOTP != nil {
		has, err := b.hasTOTP(ctx, s)
		if err != nil {
			return nil, err
		}
		if has {
			methods = append(methods, "totp")
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	now := b.now(ctx)
	rec := store.ChallengeRecord{
		ID: token.NewUUID(), UserType: s.Type, UserID: s.ID, SessionID: c.SessionID, Context: raw,
		Methods: methods, ExpiresAt: now.Add(b.o.ChallengeTTL), CreatedAt: now,
	}
	if err := b.o.Store.InsertChallenge(ctx, rec); err != nil {
		return nil, err
	}
	if err := b.o.Dispatch(ctx, events.MfaChallengeCreated{ChallengeID: rec.ID, UserType: s.Type, UserID: s.ID}); err != nil {
		return nil, err
	}
	return toChallenge(rec, c), nil
}

func toChallenge(rec store.ChallengeRecord, c Context) *Challenge {
	return &Challenge{ID: rec.ID, UserType: rec.UserType, UserID: rec.UserID, SessionID: rec.SessionID,
		Methods: rec.Methods, Context: c, ExpiresAt: rec.ExpiresAt}
}

// Resolve returns an open challenge, or ErrUnauthenticated for an unknown,
// malformed, expired or completed one.
func (b *MfaChallengeBroker) Resolve(ctx context.Context, id string) (*Challenge, error) {
	rec, err := b.o.Store.FindChallenge(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.CompletedAt != nil || !rec.ExpiresAt.After(b.now(ctx)) {
		return nil, ErrUnauthenticated
	}
	var c Context
	if err := json.Unmarshal(rec.Context, &c); err != nil {
		return nil, ErrUnauthenticated
	}
	return toChallenge(*rec, c), nil
}

// Complete marks an open challenge answered and returns its context. Exactly one
// caller wins; the others get ErrUnauthenticated. Call it from a verified answer.
func (b *MfaChallengeBroker) Complete(ctx context.Context, id string) (*Completion, error) {
	ch, err := b.Resolve(ctx, id)
	if err != nil {
		return nil, err
	}
	won, err := b.o.Store.CompleteChallenge(ctx, ch.ID, b.now(ctx))
	if err != nil {
		return nil, err
	}
	if !won {
		return nil, ErrUnauthenticated
	}
	return b.completed(ctx, ch)
}

// completed announces a completion whose store write is already done.
func (b *MfaChallengeBroker) completed(ctx context.Context, ch *Challenge) (*Completion, error) {
	if err := b.o.Dispatch(ctx, events.MfaChallengeCompleted{ChallengeID: ch.ID, UserType: ch.UserType, UserID: ch.UserID}); err != nil {
		return nil, err
	}
	return &Completion{ChallengeID: ch.ID, UserType: ch.UserType, UserID: ch.UserID, SessionID: ch.SessionID, Context: ch.Context}, nil
}

// Expire ends a challenge now.
func (b *MfaChallengeBroker) Expire(ctx context.Context, id string) error {
	return b.o.Store.ExpireChallenge(ctx, id, b.now(ctx))
}
