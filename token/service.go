// Package token issues, validates, rotates and revokes access JWTs and opaque
// refresh tokens over a store.TokenStore.
package token

import (
	"context"
	"errors"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// ReuseMode is what happens when a revoked refresh token is replayed with its
// correct secret.
type ReuseMode string

// Reuse modes. revoke_all is an alias of revoke_user.
const (
	ReuseSession ReuseMode = "revoke_session"
	ReuseUser    ReuseMode = "revoke_user"
	ReuseNone    ReuseMode = "none"
)

// ParseReuseMode maps SP_JWT_REUSE_DETECTION to a mode ("" is the default,
// revoke_session). Unknown values are refused.
func ParseReuseMode(s string) (ReuseMode, error) {
	switch s {
	case "", "revoke_session":
		return ReuseSession, nil
	case "revoke_user", "revoke_all":
		return ReuseUser, nil
	case "none":
		return ReuseNone, nil
	}
	return "", errors.New("sp-jwt: SP_JWT_REUSE_DETECTION must be revoke_session, revoke_user (alias revoke_all) or none")
}

// Options configure a Service.
type Options struct {
	Store  store.TokenStore
	Keys   *signing.Repository
	Hasher *SecretHasher

	Issuer           string
	Audience         string
	AccessTTL        time.Duration
	RefreshTTL       time.Duration
	ClockSkewSeconds int
	Reuse            ReuseMode
	LastUsedInterval time.Duration

	// Clock defaults to date.Now (UTC, honors the test clock); Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
	// CheckUser, when set, runs on every rotation (a deleted or blocked subject
	// must not keep refreshing); returning an error refuses the rotation.
	CheckUser func(ctx context.Context, userType, userID string) error
	// NewDevice, when set, runs for every new login (an Issue without a session id),
	// before the new rows are written, and reports whether the subject signs in from
	// a device it never used (SP_JWT_NEW_DEVICE_EVENT). A true answer dispatches
	// events.NewDeviceLogin after TokenIssued.
	NewDevice func(ctx context.Context, q DeviceLookup) (bool, error)
}

// DeviceLookup is what NewDevice sees: the stored (truncated) values of the login.
type DeviceLookup struct {
	UserType, UserID, DeviceID, IPAddress, UserAgent string
}

// Service is the token service. It is safe for concurrent use.
type Service struct {
	o        Options
	signer   *signing.Signer
	verifier *signing.Verifier
	skew     time.Duration
}

// NewService validates options and builds the service.
func NewService(o Options) (*Service, error) {
	if o.Store == nil || o.Keys == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the token service needs a store, signing keys and a hasher")
	}
	if o.AccessTTL <= 0 || o.RefreshTTL <= 0 {
		return nil, errors.New("sp-jwt: token lifetimes must be positive")
	}
	if o.Reuse == "" {
		o.Reuse = ReuseSession
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	skew := max(0, o.ClockSkewSeconds)
	return &Service{
		o: o, signer: signing.NewSigner(o.Keys), verifier: signing.NewVerifier(o.Keys, skew),
		skew: time.Duration(skew) * time.Second,
	}, nil
}

func (s *Service) now(ctx context.Context) time.Time { return s.o.Clock(ctx).UTC() }

// IssueRequest describes a new session's tokens. SessionID is empty for a new login.
type IssueRequest struct {
	UserType    string
	UserID      string
	SessionID   string
	Scopes      []string
	Claims      map[string]any
	SubjectType string
	SubjectID   string
	Audience    string
	DeviceID    string
	DeviceName  string
	IPAddress   string
	UserAgent   string
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Issue creates an access row, a refresh row and the signed JWT in one
// transaction and dispatches TokenIssued (after the outermost commit).
func (s *Service) Issue(ctx context.Context, r IssueRequest) (*TokenPair, error) {
	if r.UserType == "" || r.UserID == "" {
		return nil, errors.New("sp-jwt: issuing a token needs a user type and id")
	}
	if err := CheckCustomClaims(r.Claims); err != nil {
		return nil, err
	}
	var pair *TokenPair
	err := s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		p, err := s.mint(ctx, r, s.now(ctx))
		pair = p
		return err
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

func (s *Service) mint(ctx context.Context, r IssueRequest, now time.Time) (*TokenPair, error) {
	accessID, refreshID := NewUUID(), NewUUID()
	sessionID := r.SessionID
	isNewLogin := sessionID == ""
	if isNewLogin {
		sessionID = NewUUID()
	}
	ip, ua := truncate(r.IPAddress, 45), truncate(r.UserAgent, 1000)
	unknownDevice := false
	if isNewLogin && s.o.NewDevice != nil {
		var err error
		if unknownDevice, err = s.o.NewDevice(ctx, DeviceLookup{
			UserType: r.UserType, UserID: r.UserID, DeviceID: r.DeviceID, IPAddress: ip, UserAgent: ua,
		}); err != nil {
			return nil, err
		}
	}
	audience := r.Audience
	if audience == "" {
		audience = s.o.Audience
	}
	key, err := s.o.Keys.Active()
	if err != nil {
		return nil, err
	}
	secret, err := NewRefreshSecret()
	if err != nil {
		return nil, err
	}
	hashed := s.o.Hasher.Hash(secret)
	accessExp, refreshExp := now.Add(s.o.AccessTTL), now.Add(s.o.RefreshTTL)
	scopes := slices.Clone(r.Scopes)
	if scopes == nil {
		scopes = []string{}
	}

	claims := AccessClaims{
		Issuer: s.o.Issuer, Audience: audience, Subject: r.UserID,
		IssuedAt: now.Unix(), NotBefore: now.Unix(), ExpiresAt: accessExp.Unix(),
		ID: accessID, SessionID: sessionID, Scopes: scopes, Extra: r.Claims,
	}
	if r.SubjectType != "" && r.SubjectID != "" {
		claims.SubjectRef = &SubjectRef{Type: r.SubjectType, ID: r.SubjectID}
	}
	jwt, err := s.signer.Sign(claims)
	if err != nil {
		return nil, err
	}

	if err := s.o.Store.InsertAccess(ctx, store.AccessRecord{
		ID: accessID, UserType: r.UserType, UserID: r.UserID, SessionID: sessionID,
		DeviceID: r.DeviceID, DeviceName: r.DeviceName, SubjectType: r.SubjectType, SubjectID: r.SubjectID,
		Scopes: scopes, Claims: r.Claims, Issuer: s.o.Issuer, Audience: audience, KeyID: key.KID,
		IPAddress: ip, UserAgent: ua,
		ExpiresAt: accessExp, CreatedAt: now,
	}); err != nil {
		return nil, err
	}
	if err := s.o.Store.InsertRefresh(ctx, store.RefreshRecord{
		ID: refreshID, AccessTokenID: accessID, UserType: r.UserType, UserID: r.UserID, SessionID: sessionID,
		SecretHash: hashed.Hash, HashKeyID: hashed.KeyID, Scopes: scopes, Claims: r.Claims,
		ExpiresAt: refreshExp, CreatedAt: now,
	}); err != nil {
		return nil, err
	}
	if err := s.o.Dispatch(ctx, events.TokenIssued{
		UserType: r.UserType, UserID: r.UserID, AccessTokenID: accessID, RefreshTokenID: refreshID, SessionID: sessionID,
	}); err != nil {
		return nil, err
	}
	if unknownDevice {
		if err := s.o.Dispatch(ctx, events.NewDeviceLogin{
			UserType: r.UserType, UserID: r.UserID, AccessTokenID: accessID, SessionID: sessionID,
			DeviceID: r.DeviceID, DeviceName: r.DeviceName, IPAddress: ip, UserAgent: ua,
		}); err != nil {
			return nil, err
		}
	}
	return &TokenPair{
		AccessToken: jwt, RefreshToken: FormatRefresh(refreshID, secret),
		AccessExpiresAt: accessExp, RefreshExpiresAt: refreshExp,
		AccessTokenID: accessID, RefreshTokenID: refreshID, SessionID: sessionID,
	}, nil
}

// Validated is a verified access token with its stored row.
type Validated struct {
	Claims AccessClaims
	Record store.AccessRecord
}

// ValidateAccess verifies the JWT (algorithm, key, signature, times), checks iss
// and aud, then the stored row: it must exist, be live and unexpired (plus skew)
// and agree on sub, sid and scopes. Every refusal is ErrUnauthenticated. A failed
// last_used_at write never fails the request.
func (s *Service) ValidateAccess(ctx context.Context, jwt string) (*Validated, error) {
	now := s.now(ctx)
	raw, err := s.verifier.Verify(jwt, now)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	c, err := ParseAccessClaims(raw)
	if err != nil || c.Issuer != s.o.Issuer || (s.o.Audience != "" && c.Audience != s.o.Audience) {
		return nil, ErrUnauthenticated
	}
	rec, err := s.o.Store.FindAccess(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.RevokedAt != nil || !rec.ExpiresAt.Add(s.skew).After(now) ||
		rec.UserID != c.Subject || rec.SessionID != c.SessionID || !slices.Equal(rec.Scopes, c.Scopes) {
		return nil, ErrUnauthenticated
	}
	if LastUsedDue(rec.LastUsedAt, s.o.LastUsedInterval, now) {
		if err := s.o.Store.TouchAccess(ctx, rec.ID, now); err == nil {
			rec.LastUsedAt = &now
		}
	}
	return &Validated{Claims: c, Record: *rec}, nil
}

// LastUsedDue reports whether last_used_at should be written now: always for an
// interval <= 0 or a never-used token, else once the interval has passed (the
// boundary included). A last use in the future is not due.
func LastUsedDue(last *time.Time, interval time.Duration, now time.Time) bool {
	if interval <= 0 || last == nil {
		return true
	}
	return !last.After(now.Add(-interval))
}

// RotateOption adjusts a rotation.
type RotateOption func(*rotateOptions)

type rotateOptions struct{ ip, ua string }

// WithMeta records the caller's IP address and user agent on the new access row.
func WithMeta(ip, userAgent string) RotateOption {
	return func(o *rotateOptions) { o.ip, o.ua = ip, userAgent }
}

// Rotate exchanges a refresh token for a new pair in one transaction. The order
// is the security contract: parse, look up (an unknown id still costs one dummy
// HMAC), verify the secret in constant time, expiry, then reuse detection and
// finally the single-winner claim (a conditional UPDATE: one concurrent caller
// wins, the rest are refused). Unknown, malformed, expired and wrongly-secreted
// tokens are indistinguishable. A replay of a revoked row with the right secret
// dispatches RefreshTokenReuseDetected and applies the reuse mode; a wrong secret
// revokes nothing and dispatches nothing.
func (s *Service) Rotate(ctx context.Context, refreshToken string, opts ...RotateOption) (*TokenPair, error) {
	var ro rotateOptions
	for _, o := range opts {
		o(&ro)
	}
	id, secret, err := ParseRefresh(refreshToken)
	if err != nil {
		s.o.Hasher.DummyVerify()
		return nil, ErrUnauthenticated
	}
	var pair *TokenPair
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		pair = nil
		row, err := s.o.Store.FindRefresh(ctx, id, true)
		if err != nil {
			return err
		}
		if row == nil {
			s.o.Hasher.DummyVerify()
			return nil
		}
		if !s.o.Hasher.Verify(secret, row.SecretHash, row.HashKeyID) {
			return nil
		}
		now := s.now(ctx)
		if !row.ExpiresAt.After(now) {
			return nil
		}
		if row.RevokedAt != nil {
			return s.reuseDetected(ctx, row, now)
		}
		if s.o.CheckUser != nil {
			if err := s.o.CheckUser(ctx, row.UserType, row.UserID); err != nil {
				return nil
			}
		}
		won, err := s.o.Store.ClaimRefresh(ctx, row.ID, now)
		if err != nil {
			return err
		}
		if !won {
			return s.reuseDetected(ctx, row, now)
		}
		old, err := s.o.Store.FindAccess(ctx, row.AccessTokenID)
		if err != nil {
			return err
		}
		req := IssueRequest{
			UserType: row.UserType, UserID: row.UserID, SessionID: row.SessionID,
			Scopes: row.Scopes, Claims: row.Claims, IPAddress: ro.ip, UserAgent: ro.ua,
		}
		if old != nil {
			if err := s.o.Store.RevokeAccess(ctx, old.ID, now); err != nil {
				return err
			}
			req.SubjectType, req.SubjectID, req.Audience = old.SubjectType, old.SubjectID, old.Audience
			req.DeviceID, req.DeviceName = old.DeviceID, old.DeviceName
		}
		next, err := s.mint(ctx, req, now)
		if err != nil {
			return err
		}
		if err := s.o.Store.LinkReplacement(ctx, row.ID, next.RefreshTokenID); err != nil {
			return err
		}
		if err := s.o.Dispatch(ctx, events.TokenRefreshed{
			UserType: row.UserType, UserID: row.UserID, PreviousRefreshTokenID: row.ID,
			RefreshTokenID: next.RefreshTokenID, AccessTokenID: next.AccessTokenID, SessionID: next.SessionID,
		}); err != nil {
			return err
		}
		pair = next
		return nil
	})
	if err != nil {
		return nil, err
	}
	if pair == nil {
		return nil, ErrUnauthenticated
	}
	return pair, nil
}

// reuseDetected runs only after the secret verified, inside the rotation's
// transaction, so it commits (the caller then answers unauthenticated).
func (s *Service) reuseDetected(ctx context.Context, row *store.RefreshRecord, now time.Time) error {
	if err := s.o.Dispatch(ctx, events.RefreshTokenReuseDetected{
		RefreshTokenID: row.ID, SessionID: row.SessionID, UserType: row.UserType, UserID: row.UserID,
	}); err != nil {
		return err
	}
	switch s.o.Reuse {
	case ReuseUser:
		return s.o.Store.RevokeSubject(ctx, row.UserType, row.UserID, "", now)
	case ReuseSession:
		if err := s.o.Store.RevokeSession(ctx, row.SessionID, now); err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.SessionRevoked{SessionID: row.SessionID})
	}
	return nil
}

// RevokeSession revokes every live access and refresh row of the session and
// dispatches SessionRevoked (once per call, also when nothing was live).
func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	return s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		if err := s.o.Store.RevokeSession(ctx, sessionID, s.now(ctx)); err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.SessionRevoked{SessionID: sessionID})
	})
}

// RevokeSessionByRefreshToken revokes the token's session whether or not the
// token is already revoked or expired (logout is idempotent) but only when the
// secret verifies. It reports false for a malformed, unknown or wrongly-secreted
// token, revoking and dispatching nothing.
func (s *Service) RevokeSessionByRefreshToken(ctx context.Context, refreshToken string) (bool, error) {
	id, secret, err := ParseRefresh(refreshToken)
	if err != nil {
		s.o.Hasher.DummyVerify()
		return false, nil
	}
	row, err := s.o.Store.FindRefresh(ctx, id, false)
	if err != nil {
		return false, err
	}
	if row == nil {
		s.o.Hasher.DummyVerify()
		return false, nil
	}
	if !s.o.Hasher.Verify(secret, row.SecretHash, row.HashKeyID) {
		return false, nil
	}
	return true, s.RevokeSession(ctx, row.SessionID)
}

// RevokeAllForSubject revokes every session of a subject, except exceptSession
// when set, and dispatches AllUserTokensRevoked.
func (s *Service) RevokeAllForSubject(ctx context.Context, userType, userID, exceptSession string) error {
	return s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		if err := s.o.Store.RevokeSubject(ctx, userType, userID, exceptSession, s.now(ctx)); err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.AllUserTokensRevoked{UserType: userType, UserID: userID})
	})
}

// RevokeAccessToken revokes one access token and the refresh tokens issued with
// it, and dispatches TokenRevoked.
func (s *Service) RevokeAccessToken(ctx context.Context, jti string) error {
	return s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		if err := s.o.Store.RevokeByAccessToken(ctx, jti, s.now(ctx)); err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.TokenRevoked{AccessTokenID: jti})
	})
}
