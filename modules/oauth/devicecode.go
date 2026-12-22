package oauth

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"

	"go.laravel.com/rate"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// userCodeAlphabet is consonants only (no accidental words) without look-alikes.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// maxInterval caps the polling interval that slow_down grows (RFC 8628 3.5 leaves it open).
const maxInterval = 300

// userCodeWindow is how long wrong user codes count against a guesser.
const userCodeWindow = 15 * time.Minute

// DeviceAuthorization is the answer to a device authorization request (RFC 8628 3.2).
type DeviceAuthorization struct {
	DeviceCode, UserCode, VerificationURI, VerificationURIComplete string
	ExpiresIn, Interval                                            int
}

func (d DeviceAuthorization) String() string { return "oauth.DeviceAuthorization{}" }

// GoString keeps %#v redacted too.
func (d DeviceAuthorization) GoString() string { return d.String() }

func (s *Service) deviceEnabled() error {
	if !s.o.Device.Enabled {
		return unsupportedGrant()
	}
	return nil
}

func generateUserCode() (string, error) {
	out := make([]byte, 0, 8)
	buf := make([]byte, 16)
	for len(out) < 8 {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b < 240 && len(out) < 8 { // 240 = 12 * 20: no modulo bias
				out = append(out, userCodeAlphabet[int(b)%len(userCodeAlphabet)])
			}
		}
	}
	return string(out), nil
}

// normalizeUserCode reduces a typed user code (any case, with a dash or spaces) to its 8
// letters, or "" when it cannot be one.
func normalizeUserCode(in string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(in) {
		if r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		}
	}
	if b.Len() != 8 {
		return ""
	}
	return b.String()
}

// DeviceAuthorization handles POST /oauth/device_authorization (RFC 8628 3.1): the device keeps
// the device code and polls the token endpoint; the user is shown the user code and the URI.
// Only HMACs of the codes are stored.
func (s *Service) DeviceAuthorization(ctx context.Context, c Credentials, p Params) (*DeviceAuthorization, error) {
	if err := s.deviceEnabled(); err != nil {
		return nil, err
	}
	client, err := s.authenticate(ctx, c, GrantDeviceCode)
	if err != nil {
		return nil, err
	}
	scopes, err := s.scopesForClient(client, parseScopes(p.Get("scope")))
	if err != nil {
		return nil, err
	}
	publicID, secret, deviceCode, err := opaque("spdc")
	if err != nil {
		return nil, err
	}
	userCode, err := generateUserCode()
	if err != nil {
		return nil, err
	}
	h := s.o.Hasher.Hash(secret)
	now := s.now(ctx)
	ttl := s.o.Device.TTL
	err = s.o.Store.InsertOAuthDeviceCode(ctx, store.OAuthDeviceCodeRecord{
		ID: token.NewUUID(), ClientID: client.ID, DevicePublicID: publicID, DeviceSecretHash: h.Hash,
		UserCodeHash: s.o.Hasher.Hash(userCode).Hash, HashKeyID: h.KeyID, Scopes: scopes, Status: store.DeviceCodePending,
		IntervalSeconds: s.o.Device.Interval, ExpiresAt: now.Add(ttl), CreatedAt: now,
	})
	if err != nil {
		return nil, err
	}
	formatted := userCode[:4] + "-" + userCode[4:]
	uri := s.o.Device.VerificationURI
	sep := "?"
	if strings.Contains(uri, "?") {
		sep = "&"
	}
	return &DeviceAuthorization{
		DeviceCode: deviceCode, UserCode: formatted, VerificationURI: uri, VerificationURIComplete: uri + sep + "user_code=" + formatted,
		ExpiresIn: int(ttl.Seconds()), Interval: s.o.Device.Interval,
	}, nil
}

// DeviceCodeRequest is what the verification page shows.
type DeviceCodeRequest struct {
	Client    Client
	Scopes    []string
	ExpiresAt time.Time
}

func throttleName(key string) string {
	if key == "" {
		key = "unknown"
	}
	return "sp-jwt-oauth-device:" + key
}

func (s *Service) userCodeLimit() rate.Limit {
	return rate.Per(s.o.Device.MaxUserCodeAttempts, userCodeWindow)
}

// checkThrottle refuses a guesser who has missed too often. Only misses are counted; a hit is
// never counted back, so a valid code of one's own cannot reset the count.
func (s *Service) checkThrottle(ctx context.Context, key string) error {
	_, err := rate.Check(ctx, throttleName(key), s.userCodeLimit())
	if _, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return invalidGrant("Too many attempts. Try again later.")
	}
	return err
}

func (s *Service) pendingByUserCode(ctx context.Context, userCode string, lock bool) (*store.OAuthDeviceCodeRecord, error) {
	n := normalizeUserCode(userCode)
	if n == "" {
		return nil, nil
	}
	return s.o.Store.FindPendingOAuthDeviceCode(ctx, s.o.Hasher.Hash(n).Hash, s.now(ctx), lock)
}

func (s *Service) missed(ctx context.Context, key string) error {
	if err := rate.Hit(ctx, throttleName(key), s.userCodeLimit()); err != nil {
		return err
	}
	return invalidGrant("The code is invalid or has expired.")
}

// ResolveDeviceUserCode looks a typed user code up for the verification page. A wrong or
// expired code is a generic invalid_grant; repeated misses from one throttle key (the signed-in
// user, or the client address) are refused for a while.
func (s *Service) ResolveDeviceUserCode(ctx context.Context, userCode, throttleKey string) (*DeviceCodeRequest, error) {
	if err := s.deviceEnabled(); err != nil {
		return nil, err
	}
	if err := s.checkThrottle(ctx, throttleKey); err != nil {
		return nil, err
	}
	rec, err := s.pendingByUserCode(ctx, userCode, false)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, s.missed(ctx, throttleKey)
	}
	client, err := s.findActiveClient(ctx, rec.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, invalidGrant("The code is invalid or has expired.")
	}
	return &DeviceCodeRequest{Client: clientOf(client), Scopes: slices.Clone(rec.Scopes), ExpiresAt: rec.ExpiresAt}, nil
}

// decide moves a pending code to approved or denied under its row lock.
func (s *Service) decide(ctx context.Context, userCode, throttleKey string, f func(rec *store.OAuthDeviceCodeRecord) (status string, u User, scopes []string, err error)) (*store.OAuthDeviceCodeRecord, string, error) {
	if err := s.deviceEnabled(); err != nil {
		return nil, "", err
	}
	if err := s.checkThrottle(ctx, throttleKey); err != nil {
		return nil, "", err
	}
	var rec *store.OAuthDeviceCodeRecord
	var status string
	missed := false
	err := s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		rec, status, missed = nil, "", false
		r, err := s.pendingByUserCode(ctx, userCode, true)
		if err != nil {
			return err
		}
		if r == nil {
			missed = true
			return nil
		}
		st, u, scopes, err := f(r)
		if err != nil {
			return err
		}
		won, err := s.o.Store.DecideOAuthDeviceCode(ctx, r.ID, st, u.Type, u.ID, scopes, s.now(ctx))
		if err != nil {
			return err
		}
		if !won {
			missed = true
			return nil
		}
		rec, status = r, st
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if missed {
		return nil, "", s.missed(ctx, throttleKey)
	}
	return rec, status, nil
}

// ApproveDeviceCode approves the device request for the user. The approver may narrow the
// scope through scopes (nil keeps the device's), never widen it. A device subject cannot approve.
func (s *Service) ApproveDeviceCode(ctx context.Context, userCode string, u User, scopes []string, throttleKey string) error {
	if u.isDevice() || u.Type == "" || u.ID == "" {
		return invalidRequest("An authorization needs a user.")
	}
	rec, _, err := s.decide(ctx, userCode, throttleKey, func(r *store.OAuthDeviceCodeRecord) (string, User, []string, error) {
		granted := slices.Clone(r.Scopes)
		if scopes != nil {
			for _, sc := range scopes {
				if !slices.Contains(r.Scopes, sc) {
					return "", User{}, nil, invalidScope("OAuth scope is not allowed for this request.")
				}
			}
			granted = slices.Compact(slices.Clone(scopes))
		}
		return store.DeviceCodeApproved, u, granted, nil
	})
	if err != nil {
		return err
	}
	return s.o.Dispatch(ctx, events.OAuthDeviceCodeApproved{DeviceCodeID: rec.ID, ClientID: rec.ClientID, UserType: u.Type, UserID: u.ID})
}

// DenyDeviceCode refuses the device request: the device's next poll is access_denied.
func (s *Service) DenyDeviceCode(ctx context.Context, userCode, throttleKey string) error {
	rec, _, err := s.decide(ctx, userCode, throttleKey, func(*store.OAuthDeviceCodeRecord) (string, User, []string, error) {
		return store.DeviceCodeDenied, User{}, nil, nil
	})
	if err != nil {
		return err
	}
	return s.o.Dispatch(ctx, events.OAuthDeviceCodeDenied{DeviceCodeID: rec.ID, ClientID: rec.ClientID})
}

// deviceCodeGrant is RFC 8628 3.4: the device polls with its device code. Not approved yet is
// authorization_pending; polling faster than the interval is slow_down and the interval grows
// by 5 seconds (up to 300); a refusal is access_denied; an old code is expired_token; an
// approved code gives tokens once. The outcome is decided under a row lock and committed
// before an error is returned, so the poll bookkeeping survives the refusal.
func (s *Service) deviceCodeGrant(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	if err := s.deviceEnabled(); err != nil {
		return nil, err
	}
	client, err := s.authenticate(ctx, c, GrantDeviceCode)
	if err != nil {
		return nil, err
	}
	code := p.Get("device_code")
	if code == "" {
		return nil, invalidRequest("device_code is required.")
	}
	publicID, secret, ok := parseToken(code)
	if !ok {
		s.o.Hasher.DummyVerify()
		return nil, invalidGrant("The device code is invalid.")
	}
	// Checked before the transaction, so a refused resource does not consume the approval.
	resource, err := s.resolveResource(p.Get("resource"))
	if err != nil {
		return nil, err
	}
	var res *TokenResponse
	var outcome *Error
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		res, outcome = nil, nil
		now := s.now(ctx)
		rec, err := s.o.Store.FindOAuthDeviceCode(ctx, publicID, true)
		if err != nil {
			return err
		}
		if rec == nil {
			s.o.Hasher.DummyVerify()
			outcome = invalidGrant("The device code is invalid.")
			return nil
		}
		if rec.ClientID != client.ID || rec.ConsumedAt != nil || !s.o.Hasher.Verify(secret, rec.DeviceSecretHash, rec.HashKeyID) {
			outcome = invalidGrant("The device code is invalid.")
			return nil
		}
		if !now.Before(rec.ExpiresAt) {
			outcome = oerr(400, "expired_token", "The device code has expired.")
			return nil
		}
		if rec.LastPolledAt != nil && now.Sub(*rec.LastPolledAt).Abs() < time.Duration(rec.IntervalSeconds)*time.Second {
			if err := s.o.Store.PollOAuthDeviceCode(ctx, rec.ID, min(maxInterval, rec.IntervalSeconds+5), now); err != nil {
				return err
			}
			outcome = oerr(400, "slow_down", "Polling too fast; wait longer between requests.")
			return nil
		}
		switch rec.Status {
		case store.DeviceCodeDenied:
			if _, err := s.o.Store.ConsumeOAuthDeviceCode(ctx, rec.ID, now); err != nil {
				return err
			}
			outcome = oerr(400, "access_denied", "The user denied the request.")
		case store.DeviceCodeApproved:
			won, err := s.o.Store.ConsumeOAuthDeviceCode(ctx, rec.ID, now)
			if err != nil {
				return err
			}
			if !won {
				outcome = invalidGrant("The device code is invalid.")
				return nil
			}
			res, err = s.issuePair(ctx, client, GrantDeviceCode, rec.Scopes, nil, userRef{rec.UserType, rec.UserID}, "", resource)
			return err
		default:
			if err := s.o.Store.PollOAuthDeviceCode(ctx, rec.ID, 0, now); err != nil {
				return err
			}
			outcome = oerr(400, "authorization_pending", "The user has not approved the request yet.")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if outcome != nil {
		return nil, outcome
	}
	return res, nil
}
