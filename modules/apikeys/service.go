// Package apikeys holds the API key service of sp-jwt-auth: keys of the shape
// "<prefix>_<env>_<public id>.<64 hex>" stored as an HMAC, with scopes, claims, an
// IP allowlist, an expiry policy, rotation and revocation.
package apikeys

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// ErrInvalidKey is the one failure of Validate: a malformed, unknown, revoked,
// expired or wrongly-secreted key, or a client address the allowlist refuses.
var ErrInvalidKey = errors.New("sp-jwt: the API key is invalid")

// ErrNotFound means rotation found no live key under the id.
var ErrNotFound = errors.New("sp-jwt: no live API key under that id")

// ErrNeverExpires means no expiry resolved and SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES is off.
var ErrNeverExpires = errors.New("sp-jwt: the API key would never expire (SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES is off)")

// ErrLifetimeTooLong means the requested expiry exceeds SP_JWT_API_KEY_MAX_TTL_DAYS.
var ErrLifetimeTooLong = errors.New("sp-jwt: the API key lifetime exceeds SP_JWT_API_KEY_MAX_TTL_DAYS")

// ErrInvalidAllowedIPs means an allowlist has more than 64 entries or an entry
// that is neither an IP address nor a CIDR range.
var ErrInvalidAllowedIPs = errors.New("sp-jwt: allowed_ips holds at most 64 IP addresses or CIDR ranges")

// MaxBearerBytes caps an Authorization header the guard looks at.
const MaxBearerBytes = 16 << 10

// Context describes a key to create (PHP ApiKeyContext). AllowedIPs nil allows any
// address, an empty list none.
type Context struct {
	OwnerType, OwnerID string
	Name               string
	Scopes             []string
	Claims             map[string]any
	ExpiresAt          *time.Time
	AllowedIPs         []string
	CreatedByType      string
	CreatedByID        string
}

// Key is a stored key without its secret hash.
type Key struct {
	ID, OwnerType, OwnerID, CreatedByType, CreatedByID string
	Name, Prefix, Environment, PublicID, KeyPreview    string
	Scopes                                             []string
	Claims                                             map[string]any
	AllowedIPs                                         []string
	LastUsedAt, RevokedAt, ExpiresAt                   *time.Time
	CreatedAt                                          time.Time
}

// Created is a new key: Plaintext is shown once and never stored.
type Created struct {
	Plaintext string
	Key       Key
}

// String hides the plaintext key.
func (c Created) String() string { return "apikeys.Created{id=" + c.Key.ID + "}" }

// GoString keeps %#v redacted too.
func (c Created) GoString() string { return c.String() }

// Principal is the authenticated key (PHP ApiKeyPrincipal).
type Principal struct {
	APIKeyID, OwnerType, OwnerID string
	Scopes                       []string
	Claims                       map[string]any
	ExpiresAt                    *time.Time
}

// Can reports whether the key grants the scope ("*" grants every scope).
func (p Principal) Can(scope string) bool {
	return slices.Contains(p.Scopes, "*") || slices.Contains(p.Scopes, scope)
}

// Options configure a Service (SP_JWT_API_KEY_*).
type Options struct {
	Store  store.APIKeyStore
	Hasher *token.SecretHasher

	Prefix            string // [a-z0-9]+, default spak
	Environment       string // [a-z0-9]+, default live
	DefaultTTLDays    int    // 0 = none
	MaxTTLDays        int    // 0 = no cap (the package config defaults SP_JWT_API_KEY_MAX_TTL_DAYS to 365)
	AllowNeverExpires bool
	PublicIDLength    int           // 8..64, default 16
	SecretBytes       int           // 16..64, default 32
	LastUsedInterval  time.Duration // 0 = write on every use

	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service creates and validates API keys.
type Service struct{ o Options }

func isSlug(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// New validates the options and builds the service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the API key module needs a store and a secret hasher")
	}
	if o.Prefix == "" {
		o.Prefix = "spak"
	}
	if o.Environment == "" {
		o.Environment = "live"
	}
	if !isSlug(o.Prefix) {
		return nil, errors.New("sp-jwt: the API key prefix must be lowercase letters and digits")
	}
	if !isSlug(o.Environment) {
		return nil, errors.New("sp-jwt: the API key environment must be lowercase letters and digits")
	}
	if o.PublicIDLength == 0 {
		o.PublicIDLength = 16
	}
	if o.SecretBytes == 0 {
		o.SecretBytes = 32
	}
	if o.PublicIDLength < 8 || o.PublicIDLength > 64 {
		return nil, errors.New("sp-jwt: the API key public id length must be 8 to 64")
	}
	if o.SecretBytes < 16 || o.SecretBytes > 64 {
		return nil, errors.New("sp-jwt: the API key secret must be 16 to 64 bytes")
	}
	if o.MaxTTLDays < 0 || o.DefaultTTLDays < 0 {
		return nil, errors.New("sp-jwt: the API key lifetimes must not be negative")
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

// randomPublicID is n characters of [a-z0-9] drawn uniformly (rejection sampling).
func randomPublicID(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", errors.New("sp-jwt: no randomness")
		}
		for _, b := range buf {
			if b < 252 && len(out) < n { // 252 = 36 * 7: no modulo bias
				out = append(out, alphabet[b%36])
			}
		}
	}
	return string(out), nil
}

// resolveExpiry applies SP_JWT_API_KEY_DEFAULT_TTL_DAYS, MAX_TTL_DAYS and ALLOW_NEVER_EXPIRES
// like PHP, except that a key which would never expire is refused unless the operator allowed
// it (PHP creates it).
func (s *Service) resolveExpiry(requested *time.Time, now time.Time) (*time.Time, error) {
	day := 24 * time.Hour
	var exp time.Time
	switch {
	case requested != nil:
		exp = requested.UTC()
	case s.o.DefaultTTLDays > 0:
		exp = now.Add(time.Duration(s.o.DefaultTTLDays) * day)
	case !s.o.AllowNeverExpires && s.o.MaxTTLDays > 0:
		exp = now.Add(time.Duration(s.o.MaxTTLDays) * day)
	case s.o.AllowNeverExpires:
		return nil, nil
	default:
		return nil, ErrNeverExpires
	}
	if s.o.MaxTTLDays > 0 && exp.After(now.Add(time.Duration(s.o.MaxTTLDays)*day).Add(time.Minute)) {
		return nil, ErrLifetimeTooLong
	}
	return &exp, nil
}

func keyView(r store.APIKeyRecord) Key {
	k := Key{
		ID: r.ID, OwnerType: r.OwnerType, OwnerID: r.OwnerID, CreatedByType: r.CreatedByType, CreatedByID: r.CreatedByID,
		Name: r.Name, Prefix: r.Prefix, Environment: r.Environment, PublicID: r.PublicID, KeyPreview: r.KeyPreview,
		Scopes: slices.Clone(r.Scopes), Claims: maps.Clone(r.Claims), LastUsedAt: r.LastUsedAt, RevokedAt: r.RevokedAt,
		ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt,
	}
	if r.AllowedIPs != nil {
		k.AllowedIPs = append([]string{}, r.AllowedIPs...)
	}
	return k
}

// insert builds and stores one key. attempts > 1 retries a public id collision, which only
// works outside a transaction (PostgreSQL aborts one on a unique violation).
func (s *Service) insert(ctx context.Context, c Context, expiresAt *time.Time, now time.Time, attempts int) (*Created, error) {
	for range attempts {
		publicID, err := randomPublicID(s.o.PublicIDLength)
		if err != nil {
			return nil, err
		}
		raw := make([]byte, s.o.SecretBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, errors.New("sp-jwt: no randomness")
		}
		secret := fmt.Sprintf("%x", raw)
		h := s.o.Hasher.Hash(secret)
		plaintext := s.o.Prefix + "_" + s.o.Environment + "_" + publicID + "." + secret
		rec := store.APIKeyRecord{
			ID: token.NewUUID(), OwnerType: c.OwnerType, OwnerID: c.OwnerID, CreatedByType: c.CreatedByType, CreatedByID: c.CreatedByID,
			Name: c.Name, Prefix: s.o.Prefix, Environment: s.o.Environment, PublicID: publicID, SecretHash: h.Hash, HashKeyID: h.KeyID,
			KeyPreview: plaintext[:min(18, len(plaintext))] + "..." + plaintext[len(plaintext)-4:],
			Scopes:     slices.Clone(c.Scopes), Claims: maps.Clone(c.Claims), ExpiresAt: expiresAt, CreatedAt: now,
		}
		if c.AllowedIPs != nil {
			rec.AllowedIPs = append([]string{}, c.AllowedIPs...)
		}
		if err := s.o.Store.InsertAPIKey(ctx, rec); err != nil {
			if errors.Is(err, store.ErrDuplicate) {
				continue
			}
			return nil, err
		}
		return &Created{Plaintext: plaintext, Key: keyView(rec)}, nil
	}
	return nil, errors.New("sp-jwt: could not find a free API key public id")
}

func validateContext(c Context) error {
	switch {
	case c.OwnerType == "" || c.OwnerID == "" || c.Name == "":
		return errors.New("sp-jwt: an API key needs an owner type, an owner id and a name")
	case len(c.OwnerID) > 64 || len(c.CreatedByID) > 64:
		return errors.New("sp-jwt: an API key owner id is at most 64 bytes")
	}
	return ValidateAllowedIPs(c.AllowedIPs)
}

// Create stores a new key and returns its plaintext once: only the HMAC of the secret is
// stored. The expiry follows SP_JWT_API_KEY_* (see resolveExpiry); an allowlist is checked.
func (s *Service) Create(ctx context.Context, c Context) (*Created, error) {
	if err := validateContext(c); err != nil {
		return nil, err
	}
	now := s.now(ctx)
	exp, err := s.resolveExpiry(c.ExpiresAt, now)
	if err != nil {
		return nil, err
	}
	k, err := s.insert(ctx, c, exp, now, 3)
	if err != nil {
		return nil, err
	}
	if err := s.o.Dispatch(ctx, events.ApiKeyCreated{KeyID: k.Key.ID, OwnerType: k.Key.OwnerType, OwnerID: k.Key.OwnerID}); err != nil {
		return nil, err
	}
	return k, nil
}

type parsedKey struct{ prefix, environment, publicID, secret string }

// parseKey reads "<prefix>_<env>_<public id>.<hex secret>": three [a-z0-9] parts, a public id
// of at most 64 characters, an even number (32..128) of lowercase hex digits. Anything else,
// a JWT or a device credential included, is malformed.
func parseKey(k string) (parsedKey, bool) {
	if len(k) > MaxBearerBytes {
		return parsedKey{}, false
	}
	head, secret, found := strings.Cut(k, ".")
	parts := strings.Split(head, "_")
	if !found || len(parts) != 3 || len(parts[2]) > 64 || len(secret) < 32 || len(secret) > 128 || len(secret)%2 != 0 {
		return parsedKey{}, false
	}
	for _, p := range parts {
		if !isSlug(p) {
			return parsedKey{}, false
		}
	}
	for i := 0; i < len(secret); i++ {
		if c := secret[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return parsedKey{}, false
		}
	}
	return parsedKey{parts[0], parts[1], parts[2], secret}, true
}

// Validate authenticates a presented key from the client address ip ("" when unknown). Every
// refusal is the one ErrInvalidKey and costs one HMAC; the comparison is constant time. A
// key with an allowlist needs a known address inside it.
func (s *Service) Validate(ctx context.Context, plaintext, ip string) (*Principal, error) {
	h := s.o.Hasher
	pk, ok := parseKey(plaintext)
	if !ok {
		h.DummyVerify()
		return nil, ErrInvalidKey
	}
	rec, err := s.o.Store.FindAPIKeyByPublicID(ctx, pk.publicID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		h.DummyVerify()
		return nil, ErrInvalidKey
	}
	now := s.now(ctx)
	// The secret is compared whatever the row's state, so the time tells nothing.
	secretOK := h.Verify(pk.secret, rec.SecretHash, rec.HashKeyID)
	if !secretOK || rec.Prefix != pk.prefix || rec.Environment != pk.environment || rec.RevokedAt != nil ||
		rec.ExpiresAt != nil && !rec.ExpiresAt.After(now) || !IPAllowed(rec.AllowedIPs, ip) {
		return nil, ErrInvalidKey
	}
	if i := s.o.LastUsedInterval; i <= 0 || rec.LastUsedAt == nil || !rec.LastUsedAt.After(now.Add(-i)) {
		// A failed last_used_at write never fails the request.
		_ = s.o.Store.TouchAPIKey(ctx, rec.ID, now)
	}
	if err := s.o.Dispatch(ctx, events.ApiKeyUsed{KeyID: rec.ID, OwnerType: rec.OwnerType, OwnerID: rec.OwnerID}); err != nil {
		return nil, err
	}
	return &Principal{
		APIKeyID: rec.ID, OwnerType: rec.OwnerType, OwnerID: rec.OwnerID, Scopes: slices.Clone(rec.Scopes),
		Claims: maps.Clone(rec.Claims), ExpiresAt: rec.ExpiresAt,
	}, nil
}

// Rotate revokes a live key and creates its successor with the same owner, name, scopes,
// claims, allowlist and creator, and the same expires_at (a rotation never extends a
// lifetime; a key without an expiry gets the policy's). One winner among concurrent callers.
// A revoked, expired or unknown key is ErrNotFound: rotating it would bring a dead key back.
func (s *Service) Rotate(ctx context.Context, id string) (*Created, error) {
	if !token.IsUUID(id) {
		return nil, ErrNotFound
	}
	old, err := s.o.Store.FindAPIKey(ctx, id)
	if err != nil {
		return nil, err
	}
	now := s.now(ctx)
	if old == nil || old.RevokedAt != nil || old.ExpiresAt != nil && !old.ExpiresAt.After(now) {
		return nil, ErrNotFound
	}
	exp := old.ExpiresAt
	if exp == nil {
		if exp, err = s.resolveExpiry(nil, now); err != nil {
			return nil, err
		}
	}
	c := Context{
		OwnerType: old.OwnerType, OwnerID: old.OwnerID, Name: old.Name, Scopes: old.Scopes, Claims: old.Claims,
		AllowedIPs: old.AllowedIPs, CreatedByType: old.CreatedByType, CreatedByID: old.CreatedByID,
	}
	var created *Created
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		won, err := s.o.Store.RevokeAPIKey(ctx, id, now)
		if err != nil {
			return err
		}
		if !won {
			return ErrNotFound
		}
		created, err = s.insert(ctx, c, exp, now, 1)
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, e := range []any{
		events.ApiKeyRevoked{KeyID: id},
		events.ApiKeyCreated{KeyID: created.Key.ID, OwnerType: created.Key.OwnerType, OwnerID: created.Key.OwnerID},
		events.ApiKeyRotated{OldKeyID: id, NewKeyID: created.Key.ID},
	} {
		if err := s.o.Dispatch(ctx, e); err != nil {
			return nil, err
		}
	}
	return created, nil
}

// Revoke revokes one key; an unknown or already revoked key is a no-op.
func (s *Service) Revoke(ctx context.Context, id string) error {
	won, err := s.o.Store.RevokeAPIKey(ctx, id, s.now(ctx))
	if err != nil || !won {
		return err
	}
	return s.o.Dispatch(ctx, events.ApiKeyRevoked{KeyID: id})
}

// RevokeForOwner revokes every live key of an owner and returns how many this call revoked.
func (s *Service) RevokeForOwner(ctx context.Context, ownerType, ownerID string) (int, error) {
	ids, err := s.o.Store.LiveAPIKeyIDs(ctx, ownerType, ownerID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		won, err := s.o.Store.RevokeAPIKey(ctx, id, s.now(ctx))
		if err != nil {
			return n, err
		}
		if won {
			n++
			if err := s.o.Dispatch(ctx, events.ApiKeyRevoked{KeyID: id}); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// List returns the owner's keys, newest first, without any secret.
func (s *Service) List(ctx context.Context, ownerType, ownerID string) ([]Key, error) {
	rows, err := s.o.Store.ListAPIKeys(ctx, ownerType, ownerID)
	if err != nil {
		return nil, err
	}
	out := make([]Key, len(rows))
	for i, r := range rows {
		out[i] = keyView(r)
	}
	return out, nil
}
