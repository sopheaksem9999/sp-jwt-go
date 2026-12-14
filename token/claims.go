package token

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// reserved are the claim names the package sets itself; custom claims named like
// them are refused at issue time.
var reserved = []string{"iss", "aud", "sub", "iat", "nbf", "exp", "jti", "sid", "scopes", "subject"}

// ErrReservedClaim is wrapped by the error Issue returns for a reserved custom claim.
var ErrReservedClaim = errors.New("sp-jwt: reserved claim name")

// SubjectRef is the optional {"type","id"} claim.
type SubjectRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AccessClaims is the exact access JWT payload of the contract: sub is always a
// string, jti and sid are UUIDs, aud is omitted when empty and custom claims are
// flattened at the top level.
type AccessClaims struct {
	Issuer     string
	Audience   string
	Subject    string
	IssuedAt   int64
	NotBefore  int64
	ExpiresAt  int64
	ID         string // jti
	SessionID  string // sid
	Scopes     []string
	SubjectRef *SubjectRef
	Extra      map[string]any
}

// MarshalJSON writes iss, aud, sub, iat, nbf, exp, jti, sid, scopes, subject and
// then the custom claims (sorted).
func (c AccessClaims) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	put := func(k string, v any) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteByte(':')
		b.Write(raw)
		return nil
	}
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	steps := []struct {
		k    string
		v    any
		skip bool
	}{
		{"iss", c.Issuer, false}, {"aud", c.Audience, c.Audience == ""}, {"sub", c.Subject, false},
		{"iat", c.IssuedAt, false}, {"nbf", c.NotBefore, false}, {"exp", c.ExpiresAt, false},
		{"jti", c.ID, false}, {"sid", c.SessionID, false}, {"scopes", scopes, false},
		{"subject", c.SubjectRef, c.SubjectRef == nil},
	}
	for _, s := range steps {
		if s.skip {
			continue
		}
		if err := put(s.k, s.v); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(c.Extra))
	for k := range c.Extra {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if slices.Contains(reserved, k) {
			return nil, fmt.Errorf("%w: %s", ErrReservedClaim, k)
		}
		if err := put(k, c.Extra[k]); err != nil {
			return nil, err
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// CheckCustomClaims refuses reserved names.
func CheckCustomClaims(claims map[string]any) error {
	for _, name := range reserved {
		if _, bad := claims[name]; bad {
			return fmt.Errorf("%w: %s", ErrReservedClaim, name)
		}
	}
	return nil
}

// ParseAccessClaims types a verified claims map (signing.Verify returns a plain
// map). sub must be a string, jti and sid UUIDs, scopes a list of strings.
func ParseAccessClaims(m signing.Claims) (AccessClaims, error) {
	bad := errors.New("sp-jwt: access claims are malformed")
	str := func(k string, required bool) (string, error) {
		v, ok := m[k]
		if !ok {
			if required {
				return "", bad
			}
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", bad
		}
		return s, nil
	}
	num := func(k string) (int64, error) {
		f, ok := m[k].(float64)
		if !ok {
			return 0, bad
		}
		return int64(f), nil
	}
	var c AccessClaims
	var err error
	if c.Issuer, err = str("iss", true); err != nil {
		return c, err
	}
	if c.Audience, err = str("aud", false); err != nil {
		return c, err
	}
	if c.Subject, err = str("sub", true); err != nil {
		return c, err
	}
	if c.ID, err = str("jti", true); err != nil || !IsUUID(c.ID) {
		return c, bad
	}
	if c.SessionID, err = str("sid", true); err != nil || !IsUUID(c.SessionID) {
		return c, bad
	}
	if c.IssuedAt, err = num("iat"); err != nil {
		return c, err
	}
	if c.NotBefore, err = num("nbf"); err != nil {
		return c, err
	}
	if c.ExpiresAt, err = num("exp"); err != nil {
		return c, err
	}
	list, ok := m["scopes"].([]any)
	if !ok {
		return c, bad
	}
	c.Scopes = make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			return c, bad
		}
		c.Scopes = append(c.Scopes, s)
	}
	if raw, ok := m["subject"]; ok {
		obj, ok := raw.(map[string]any)
		if !ok {
			return c, bad
		}
		t, _ := obj["type"].(string)
		id, _ := obj["id"].(string)
		c.SubjectRef = &SubjectRef{Type: t, ID: id}
	}
	for k, v := range m {
		if !slices.Contains(reserved, k) {
			if c.Extra == nil {
				c.Extra = map[string]any{}
			}
			c.Extra[k] = v
		}
	}
	return c, nil
}

// TokenPair is an issued access JWT and opaque refresh token. Its String,
// GoString and log value never show either token.
type TokenPair struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	AccessTokenID    string
	RefreshTokenID   string
	SessionID        string
}

// String is redacted.
func (p TokenPair) String() string {
	return "token.TokenPair{access_id=" + p.AccessTokenID + " refresh_id=" + p.RefreshTokenID + " session_id=" + p.SessionID + "}"
}

// GoString is redacted.
func (p TokenPair) GoString() string { return p.String() }

// Format keeps every fmt verb redacted.
func (p TokenPair) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(p.String())) }

// LogValue keeps slog redacted.
func (p TokenPair) LogValue() slog.Value {
	return slog.GroupValue(slog.String("access_id", p.AccessTokenID), slog.String("session_id", p.SessionID))
}
