package token

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrUnauthenticated is the only answer for an unknown, malformed, expired,
// wrongly-secreted or reused token: the callers cannot tell them apart.
var ErrUnauthenticated = errors.New("unauthenticated")

// NewUUID returns a canonical lowercase UUID version 7 (the format Laravel's
// Str::uuid produces and the contract examples show).
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("sp-jwt: no randomness: " + err.Error())
	}
	ms := uint64(time.Now().UnixMilli())
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// IsUUID reports whether s is a canonical lowercase hyphenated UUID.
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isLowerHex(s[i]) {
				return false
			}
		}
	}
	return true
}

func isLowerHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

// NewRefreshSecret returns 64 lowercase hex characters from 32 random bytes.
func NewRefreshSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("sp-jwt: no randomness")
	}
	return hex.EncodeToString(b[:]), nil
}

// FormatRefresh builds the wire format <uuid>.<64 lowercase hex>.
func FormatRefresh(id, secret string) string { return id + "." + secret }

// ParseRefresh splits a refresh token. The id is a canonical UUID (an upper-case
// id is lowered, like the case-insensitive uuid lookups of the PHP databases) and
// the secret exactly 64 lowercase hex characters; anything else is refused with
// ErrUnauthenticated, whose text names nothing.
func ParseRefresh(s string) (id, secret string, err error) {
	if len(s) != 36+1+64 {
		return "", "", ErrUnauthenticated
	}
	id, secret, ok := strings.Cut(s, ".")
	id = strings.ToLower(id)
	if !ok || !IsUUID(id) || len(secret) != 64 {
		return "", "", ErrUnauthenticated
	}
	for i := 0; i < len(secret); i++ {
		if !isLowerHex(secret[i]) {
			return "", "", ErrUnauthenticated
		}
	}
	return id, secret, nil
}
