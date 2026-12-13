// Package totp implements RFC 4226 (HOTP) and RFC 6238 (TOTP) with HMAC-SHA1 and
// RFC 4648 base32 by hand, matching sp-jwt-auth's Support/Totp.php. It imports
// nothing outside the standard library.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 4226/6238 define HMAC-SHA1; every authenticator app uses it
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Defaults of the PHP config (mfa.totp.*).
const (
	DefaultDigits = 6
	DefaultPeriod = 30
	DefaultWindow = 1
)

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// ErrBase32 means the secret is not valid base32.
var ErrBase32 = errors.New("totp: the secret is not valid base32")

// ClampDigits keeps digits in 6..10 like PHP.
func ClampDigits(d int) int { return min(10, max(6, d)) }

// Step is the time step a Unix time falls in (period below 1 counts as 1).
func Step(unix int64, period int) int64 {
	p := int64(max(1, period))
	q := unix / p
	if unix%p != 0 && unix < 0 {
		q--
	}
	return q
}

var pow10 = [...]uint64{1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000}

// Code is the code for one step; secret is base32.
func Code(secret string, step int64, digits int) (string, error) {
	key, err := Base32Decode(secret)
	if err != nil {
		return "", err
	}
	digits = ClampDigits(digits)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[19] & 0x0f
	bin := uint64(sum[off]&0x7f)<<24 | uint64(sum[off+1])<<16 | uint64(sum[off+2])<<8 | uint64(sum[off+3])
	return fmt.Sprintf("%0*d", digits, bin%pow10[digits]), nil
}

// RandomSecret returns 160 random bits as 32 base32 characters.
func RandomSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return Base32Encode(raw), nil
}

// URI builds the otpauth:// provisioning URI exactly like PHP (rawurlencode).
func URI(secret, account, issuer string, digits, period int) string {
	esc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		esc(issuer), esc(account), secret, esc(issuer), digits, period)
}

// Base32Encode encodes without padding.
func Base32Encode(raw []byte) string {
	var sb strings.Builder
	var buf, bits uint
	for _, b := range raw {
		buf = buf<<8 | uint(b)
		bits += 8
		for bits >= 5 {
			sb.WriteByte(alphabet[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		sb.WriteByte(alphabet[(buf<<(5-bits))&31])
	}
	return sb.String()
}

// Base32Decode decodes like PHP: case-insensitive, ' ', '-' and '=' ignored,
// leftover bits dropped; empty or foreign characters are ErrBase32.
func Base32Decode(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	if s == "" {
		return nil, ErrBase32
	}
	out := make([]byte, 0, len(s)*5/8)
	var buf, bits uint
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(alphabet, s[i])
		if v < 0 {
			return nil, ErrBase32
		}
		buf = buf<<5 | uint(v)
		bits += 5
		if bits >= 8 {
			out = append(out, byte(buf>>(bits-8)))
			bits -= 8
		}
	}
	return out, nil
}

// Match scans steps now-window..now+window, comparing every candidate in
// constant time (the time taken does not show which step matched), and returns
// the highest matching step that is greater than lastUsed (nil = none used).
// Spaces inside code are ignored. A negative window counts as 0.
func Match(secret, code string, now int64, period, digits, window int, lastUsed *int64) (int64, bool, error) {
	code = strings.ReplaceAll(code, " ", "")
	cur := Step(now, period)
	window = max(0, window)
	var matched int64
	found := false
	for step := cur - int64(window); step <= cur+int64(window); step++ {
		want, err := Code(secret, step, digits)
		if err != nil {
			return 0, false, err
		}
		eq := subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1
		if eq && (lastUsed == nil || step > *lastUsed) {
			matched, found = step, true
		}
	}
	return matched, found, nil
}
