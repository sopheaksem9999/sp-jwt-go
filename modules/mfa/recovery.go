package mfa

import (
	"crypto/rand"
	"math/big"
	"strings"
)

const recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// NewRecoveryCode returns a code shaped xxxxx-xxxxx (31 unambiguous characters).
func NewRecoveryCode() (string, error) {
	max := big.NewInt(int64(len(recoveryAlphabet)))
	var sb strings.Builder
	for i := 0; i < 10; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		if i == 5 {
			sb.WriteByte('-')
		}
		sb.WriteByte(recoveryAlphabet[n.Int64()])
	}
	return sb.String(), nil
}

// NormalizeRecoveryCode is what gets hashed: trimmed, lowercase, without dashes
// or spaces (PHP normalizeRecoveryCode).
func NormalizeRecoveryCode(code string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}
