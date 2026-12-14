package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"

	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// S256Challenge is BASE64URL(SHA256(verifier)) without padding (RFC 7636 4.2).
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// verifierShape reports whether v is 43 to 128 characters of the unreserved set (RFC 7636 4.1).
func verifierShape(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// validPKCE checks the code verifier against the challenge the code was approved with, as PHP
// does: a code with no challenge passes (the authorization request already enforced PKCE), strict
// mode adds the RFC 7636 verifier shape, S256 hashes the verifier and anything else (plain) is
// compared as is, always in constant time.
func (s *Service) validPKCE(rec *store.OAuthAuthCodeRecord, verifier string) bool {
	if rec.CodeChallenge == "" {
		return true
	}
	if verifier == "" || (s.o.PKCEStrict && !verifierShape(verifier)) {
		return false
	}
	actual := verifier
	if rec.CodeChallengeMethod == "S256" {
		actual = S256Challenge(verifier)
	}
	return subtle.ConstantTimeCompare([]byte(rec.CodeChallenge), []byte(actual)) == 1
}
