package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// MaxTokenBytes is the largest token Verify parses (contract: 8 KiB).
const MaxTokenBytes = 8 * 1024

var b64 = base64.RawURLEncoding

// Claims is a verified JWT payload.
type Claims map[string]any

// Signer mints compact JWS tokens with the repository's active key.
type Signer struct{ repo *Repository }

// NewSigner returns a Signer over repo.
func NewSigner(repo *Repository) *Signer { return &Signer{repo: repo} }

// Sign encodes claims (any JSON-marshalable value) as a JWT whose header is
// exactly {"alg":<configured>,"typ":"JWT","kid":<active kid>}.
func (s *Signer) Sign(claims any) (string, error) {
	key, err := s.repo.Active()
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("signing: claims are not encodable: %w", err)
	}
	kid, _ := json.Marshal(key.KID)
	header := `{"alg":"` + string(key.Alg) + `","typ":"JWT","kid":` + string(kid) + `}`
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString(payload)
	sig, err := sign(key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

func sign(key *Key, input []byte) ([]byte, error) {
	switch p := key.Private.(type) {
	case *rsa.PrivateKey:
		h := key.Alg.hash()
		hh := h.New()
		hh.Write(input)
		return rsa.SignPKCS1v15(rand.Reader, p, h, hh.Sum(nil))
	case *ecdsa.PrivateKey:
		h := key.Alg.hash().New()
		h.Write(input)
		der, err := ecdsa.SignASN1(rand.Reader, p, h.Sum(nil))
		if err != nil {
			return nil, err
		}
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(der, &rs); err != nil {
			return nil, err
		}
		n := (p.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*n)
		rs.R.FillBytes(out[:n])
		rs.S.FillBytes(out[n:])
		return out, nil
	case ed25519.PrivateKey:
		return p.Sign(rand.Reader, input, crypto.Hash(0))
	}
	return nil, fmt.Errorf("%w: unsupported private key", ErrKey)
}

// Verifier checks compact JWS tokens against a repository.
type Verifier struct {
	repo *Repository
	skew time.Duration
}

// NewVerifier returns a Verifier. skewSeconds is max(0, skewSeconds) and is
// deliberately not capped (PHP behaviour).
func NewVerifier(repo *Repository, skewSeconds int) *Verifier {
	return &Verifier{repo: repo, skew: time.Duration(max(0, skewSeconds)) * time.Second}
}

// Verify checks token at now. The order is the security contract: size, then
// header and algorithm (HS*/none/mismatch die here, before any key lookup or
// signature work), then key, signature and finally the time claims.
func (v *Verifier) Verify(token string, now time.Time) (Claims, error) {
	if len(token) > MaxTokenBytes {
		return nil, ErrTokenTooLarge
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrMalformed
	}
	rawHeader, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	var h struct {
		Alg  any   `json:"alg"`
		Kid  any   `json:"kid"`
		Crit []any `json:"crit"`
	}
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return nil, ErrMalformed
	}
	if alg, ok := h.Alg.(string); !ok || alg != string(v.repo.alg) {
		return nil, ErrAlgorithm
	}
	if len(h.Crit) > 0 {
		return nil, ErrMalformed // we understand no critical extensions
	}
	kid, ok := h.Kid.(string)
	if !ok || kid == "" {
		return nil, ErrMalformed
	}
	key, err := v.repo.ForVerification(kid)
	if err != nil {
		return nil, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, ErrSignature
	}
	if !verifySig(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrSignature
	}
	rawPayload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	var c Claims
	if err := json.Unmarshal(rawPayload, &c); err != nil || c == nil {
		return nil, ErrMalformed
	}
	return c, v.checkTimes(c, now)
}

func verifySig(key *Key, input, sig []byte) bool {
	switch p := key.Public.(type) {
	case *rsa.PublicKey:
		h := key.Alg.hash()
		hh := h.New()
		hh.Write(input)
		return rsa.VerifyPKCS1v15(p, h, hh.Sum(nil), sig) == nil
	case *ecdsa.PublicKey:
		n := (p.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			return false
		}
		der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])})
		if err != nil {
			return false
		}
		h := key.Alg.hash().New()
		h.Write(input)
		return ecdsa.VerifyASN1(p, h.Sum(nil), der)
	case ed25519.PublicKey:
		return ed25519.Verify(p, input, sig)
	}
	return false
}

// checkTimes mirrors firebase/php-jwt: nbf and iat must not be later than
// now+skew, exp must not be earlier than now-skew. exp is required.
func (v *Verifier) checkTimes(c Claims, now time.Time) error {
	num := func(name string) (time.Time, bool, bool) {
		raw, present := c[name]
		if !present {
			return time.Time{}, false, true
		}
		f, ok := raw.(float64)
		if !ok {
			return time.Time{}, true, false
		}
		return time.Unix(int64(f), 0), true, true
	}
	exp, hasExp, ok := num("exp")
	if !ok || !hasExp {
		return ErrMalformed
	}
	nbf, hasNbf, ok := num("nbf")
	if !ok {
		return ErrMalformed
	}
	iat, hasIat, ok := num("iat")
	if !ok {
		return ErrMalformed
	}
	if hasNbf && nbf.After(now.Add(v.skew)) {
		return ErrNotYetValid
	}
	if hasIat && iat.After(now.Add(v.skew)) {
		return ErrNotYetValid
	}
	if exp.Add(v.skew).Before(now) {
		return ErrExpired
	}
	return nil
}
