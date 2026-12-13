// Package signing is the JOSE layer of sp-jwt-go: asymmetric JWT signing and
// verification, the key repository and the JWKS document. It is stdlib-only
// (crypto/*, encoding/*) and imports no framework package, so it stays small
// enough to audit. HMAC and "none" do not exist here by design.
package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
)

// Algorithm is a JWS algorithm name. Only the asymmetric set below is supported.
type Algorithm string

const (
	RS256 Algorithm = "RS256"
	RS384 Algorithm = "RS384"
	RS512 Algorithm = "RS512"
	ES256 Algorithm = "ES256"
	ES384 Algorithm = "ES384"
	EdDSA Algorithm = "EdDSA"
)

// MinRSABits is the smallest RSA modulus accepted.
const MinRSABits = 2048

// Errors. Callers compare with errors.Is; messages never contain key material.
var (
	ErrAlgorithm      = errors.New("signing: token algorithm is not the configured algorithm")
	ErrTokenTooLarge  = errors.New("signing: token exceeds the size limit")
	ErrMalformed      = errors.New("signing: malformed token")
	ErrSignature      = errors.New("signing: invalid signature")
	ErrWeakKey        = errors.New("signing: key is too weak")
	ErrCompromisedKey = errors.New("signing: key is compromised")
	ErrUnknownKey     = errors.New("signing: unknown key id")
	ErrExpired        = errors.New("signing: token expired")
	ErrNotYetValid    = errors.New("signing: token is not valid yet")
	ErrKey            = errors.New("signing: invalid key")
)

// ParseAlgorithm accepts exactly the supported names (case-sensitive).
func ParseAlgorithm(s string) (Algorithm, error) {
	switch a := Algorithm(s); a {
	case RS256, RS384, RS512, ES256, ES384, EdDSA:
		return a, nil
	}
	return "", fmt.Errorf("%w: unsupported algorithm (use RS256, RS384, RS512, ES256, ES384 or EdDSA)", ErrKey)
}

func (a Algorithm) hash() crypto.Hash {
	switch a {
	case RS256, ES256:
		return crypto.SHA256
	case RS384, ES384:
		return crypto.SHA384
	case RS512:
		return crypto.SHA512
	}
	return 0
}

func (a Algorithm) curve() elliptic.Curve {
	switch a {
	case ES256:
		return elliptic.P256()
	case ES384:
		return elliptic.P384()
	}
	return nil
}

// Entry is one configured key: a private half, a public half, or both.
type Entry struct {
	KID        string
	PrivatePEM []byte
	PublicPEM  []byte
}

// Options configure a Repository.
type Options struct {
	Algorithm   string
	ActiveKID   string
	Previous    []string // retired, verify-only, still published
	Compromised []string // rejected on verify, never published
	Entries     []Entry
}

// Key is a loaded key. Private is nil for verify-only keys.
type Key struct {
	KID     string
	Alg     Algorithm
	Public  crypto.PublicKey
	Private crypto.Signer
}

// Repository holds the keys for one configured algorithm. It is immutable after
// NewRepository and safe for concurrent use.
type Repository struct {
	alg         Algorithm
	active      string
	previous    []string
	compromised map[string]bool
	keys        map[string]*Key
	order       []string
}

// NewRepository parses and validates every non-compromised entry against the
// configured algorithm (key type, curve, RSA >= 2048 bits).
func NewRepository(o Options) (*Repository, error) {
	alg, err := ParseAlgorithm(o.Algorithm)
	if err != nil {
		return nil, err
	}
	r := &Repository{
		alg: alg, active: o.ActiveKID, previous: slices.Clone(o.Previous),
		compromised: map[string]bool{}, keys: map[string]*Key{},
	}
	for _, kid := range o.Compromised {
		r.compromised[kid] = true
	}
	for _, e := range o.Entries {
		if e.KID == "" {
			return nil, fmt.Errorf("%w: a key has no id", ErrKey)
		}
		if r.compromised[e.KID] {
			continue // never loaded, never trusted
		}
		k, err := loadKey(alg, e)
		if err != nil {
			return nil, err
		}
		r.keys[e.KID] = k
		r.order = append(r.order, e.KID)
	}
	return r, nil
}

// Algorithm is the configured algorithm.
func (r *Repository) Algorithm() Algorithm { return r.alg }

// Active returns the key that signs new tokens.
func (r *Repository) Active() (*Key, error) {
	if r.active == "" {
		return nil, fmt.Errorf("%w: no active key id is configured", ErrKey)
	}
	if r.compromised[r.active] {
		return nil, fmt.Errorf("%w: the active key [%s] cannot sign", ErrCompromisedKey, r.active)
	}
	k, ok := r.keys[r.active]
	if !ok {
		return nil, fmt.Errorf("%w: the active key [%s] is not configured", ErrUnknownKey, r.active)
	}
	if k.Private == nil {
		return nil, fmt.Errorf("%w: the active key [%s] has no private key", ErrKey, r.active)
	}
	return k, nil
}

// ForVerification returns the key a token's kid names. Compromised kids are
// refused even when no key material is configured for them.
func (r *Repository) ForVerification(kid string) (*Key, error) {
	if r.compromised[kid] {
		return nil, ErrCompromisedKey
	}
	k, ok := r.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	return k, nil
}

// PublicKeys lists the keys to publish: the active key first, then retired keys
// (SP_JWT_PREVIOUS_KIDS order), then any other configured key. Compromised keys
// never appear. activeOnly keeps just the active key.
func (r *Repository) PublicKeys(activeOnly bool) []*Key {
	out := []*Key{}
	seen := map[string]bool{}
	add := func(kid string) {
		if k, ok := r.keys[kid]; ok && !seen[kid] && !r.compromised[kid] {
			seen[kid] = true
			out = append(out, k)
		}
	}
	add(r.active)
	if activeOnly {
		return out
	}
	for _, kid := range r.previous {
		add(kid)
	}
	for _, kid := range r.order {
		add(kid)
	}
	return out
}

func loadKey(alg Algorithm, e Entry) (*Key, error) {
	bad := func(why string) error { return fmt.Errorf("%w: key [%s] %s", ErrKey, e.KID, why) }
	k := &Key{KID: e.KID, Alg: alg}
	if len(e.PrivatePEM) > 0 {
		priv, err := parsePrivate(e.PrivatePEM)
		if err != nil {
			return nil, bad("has an unreadable private key")
		}
		k.Private = priv
		k.Public = priv.Public()
	}
	if len(e.PublicPEM) > 0 {
		pub, err := parsePublic(e.PublicPEM)
		if err != nil {
			return nil, bad("has an unreadable public key")
		}
		if k.Public != nil && !publicEqual(k.Public, pub) {
			return nil, bad("has a public key that does not match its private key")
		}
		k.Public = pub
	}
	if k.Public == nil {
		return nil, bad("has no key material")
	}
	if err := checkStrength(alg, k.Public); err != nil {
		return nil, fmt.Errorf("%w: key [%s]", err, e.KID)
	}
	return k, nil
}

func publicEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if e, ok := a.(equaler); ok {
		return e.Equal(b)
	}
	return false
}

func checkStrength(alg Algorithm, pub crypto.PublicKey) error {
	switch alg {
	case RS256, RS384, RS512:
		p, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: %s needs an RSA key", ErrKey, alg)
		}
		if p.N.BitLen() < MinRSABits {
			return fmt.Errorf("%w: RSA keys must be at least %d bits", ErrWeakKey, MinRSABits)
		}
	case ES256, ES384:
		p, ok := pub.(*ecdsa.PublicKey)
		if !ok || p.Curve != alg.curve() {
			return fmt.Errorf("%w: %s needs a %s key", ErrKey, alg, alg.curve().Params().Name)
		}
	case EdDSA:
		if _, ok := pub.(ed25519.PublicKey); !ok {
			return fmt.Errorf("%w: EdDSA needs an Ed25519 key", ErrKey)
		}
	default:
		return fmt.Errorf("%w: unsupported algorithm", ErrKey)
	}
	return nil
}

func parsePrivate(b []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, ErrKey
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, ErrKey
	}
	if err != nil {
		return nil, ErrKey
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, ErrKey
	}
	return s, nil
}

func parsePublic(b []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, ErrKey
	}
	switch block.Type {
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, ErrKey
		}
		return k, nil
	case "RSA PUBLIC KEY":
		k, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, ErrKey
		}
		return k, nil
	}
	return nil, ErrKey
}

// GenerateKeyPair makes a new key for alg: RSA 2048, P-256, P-384 or Ed25519.
// The private key is PKCS#8 ("PRIVATE KEY"), the public key PKIX ("PUBLIC KEY").
func GenerateKeyPair(alg Algorithm) (privatePEM, publicPEM []byte, err error) {
	var priv crypto.Signer
	switch alg {
	case RS256, RS384, RS512:
		priv, err = rsa.GenerateKey(rand.Reader, MinRSABits)
	case ES256, ES384:
		priv, err = ecdsa.GenerateKey(alg.curve(), rand.Reader)
	case EdDSA:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, nil, fmt.Errorf("%w: unsupported algorithm", ErrKey)
	}
	if err != nil {
		return nil, nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}
