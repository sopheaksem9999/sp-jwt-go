package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sort"
	"sync/atomic"
)

// KeyState is the lifecycle of a hash key.
type KeyState string

// Hash key states: active signs new hashes, legacy still verifies, compromised
// never verifies.
const (
	KeyActive      KeyState = "active"
	KeyLegacy      KeyState = "legacy"
	KeyCompromised KeyState = "compromised"
)

// HashKey is one HMAC key. Key is used as the raw string, exactly like PHP's
// hash_hmac (a "base64:" prefix is not decoded).
type HashKey struct {
	ID    string
	Key   string
	State KeyState
}

// HashedSecret is what is stored: the 64 hex HMAC and the id of the key used.
type HashedSecret struct {
	Hash  string
	KeyID string
}

// SecretHasher computes HMAC-SHA256(secret) keyed by the configured hash key and
// compares in constant time.
type SecretHasher struct {
	active string
	keys   map[string]HashKey
	dummy  atomic.Uint64
}

// NewSecretHasher builds a hasher. The active key must be at least 32 bytes and
// not compromised; others (legacy keys verify old rows, compromised never do) are
// optional.
func NewSecretHasher(active HashKey, others ...HashKey) (*SecretHasher, error) {
	if active.State == "" {
		active.State = KeyActive
	}
	if active.State == KeyCompromised {
		return nil, errors.New("sp-jwt: the active hash key cannot be compromised")
	}
	if len(active.Key) < 32 {
		return nil, errors.New("sp-jwt: the active hash key must be at least 32 bytes")
	}
	h := &SecretHasher{active: active.ID, keys: map[string]HashKey{active.ID: active}}
	for _, k := range others {
		if k.ID == "" || k.ID == active.ID {
			continue
		}
		if k.State == "" {
			k.State = KeyLegacy
		}
		h.keys[k.ID] = k
	}
	return h, nil
}

func mac(key, secret string) []byte {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(secret))
	return m.Sum(nil)
}

// Hash hashes secret with the active key.
func (h *SecretHasher) Hash(secret string) HashedSecret {
	return HashedSecret{Hash: hex.EncodeToString(mac(h.keys[h.active].Key, secret)), KeyID: h.active}
}

// Candidates returns the hash of secret under every key that can still verify (the active key
// first, then legacy keys, sorted by id), so a row can be found by its hash whichever key wrote it.
func (h *SecretHasher) Candidates(secret string) []HashedSecret {
	out := []HashedSecret{h.Hash(secret)}
	ids := make([]string, 0, len(h.keys))
	for id, k := range h.keys {
		if id != h.active && k.State != KeyCompromised && k.Key != "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		out = append(out, HashedSecret{Hash: hex.EncodeToString(mac(h.keys[id].Key, secret)), KeyID: id})
	}
	return out
}

// Verify compares secret with a stored hash using the key the row names (empty
// means the active key). An unknown or compromised key never verifies; it costs
// one dummy HMAC so the time does not tell.
func (h *SecretHasher) Verify(secret, stored, keyID string) bool {
	if keyID == "" {
		keyID = h.active
	}
	key, ok := h.keys[keyID]
	if !ok || key.State == KeyCompromised {
		return h.DummyVerify()
	}
	want := hex.EncodeToString(mac(key.Key, secret))
	return subtle.ConstantTimeCompare([]byte(want), []byte(stored)) == 1
}

// DummyVerify does the work of a verification against a fixed key and always
// returns false. Unknown-id and malformed-token paths call it.
func (h *SecretHasher) DummyVerify() bool {
	h.dummy.Add(1)
	got := mac("sp-jwt-go dummy hash key, not a secret", "sp-jwt-go dummy refresh secret")
	_ = subtle.ConstantTimeCompare(got, make([]byte, len(got)))
	return false
}

// DummyCount is how many dummy HMACs ran (tests).
func (h *SecretHasher) DummyCount() uint64 { return h.dummy.Load() }

// String never shows a key.
func (h *SecretHasher) String() string { return "token.SecretHasher{active=" + h.active + "}" }

// GoString keeps %#v redacted too.
func (h *SecretHasher) GoString() string { return h.String() }

// String never shows the key.
func (k HashKey) String() string {
	return "token.HashKey{id=" + k.ID + " state=" + string(k.State) + "}"
}

// GoString keeps %#v redacted too.
func (k HashKey) GoString() string { return k.String() }
