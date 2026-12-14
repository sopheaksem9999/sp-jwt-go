package token_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func hmacHex(key, msg string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func TestHasherIsHMACSHA256OfSecretKeyedByTheHashKey(t *testing.T) {
	h, err := token.NewSecretHasher(token.HashKey{ID: "default", Key: hashKey, State: token.KeyActive})
	if err != nil {
		t.Fatal(err)
	}
	got := h.Hash("the-secret")
	if got.Hash != hmacHex(hashKey, "the-secret") || got.KeyID != "default" {
		t.Fatalf("hash = %+v", got)
	}
	if !h.Verify("the-secret", got.Hash, "default") || !h.Verify("the-secret", got.Hash, "") {
		t.Fatal("a stored hash must verify (an empty key id means the active key)")
	}
	if h.Verify("other", got.Hash, "default") || h.Verify("the-secret", strings.ToUpper(got.Hash), "default") {
		t.Fatal("wrong secret or altered hash verified")
	}
}

func TestHasherKeyRotationLegacyVerifiesCompromisedAndUnknownDoNot(t *testing.T) {
	old, _ := token.NewSecretHasher(token.HashKey{ID: "k1", Key: hashKey, State: token.KeyActive})
	stored := old.Hash("s")

	rotated, err := token.NewSecretHasher(
		token.HashKey{ID: "k2", Key: "second-hash-key-0123456789abcdefgh", State: token.KeyActive},
		token.HashKey{ID: "k1", Key: hashKey, State: token.KeyLegacy},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.Verify("s", stored.Hash, "k1") {
		t.Fatal("a legacy key must keep verifying")
	}
	if rotated.Hash("s").KeyID != "k2" {
		t.Fatal("new hashes use the active key")
	}
	bad, _ := token.NewSecretHasher(
		token.HashKey{ID: "k2", Key: "second-hash-key-0123456789abcdefgh", State: token.KeyActive},
		token.HashKey{ID: "k1", Key: hashKey, State: token.KeyCompromised},
	)
	if bad.Verify("s", stored.Hash, "k1") {
		t.Fatal("a compromised key must never verify")
	}
	if rotated.Verify("s", stored.Hash, "removed") {
		t.Fatal("an unknown key id must never verify")
	}
}

func TestHasherRefusesShortOrCompromisedActiveKeysAndDoesNotPrintTheKey(t *testing.T) {
	if _, err := token.NewSecretHasher(token.HashKey{ID: "default", Key: "short", State: token.KeyActive}); err == nil {
		t.Fatal("a key under 32 bytes must be refused")
	}
	if _, err := token.NewSecretHasher(token.HashKey{ID: "default", Key: hashKey, State: token.KeyCompromised}); err == nil {
		t.Fatal("a compromised active key must be refused")
	}
	h, _ := token.NewSecretHasher(token.HashKey{ID: "default", Key: hashKey, State: token.KeyActive})
	for _, s := range []string{fmt.Sprint(h), fmt.Sprintf("%v %+v %#v", h, h, h)} {
		if strings.Contains(s, hashKey) {
			t.Fatalf("hasher output leaks the key: %s", s)
		}
	}
}

func TestDummyVerifyDoesWorkAndAlwaysFails(t *testing.T) {
	h, _ := token.NewSecretHasher(token.HashKey{ID: "default", Key: hashKey, State: token.KeyActive})
	before := h.DummyCount()
	if h.DummyVerify() || h.DummyCount() != before+1 {
		t.Fatal("DummyVerify must fail and be counted")
	}
}

var refreshFormat = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{64}$`)

func TestRefreshTokenFormatRoundTripAndMalformedInputs(t *testing.T) {
	id := token.NewUUID()
	secret, err := token.NewRefreshSecret()
	if err != nil {
		t.Fatal(err)
	}
	wire := token.FormatRefresh(id, secret)
	if !refreshFormat.MatchString(wire) {
		t.Fatalf("format %q", wire)
	}
	gotID, gotSecret, err := token.ParseRefresh(wire)
	if err != nil || gotID != id || gotSecret != secret {
		t.Fatalf("parse = %q %q %v", gotID, gotSecret, err)
	}
	for _, bad := range []string{"", ".", "abc", id, id + ".", "." + secret, "not-a-uuid." + secret, id + "." + secret + "." + secret[:4], id + "." + strings.ToUpper(secret), strings.Repeat("a", 9000)} {
		if _, _, err := token.ParseRefresh(bad); err == nil {
			t.Fatalf("%.20q parsed", bad)
		}
	}
	if _, _, err := token.ParseRefresh("not-a-uuid." + secret); err == nil {
		t.Fatal("a non-uuid id must not parse")
	}
	if _, _, err := token.ParseRefresh(id + "."); err == nil {
		t.Fatal("an empty secret must not parse")
	}
}
