package signing_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

var now = time.Unix(1_765_335_600, 0)

var allAlgs = []signing.Algorithm{
	signing.RS256, signing.RS384, signing.RS512, signing.ES256, signing.ES384, signing.EdDSA,
}

func entry(t testing.TB, kid string, alg signing.Algorithm) signing.Entry {
	t.Helper()
	priv, pub, err := signing.GenerateKeyPair(alg)
	if err != nil {
		t.Fatal(err)
	}
	return signing.Entry{KID: kid, PrivatePEM: priv, PublicPEM: pub}
}

func repo(t testing.TB, alg signing.Algorithm, o signing.Options) *signing.Repository {
	t.Helper()
	o.Algorithm = string(alg)
	r, err := signing.NewRepository(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func claims(extra map[string]any) map[string]any {
	c := map[string]any{"iss": "i", "sub": "42", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix()}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func seg(t testing.TB, token string, i int) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[i])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b64(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestHeaderIsAlgTypKidInThatOrder(t *testing.T) {
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.ES256)}})
	tok, err := signing.NewSigner(r).Sign(claims(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(seg(t, tok, 0)), `{"alg":"ES256","typ":"JWT","kid":"k1"}`; got != want {
		t.Fatalf("header %s, want %s", got, want)
	}
}

func TestEveryAlgorithmRoundTrips(t *testing.T) {
	for _, alg := range allAlgs {
		t.Run(string(alg), func(t *testing.T) {
			r := repo(t, alg, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", alg)}})
			tok, err := signing.NewSigner(r).Sign(claims(map[string]any{"scopes": []string{"a"}}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := signing.NewVerifier(r, 60).Verify(tok, now)
			if err != nil {
				t.Fatal(err)
			}
			if got["sub"] != "42" {
				t.Fatalf("claims %v", got)
			}
			// tampered payload must fail
			parts := strings.Split(tok, ".")
			parts[1] = b64(claims(map[string]any{"sub": "43"}))
			if _, err := signing.NewVerifier(r, 60).Verify(strings.Join(parts, "."), now); !errors.Is(err, signing.ErrSignature) {
				t.Fatalf("want ErrSignature, got %v", err)
			}
		})
	}
}

func TestConfiguredAlgorithmMustEqualTokenAlgorithm(t *testing.T) {
	rs := repo(t, signing.RS256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.RS256)}})
	tok, _ := signing.NewSigner(rs).Sign(claims(nil))
	// verifier configured for RS384 over the same key material
	r384, err := signing.NewRepository(signing.Options{Algorithm: "RS384", ActiveKID: "k1", Entries: []signing.Entry{{KID: "k1", PublicPEM: mustPub(t, rs, "k1")}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signing.NewVerifier(r384, 60).Verify(tok, now); !errors.Is(err, signing.ErrAlgorithm) {
		t.Fatalf("want ErrAlgorithm, got %v", err)
	}
}

func mustPub(t testing.TB, r *signing.Repository, kid string) []byte {
	t.Helper()
	k, err := r.ForVerification(kid)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("PUBLIC KEY", der)
}

func TestHSAndNoneAreRejectedBeforeAnySignatureOrKeyWork(t *testing.T) {
	r := repo(t, signing.RS256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.RS256)}})
	v := signing.NewVerifier(r, 60)
	for _, alg := range []string{"HS256", "HS384", "HS512", "none", "None", "NONE", "", "RS512", "rs256"} {
		// kid is unknown on purpose: if the key were looked up first the error would be ErrUnknownKey.
		tok := b64(map[string]any{"alg": alg, "typ": "JWT", "kid": "does-not-exist"}) + "." + b64(claims(nil)) + ".c2ln"
		if alg == "none" || alg == "None" || alg == "NONE" {
			tok = b64(map[string]any{"alg": alg, "typ": "JWT", "kid": "k1"}) + "." + b64(claims(nil)) + "."
		}
		if _, err := v.Verify(tok, now); !errors.Is(err, signing.ErrAlgorithm) {
			t.Fatalf("alg %q: want ErrAlgorithm, got %v", alg, err)
		}
	}
}

func TestOversizedTokenIsRejectedBeforeParsing(t *testing.T) {
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.ES256)}})
	big := strings.Repeat("A", 8*1024+1) // not even valid base64url structure: the size check comes first
	if _, err := signing.NewVerifier(r, 60).Verify(big, now); !errors.Is(err, signing.ErrTokenTooLarge) {
		t.Fatalf("want ErrTokenTooLarge, got %v", err)
	}
	if signing.MaxTokenBytes != 8*1024 {
		t.Fatalf("MaxTokenBytes = %d", signing.MaxTokenBytes)
	}
}

func TestMalformedTokensAreRejected(t *testing.T) {
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.ES256)}})
	for _, tok := range []string{"", "a.b", "a.b.c.d", "!!.!!.!!"} {
		if _, err := signing.NewVerifier(r, 60).Verify(tok, now); !errors.Is(err, signing.ErrMalformed) {
			t.Fatalf("%q: want ErrMalformed, got %v", tok, err)
		}
	}
}

func TestWeakRSAKeyIsRefused(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	_, err = signing.NewRepository(signing.Options{Algorithm: "RS256", ActiveKID: "weak", Entries: []signing.Entry{{KID: "weak", PrivatePEM: pemBlock("PRIVATE KEY", der)}}})
	if !errors.Is(err, signing.ErrWeakKey) {
		t.Fatalf("want ErrWeakKey, got %v", err)
	}
}

func TestKeyTypeMustMatchAlgorithm(t *testing.T) {
	e := entry(t, "k1", signing.ES256)
	if _, err := signing.NewRepository(signing.Options{Algorithm: "ES384", ActiveKID: "k1", Entries: []signing.Entry{e}}); err == nil {
		t.Fatal("P-256 key accepted for ES384")
	}
	if _, err := signing.NewRepository(signing.Options{Algorithm: "RS256", ActiveKID: "k1", Entries: []signing.Entry{e}}); err == nil {
		t.Fatal("EC key accepted for RS256")
	}
	if _, err := signing.NewRepository(signing.Options{Algorithm: "HS256", ActiveKID: "k1", Entries: []signing.Entry{e}}); err == nil {
		t.Fatal("HS256 accepted as configured algorithm")
	}
}

func TestPreviousKeyVerifiesButCompromisedKeyIsRejected(t *testing.T) {
	oldE, newE := entry(t, "old", signing.ES256), entry(t, "new", signing.ES256)
	oldRepo := repo(t, signing.ES256, signing.Options{ActiveKID: "old", Entries: []signing.Entry{oldE}})
	tok, err := signing.NewSigner(oldRepo).Sign(claims(nil))
	if err != nil {
		t.Fatal(err)
	}

	rotated := repo(t, signing.ES256, signing.Options{ActiveKID: "new", Previous: []string{"old"}, Entries: []signing.Entry{newE, {KID: "old", PublicPEM: oldE.PublicPEM}}})
	if _, err := signing.NewVerifier(rotated, 60).Verify(tok, now); err != nil {
		t.Fatalf("retired kid must verify: %v", err)
	}
	if _, err := signing.NewSigner(rotated).Sign(claims(nil)); err != nil {
		t.Fatal(err)
	}

	bad := repo(t, signing.ES256, signing.Options{ActiveKID: "new", Compromised: []string{"old"}, Entries: []signing.Entry{newE, {KID: "old", PublicPEM: oldE.PublicPEM}}})
	if _, err := signing.NewVerifier(bad, 60).Verify(tok, now); !errors.Is(err, signing.ErrCompromisedKey) {
		t.Fatalf("want ErrCompromisedKey, got %v", err)
	}

	unknown := repo(t, signing.ES256, signing.Options{ActiveKID: "new", Entries: []signing.Entry{newE}})
	if _, err := signing.NewVerifier(unknown, 60).Verify(tok, now); !errors.Is(err, signing.ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
}

func TestCompromisedActiveKeyCannotSign(t *testing.T) {
	e := entry(t, "k1", signing.ES256)
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Compromised: []string{"k1"}, Entries: []signing.Entry{e}})
	if _, err := signing.NewSigner(r).Sign(claims(nil)); err == nil {
		t.Fatal("signed with a compromised key")
	}
}

func TestClockSkew(t *testing.T) {
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.ES256)}})
	tok, _ := signing.NewSigner(r).Sign(claims(nil)) // exp = now+900
	exp := now.Add(15 * time.Minute)

	if _, err := signing.NewVerifier(r, 60).Verify(tok, exp.Add(61*time.Second)); !errors.Is(err, signing.ErrExpired) {
		t.Fatalf("want ErrExpired past 60s skew, got %v", err)
	}
	if _, err := signing.NewVerifier(r, 60).Verify(tok, exp.Add(59*time.Second)); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	// PHP has no cap: a 600 s skew is honoured (Rust caps at 300).
	if _, err := signing.NewVerifier(r, 600).Verify(tok, exp.Add(599*time.Second)); err != nil {
		t.Fatalf("600s skew not honoured: %v", err)
	}
	if _, err := signing.NewVerifier(r, 600).Verify(tok, exp.Add(601*time.Second)); !errors.Is(err, signing.ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	// negative skew is max(0, skew)
	if _, err := signing.NewVerifier(r, -50).Verify(tok, exp.Add(time.Second)); !errors.Is(err, signing.ErrExpired) {
		t.Fatalf("negative skew must act as 0: %v", err)
	}
	if _, err := signing.NewVerifier(r, -50).Verify(tok, exp.Add(-time.Second)); err != nil {
		t.Fatalf("negative skew must act as 0: %v", err)
	}
	// not-before in the future beyond skew
	future, _ := signing.NewSigner(r).Sign(claims(map[string]any{"nbf": now.Add(5 * time.Minute).Unix()}))
	if _, err := signing.NewVerifier(r, 60).Verify(future, now); !errors.Is(err, signing.ErrNotYetValid) {
		t.Fatalf("want ErrNotYetValid, got %v", err)
	}
	if _, err := signing.NewVerifier(r, 600).Verify(future, now); err != nil {
		t.Fatalf("600s skew must admit nbf +5m: %v", err)
	}
}

func TestMissingExpIsRejected(t *testing.T) {
	r := repo(t, signing.ES256, signing.Options{ActiveKID: "k1", Entries: []signing.Entry{entry(t, "k1", signing.ES256)}})
	c := claims(nil)
	delete(c, "exp")
	tok, _ := signing.NewSigner(r).Sign(c)
	if _, err := signing.NewVerifier(r, 60).Verify(tok, now); err == nil {
		t.Fatal("token without exp accepted")
	}
}

func TestJWKSShapeAndContents(t *testing.T) {
	act, prev, bad := entry(t, "act", signing.RS256), entry(t, "prev", signing.RS256), entry(t, "bad", signing.RS256)
	r := repo(t, signing.RS256, signing.Options{ActiveKID: "act", Previous: []string{"prev"}, Compromised: []string{"bad"}, Entries: []signing.Entry{act, prev, bad}})

	raw, err := signing.FormatJWKS(r.PublicKeys(false))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 2 || doc.Keys[0]["kid"] != "act" || doc.Keys[1]["kid"] != "prev" {
		t.Fatalf("keys %v", doc.Keys)
	}
	for _, k := range doc.Keys {
		for _, f := range []string{"kty", "use", "alg", "kid", "n", "e"} {
			if _, ok := k[f]; !ok {
				t.Fatalf("missing %s in %v", f, k)
			}
		}
		if k["use"] != "sig" || k["alg"] != "RS256" || k["kty"] != "RSA" {
			t.Fatalf("bad key %v", k)
		}
		for _, secretField := range []string{"d", "p", "q", "dp", "dq", "qi"} {
			if _, ok := k[secretField]; ok {
				t.Fatalf("private member %s published", secretField)
			}
		}
	}
	// PHP member order: kty, use, kid, alg, n, e.
	if !strings.HasPrefix(string(raw), `{"keys":[{"kty":"RSA","use":"sig","kid":"act","alg":"RS256","n":"`) {
		t.Fatalf("member order: %.80s", raw)
	}
	if strings.Contains(string(raw), "bad") {
		t.Fatal("compromised kid published")
	}

	only, _ := signing.FormatJWKS(r.PublicKeys(true))
	if strings.Contains(string(only), `"prev"`) || !strings.Contains(string(only), `"act"`) {
		t.Fatalf("active-only: %s", only)
	}
}

func TestJWKSForECAndOKP(t *testing.T) {
	for alg, want := range map[signing.Algorithm][]string{
		signing.ES256: {`"kty":"EC"`, `"crv":"P-256"`, `"x":"`, `"y":"`},
		signing.ES384: {`"kty":"EC"`, `"crv":"P-384"`},
		signing.EdDSA: {`"kty":"OKP"`, `"crv":"Ed25519"`, `"x":"`},
	} {
		r := repo(t, alg, signing.Options{ActiveKID: "k", Entries: []signing.Entry{entry(t, "k", alg)}})
		raw, err := signing.FormatJWKS(r.PublicKeys(false))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(string(raw), w) {
				t.Fatalf("%s: %s lacks %s", alg, raw, w)
			}
		}
		if strings.Contains(string(raw), `"d":`) {
			t.Fatalf("%s publishes d", alg)
		}
	}
}

func TestErrorsNeverContainKeyMaterial(t *testing.T) {
	_, err := signing.NewRepository(signing.Options{Algorithm: "ES256", ActiveKID: "k1", Entries: []signing.Entry{{KID: "k1", PrivatePEM: []byte("-----BEGIN PRIVATE KEY-----\nSECRETBYTES\n-----END PRIVATE KEY-----\n")}}})
	if err == nil || strings.Contains(err.Error(), "SECRETBYTES") {
		t.Fatalf("err = %v", err)
	}
}
