package mfa_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"

	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// The golden PHP payload pin (laravel-go-compat.md section 2, item 2): the framework's
// crypt.New(key, AES256GCM) decrypts what PHP's Illuminate Encrypter wrote with
// SP_JWT_TOTP_ENCRYPTION_KEY, and its output decrypts in PHP.
func TestGoldenPHPGCMPayloadDecryptsWithTheFrameworkCrypt(t *testing.T) {
	fx := loadFixture(t)
	c, err := crypt.New(fx.EncryptionKey, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.DecryptString(fx.SecretEncrypted)
	if err != nil || got != fx.Secret {
		t.Fatalf("PHP payload decrypts to %q, %v; want %q", got, err, fx.Secret)
	}
	// the payload is {iv,value,mac,tag} with an empty mac (GCM), exactly what Go also writes
	shape := func(payload string) map[string]string {
		raw, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	php, goOut := shape(fx.SecretEncrypted), shape(c.EncryptString(fx.Secret))
	for _, m := range []map[string]string{php, goOut} {
		if len(m) != 4 || m["iv"] == "" || m["value"] == "" || m["tag"] == "" || m["mac"] != "" {
			t.Fatalf("payload shape %v", m)
		}
	}
	// a flipped byte or another key fails
	val, _ := base64.StdEncoding.DecodeString(php["value"])
	val[len(val)-1] ^= 1
	php["value"] = base64.StdEncoding.EncodeToString(val)
	raw, _ := json.Marshal(php)
	if _, err := c.DecryptString(base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("a tampered PHP payload decrypted")
	}
	other, _ := crypt.New("base64:"+base64.StdEncoding.EncodeToString(make([]byte, 32)), crypt.AES256GCM)
	if _, err := other.DecryptString(fx.SecretEncrypted); err == nil {
		t.Fatal("the PHP payload decrypted under another key")
	}
}

func TestGoWrittenSecretDecryptsInPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php is not installed")
	}
	if _, err := os.Stat("../../../sp-jwt-auth/vendor/autoload.php"); err != nil {
		t.Skip("sp-jwt-auth/vendor is not installed (composer install): this direction was NOT run")
	}
	fx := loadFixture(t)
	e := newEnv(t, "memory", "integer")
	en, err := e.svc.TOTP.Enrol(e.ctx, e.subject("42"))
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := e.st.FindFactor(e.ctx, userType, "42")
	out, err := exec.Command(php, "../../testdata/php/decrypt_totp.php", fx.EncryptionKey, rec.SecretEncrypted).Output()
	if err != nil || string(out) != en.Secret {
		t.Fatalf("PHP decrypted %q (%v), want the enrolled secret", out, err)
	}
	if strings.Contains(rec.SecretEncrypted, en.Secret) {
		t.Fatal("the secret is stored in the clear")
	}
}

// A sp_jwt_totp_factors row written by PHP verifies a PHP-generated code, in
// every store, with the PHP-keyed recovery hash.
func TestPHPWrittenFactorRowVerifies(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		fx := e.fx
		confirmed, _ := time.Parse("2006-01-02 15:04:05", fx.Factor.ConfirmedAt)
		if err := e.st.ReplaceUnconfirmedFactor(e.ctx, store.FactorRecord{
			ID: fx.Factor.ID, UserType: fx.Factor.UserType, UserID: fx.Factor.UserID,
			SecretEncrypted: fx.Factor.SecretEncrypted, ConfirmedAt: &confirmed, CreatedAt: confirmed,
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.ReplaceRecoveryCodes(e.ctx, fx.Factor.ID, []store.RecoveryCodeRecord{{
			ID: fx.Recovery.ID, FactorID: fx.Factor.ID, CodeHash: fx.Recovery.CodeHash, HashKeyID: fx.Recovery.HashKeyID, CreatedAt: confirmed,
		}}); err != nil {
			t.Fatal(err)
		}
		s := e.subject(fx.Factor.UserID)
		if has, _ := e.svc.TOTP.HasConfirmedFactor(e.ctx, s); !has {
			t.Fatal("the PHP row is not seen as confirmed")
		}
		if c := e.challenge(fx.Factor.UserID); len(c.Methods) != 2 {
			t.Fatalf("methods %v", c.Methods)
		}
		// the PHP codes of the previous, current and next step all land in the window; the
		// replay rule then burns everything up to the accepted step
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge(fx.Factor.UserID).ID, fx.CodeNext); err != nil {
			t.Fatalf("PHP next-step code: %v", err)
		}
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge(fx.Factor.UserID).ID, fx.CodeNow); !isUnauth(err) {
			t.Fatalf("an older step than the accepted one verifies: %v", err)
		}
		rec, _ := e.st.FindFactor(e.ctx, fx.Factor.UserType, fx.Factor.UserID)
		if rec.LastUsedStep == nil || *rec.LastUsedStep != fx.Step+1 {
			t.Fatalf("last_used_step = %v, want %d", rec.LastUsedStep, fx.Step+1)
		}
		// the recovery code PHP hashed
		if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge(fx.Factor.UserID).ID, fx.Recovery.Plain); err != nil {
			t.Fatalf("PHP recovery code: %v", err)
		}
		// Go and PHP agree on the digits
		if got, _ := totpCode(fx.Secret, fx.Step, 6); got != fx.CodeNow {
			t.Fatalf("Go code %s != PHP %s", got, fx.CodeNow)
		}
		if got, _ := totpCode(fx.Secret, fx.Step, 8); got != fx.CodeNow8 {
			t.Fatalf("Go 8-digit code %s != PHP %s", got, fx.CodeNow8)
		}
		_ = token.NewUUID
	})
}
