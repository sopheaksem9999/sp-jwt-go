package mfa_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"go.laravel.com/crypt"

	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

func TestTotpEnrolConfirmAndRecoveryCodes(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		s := e.subject("42")
		en, err := e.svc.TOTP.Enrol(e.ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		if len(en.Secret) != 32 || !token.IsUUID(en.FactorID) {
			t.Fatalf("enrolment = %+v", en)
		}
		wantURI := totp.URI(en.Secret, s.Account, "Acme Corp", 6, 30)
		if en.URI != wantURI || !strings.Contains(en.URI, "issuer=Acme%20Corp") {
			t.Fatalf("uri = %s", en.URI)
		}
		rec, _ := e.st.FindFactor(e.ctx, userType, "42")
		if rec == nil || rec.ConfirmedAt != nil || strings.Contains(rec.SecretEncrypted, en.Secret) {
			t.Fatalf("row = %+v", rec)
		}
		if plain, err := e.cipher.DecryptString(rec.SecretEncrypted); err != nil || plain != en.Secret {
			t.Fatalf("the stored secret does not decrypt to the enrolled one: %v", err)
		}
		if has, _ := e.svc.TOTP.HasConfirmedFactor(e.ctx, s); has {
			t.Fatal("an unconfirmed factor is confirmed")
		}

		// a wrong code does not confirm
		if _, err := e.svc.TOTP.Confirm(e.ctx, s, "000000"); !isUnauth(err) {
			if e.code(en.Secret, 0) != "000000" {
				t.Fatalf("wrong confirm: %v", err)
			}
		}
		// enrolling again replaces the unconfirmed factor
		en2, err := e.svc.TOTP.Enrol(e.ctx, s)
		if err != nil || en2.Secret == en.Secret || en2.FactorID == en.FactorID {
			t.Fatalf("re-enrol = %+v, %v", en2, err)
		}
		if old, _ := e.st.FindFactorByID(e.ctx, en.FactorID); old != nil {
			t.Fatal("the replaced factor row is still there")
		}
		codes, err := e.svc.TOTP.Confirm(e.ctx, s, e.code(en2.Secret, 0))
		if err != nil || len(codes) != 10 {
			t.Fatalf("confirm = %v, %v", codes, err)
		}
		seen := map[string]bool{}
		for _, c := range codes {
			if !recoveryShape.MatchString(c) || seen[c] {
				t.Fatalf("bad or duplicate recovery code %q", c)
			}
			seen[c] = true
		}
		if has, _ := e.svc.TOTP.HasConfirmedFactor(e.ctx, s); !has {
			t.Fatal("not confirmed after confirm")
		}
		if e.rec.count(events.TotpEnrolled{}) != 2 || e.rec.count(events.TotpConfirmed{}) != 1 {
			t.Fatalf("events: enrolled=%d confirmed=%d", e.rec.count(events.TotpEnrolled{}), e.rec.count(events.TotpConfirmed{}))
		}
		if _, err := e.svc.TOTP.Enrol(e.ctx, s); err != mfa.ErrAlreadyEnrolled {
			t.Fatalf("enrol over a confirmed factor: %v", err)
		}
		// recovery hashes are keyed hashes of the normalized code, never the code
		stored, _ := e.st.UnusedRecoveryCodes(e.ctx, en2.FactorID)
		if len(stored) != 10 {
			t.Fatalf("%d recovery rows", len(stored))
		}
		want := e.hasher.Hash(mfa.NormalizeRecoveryCode(codes[0]))
		found := false
		for _, r := range stored {
			if strings.Contains(r.CodeHash, strings.ReplaceAll(codes[0], "-", "")) {
				t.Fatal("a recovery code is stored in the clear")
			}
			found = found || r.CodeHash == want.Hash
		}
		if !found {
			t.Fatal("no recovery row holds the keyed hash of the first code")
		}
	})
}

func TestTotpVerifyThroughAChallenge(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		secret, _ := e.enrolled("42") // confirming spent the current step
		e.clk.Advance(31 * time.Second)
		before := e.clk.Step()

		c := e.challenge("42")
		done, err := e.svc.TOTP.VerifyTOTP(e.ctx, c.ID, e.code(secret, 0))
		if err != nil || done.UserID != "42" || done.SessionID != c.SessionID || done.ChallengeID != c.ID {
			t.Fatalf("VerifyTOTP = %+v, %v", done, err)
		}
		rec, _ := e.st.FindFactor(e.ctx, userType, "42")
		if rec.LastUsedStep == nil || *rec.LastUsedStep != before || rec.FailedAttempts != 0 {
			t.Fatalf("row = %+v", rec)
		}
		// the same step again (replay) on a fresh challenge
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, 0)); !isUnauth(err) {
			t.Fatalf("a replayed step verifies: %v", err)
		}
		// an older step inside the window is also <= last_used_step
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, -1)); !isUnauth(err) {
			t.Fatalf("an older step verifies: %v", err)
		}
		// the next step is fine, both from the future window and after time moves on
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, 1)); err != nil {
			t.Fatalf("the next step: %v", err)
		}
		e.clk.Advance(61 * time.Second)
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, 0)); err != nil {
			t.Fatalf("a later step: %v", err)
		}
		// the challenge is spent
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, c.ID, e.code(secret, 1)); !isUnauth(err) {
			t.Fatalf("a completed challenge verifies again: %v", err)
		}
	})
}

func TestTotpWindowSpacesAndDigits(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.Digits = 8; o.TOTP.Window = -1 })
		en, err := e.svc.TOTP.Enrol(e.ctx, e.subject("1"))
		if err != nil {
			t.Fatal(err)
		}
		c8 := func(off int64) string { v, _ := totp.Code(en.Secret, e.clk.Step()+off, 8); return v }
		if !strings.Contains(en.URI, "digits=8") {
			t.Fatalf("uri %s", en.URI)
		}
		if _, err := e.svc.TOTP.Confirm(e.ctx, e.subject("1"), c8(-1)); !isUnauth(err) { // window 0: one step back is out
			t.Fatalf("window 0 accepted a neighbour: %v", err)
		}
		code := c8(0)
		if _, err := e.svc.TOTP.Confirm(e.ctx, e.subject("1"), code[:4]+" "+code[4:]); err != nil {
			t.Fatalf("a spaced 8 digit code: %v", err)
		}
	})
}

func TestTotpUniformFailuresAndDummyWork(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		secret, _ := e.enrolled("42")
		good := e.code(secret, 0)
		noFactor := e.challenge("99")
		before := e.hasher.DummyCount()
		for name, run := range map[string]func() error{
			"unknown challenge":   func() error { _, err := e.svc.TOTP.VerifyTOTP(e.ctx, token.NewUUID(), good); return err },
			"malformed challenge": func() error { _, err := e.svc.TOTP.VerifyTOTP(e.ctx, "%%", good); return err },
			"no factor":           func() error { _, err := e.svc.TOTP.VerifyTOTP(e.ctx, noFactor.ID, good); return err },
			"recovery no factor":  func() error { _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, noFactor.ID, "abcde-abcde"); return err },
			"unknown for recovery": func() error {
				_, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, token.NewUUID(), "abcde-abcde")
				return err
			},
		} {
			if err := run(); !isUnauth(err) {
				t.Errorf("%s: %v, want ErrUnauthenticated", name, err)
			}
		}
		if got := e.hasher.DummyCount() - before; got != 5 {
			t.Errorf("unknown paths did %d dummy HMACs, want 5", got)
		}
		for name, code := range map[string]string{"empty": "", "letters": "abcdef", "short": "12345", "long": "1234567890123"} {
			if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, code); !isUnauth(err) {
				t.Errorf("%s code: %v", name, err)
			}
		}
		// an expired challenge
		old := e.challenge("42")
		e.clk.Advance(6 * time.Minute)
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, old.ID, e.code(secret, 0)); !isUnauth(err) {
			t.Errorf("expired challenge: %v", err)
		}
		// an unconfirmed factor never verifies a challenge
		if _, err := e.svc.TOTP.Enrol(e.ctx, e.subject("55")); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("55").ID, "123456"); !isUnauth(err) {
			t.Errorf("unconfirmed factor: %v", err)
		}
	})
}

func TestTotpLockoutAfterMaxAttempts(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.MaxAttempts = 3 })
		secret, _ := e.enrolled("42")
		good := e.code(secret, 0)
		wrong := "000000"
		if good == wrong || e.code(secret, 1) == wrong || e.code(secret, -1) == wrong {
			wrong = "000001"
		}
		for i := 0; i < 3; i++ {
			if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, wrong); !isUnauth(err) {
				t.Fatal(err)
			}
		}
		rec, _ := e.st.FindFactor(e.ctx, userType, "42")
		if rec.FailedAttempts != 0 || rec.LockedUntil == nil || !rec.LockedUntil.Equal(e.clk.Now(e.ctx).Add(15*time.Minute)) {
			t.Fatalf("after the lockout: attempts=%d locked_until=%v (want 0 and now+15m)", rec.FailedAttempts, rec.LockedUntil)
		}
		if e.rec.count(events.TotpCodeFailed{}) != 3 || e.rec.count(events.TotpLocked{}) != 1 {
			t.Fatalf("failed=%d locked=%d", e.rec.count(events.TotpCodeFailed{}), e.rec.count(events.TotpLocked{}))
		}
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, good); !isUnauth(err) {
			t.Fatalf("the right code works while locked: %v", err)
		}
		e.clk.Advance(15*time.Minute + time.Second)
		good = e.code(secret, 0)
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, good); err != nil {
			t.Fatalf("after the lockout: %v", err)
		}
		rec, _ = e.st.FindFactor(e.ctx, userType, "42")
		if rec.LockedUntil != nil || rec.FailedAttempts != 0 {
			t.Fatalf("a success must clear the lock state: %+v", rec)
		}
	})
}

func TestTotpSuccessResetsTheFailureCounter(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.MaxAttempts = 3 })
		secret, _ := e.enrolled("42")
		for round := 0; round < 3; round++ { // 2 failures + 1 success, three times: never locked
			e.clk.Advance(31 * time.Second)
			for i := 0; i < 2; i++ {
				_, _ = e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, "abcdef")
			}
			if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, 0)); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if e.rec.count(events.TotpLocked{}) != 0 {
			t.Fatal("locked although every round ended in a success")
		}
	})
}

// Lesson 3: 80 concurrent wrong guesses run at most max_attempts comparisons,
// lock the factor once, and leave the counter reset.
func TestTotpConcurrentGuessesRunAtMostMaxAttemptsComparisons(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.MaxAttempts = 5 })
		secret, _ := e.enrolled("42")
		ids := make([]string, 80)
		for i := range ids {
			ids[i] = e.challenge("42").ID
		}
		wrong := "000000"
		for off := int64(-1); off <= 1; off++ {
			if e.code(secret, off) == wrong {
				wrong = "000001"
			}
		}
		var ok atomic.Int32
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, id, wrong); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 0 {
			t.Fatalf("%d wrong codes succeeded", ok.Load())
		}
		if got := e.rec.count(events.TotpCodeFailed{}); got != 5 {
			t.Fatalf("%d comparisons ran, want exactly the budget 5", got)
		}
		if got := e.rec.count(events.TotpLocked{}); got != 1 {
			t.Fatalf("TotpLocked dispatched %d times, want 1", got)
		}
		rec, _ := e.st.FindFactor(e.ctx, userType, "42")
		if rec.FailedAttempts != 0 || rec.LockedUntil == nil || !rec.LockedUntil.After(e.clk.Now(e.ctx)) {
			t.Fatalf("row = %+v: want attempts reset and locked_until set", rec)
		}
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, e.code(secret, 0)); !isUnauth(err) {
			t.Fatalf("the right code works while locked: %v", err)
		}
	})
}

func TestTotpConcurrentRightCodeIsAcceptedOnce(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		secret, _ := e.enrolled("42")
		e.clk.Advance(31 * time.Second)
		code := e.code(secret, 0)
		ids := make([]string, 20)
		for i := range ids {
			ids[i] = e.challenge("42").ID
		}
		var ok atomic.Int32
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, id, code); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 {
			t.Fatalf("%d concurrent uses of one code succeeded, want exactly 1 (replay)", ok.Load())
		}
	})
}

func TestRecoveryCodeIsSingleUse(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		_, codes := e.enrolled("42")
		c := e.challenge("42")
		spaced := strings.ToUpper(codes[0][:5]) + " " + codes[0][6:] // case, dash and spaces do not matter
		done, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, c.ID, spaced)
		if err != nil || done.UserID != "42" || done.SessionID != c.SessionID {
			t.Fatalf("VerifyRecoveryCode = %+v, %v", done, err)
		}
		if e.rec.count(events.TotpRecoveryCodeUsed{}) != 1 {
			t.Fatal("TotpRecoveryCodeUsed missing")
		}
		if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge("42").ID, codes[0]); !isUnauth(err) {
			t.Fatalf("a spent recovery code verifies: %v", err)
		}
		// another code of the set still works; garbage does not
		if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge("42").ID, codes[1]); err != nil {
			t.Fatalf("second code: %v", err)
		}
		for _, bad := range []string{"", "-", "zzzzz-zzzzz", "abc"} {
			if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge("42").ID, bad); !isUnauth(err) {
				t.Errorf("%q: %v", bad, err)
			}
		}
		// a recovery code is not accepted as a TOTP code, a TOTP code not as a recovery code
		if _, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge("42").ID, codes[2]); !isUnauth(err) {
			t.Errorf("a recovery code passed as a TOTP code: %v", err)
		}
	})
}

func TestRecoveryCodeConcurrentSpendHasOneWinner(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.MaxAttempts = 50 })
		_, codes := e.enrolled("42")
		ids := make([]string, 20)
		for i := range ids {
			ids[i] = e.challenge("42").ID
		}
		var ok atomic.Int32
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, id, codes[0]); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 {
			t.Fatalf("%d concurrent spends of one recovery code succeeded, want 1", ok.Load())
		}
	})
}

func TestDisableAndRegenerateNeedProof(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		s := e.subject("42")
		secret, codes := e.enrolled("42")

		if _, err := e.svc.TOTP.RegenerateRecoveryCodes(e.ctx, s, "000000"); !isUnauth(err) && e.code(secret, 0) != "000000" {
			t.Fatalf("regenerate without proof: %v", err)
		}
		if err := e.svc.TOTP.Disable(e.ctx, s, "nope"); !isUnauth(err) {
			t.Fatalf("disable without proof: %v", err)
		}
		// regenerate with a recovery code as proof replaces the whole set
		fresh, err := e.svc.TOTP.RegenerateRecoveryCodes(e.ctx, s, codes[0])
		if err != nil || len(fresh) != 10 {
			t.Fatalf("regenerate = %v, %v", fresh, err)
		}
		if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge("42").ID, codes[1]); !isUnauth(err) {
			t.Fatalf("an old recovery code survives regeneration: %v", err)
		}
		if _, err := e.svc.TOTP.VerifyRecoveryCode(e.ctx, e.challenge("42").ID, fresh[0]); err != nil {
			t.Fatalf("a new recovery code: %v", err)
		}
		// disable with a current code (next step: the earlier one was spent confirming)
		e.clk.Advance(31 * time.Second)
		if err := e.svc.TOTP.Disable(e.ctx, s, e.code(secret, 0)); err != nil {
			t.Fatalf("disable: %v", err)
		}
		if has, _ := e.svc.TOTP.HasConfirmedFactor(e.ctx, s); has {
			t.Fatal("still confirmed after disable")
		}
		if rec, _ := e.st.FindFactor(e.ctx, userType, "42"); rec != nil {
			t.Fatal("factor row left behind")
		}
		if left, _ := e.st.UnusedRecoveryCodes(e.ctx, "00000000-0000-4000-8000-000000000000"); len(left) != 0 {
			t.Fatal("recovery rows left")
		}
		if e.rec.count(events.TotpDisabled{}) != 1 {
			t.Fatal("TotpDisabled missing")
		}
		if err := e.svc.TOTP.Disable(e.ctx, s, e.code(secret, 1)); !isUnauth(err) {
			t.Fatalf("disable with no factor: %v", err)
		}
		// and the user can enrol again
		if _, err := e.svc.TOTP.Enrol(e.ctx, s); err != nil {
			t.Fatal(err)
		}
	})
}

func TestTotpWrongProofIsCountedAgainstTheLockout(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.TOTP.MaxAttempts = 2 })
		s := e.subject("42")
		secret, _ := e.enrolled("42")
		for i := 0; i < 2; i++ {
			_ = e.svc.TOTP.Disable(e.ctx, s, "abcdef")
		}
		e.clk.Advance(31 * time.Second)
		if err := e.svc.TOTP.Disable(e.ctx, s, e.code(secret, 0)); !isUnauth(err) {
			t.Fatalf("disable works on a locked factor: %v", err)
		}
	})
}

// seedConfirmed writes a confirmed factor row with the given encrypted secret.
func seedConfirmed(t testing.TB, e *env, userID, payload string) {
	t.Helper()
	confirmed := e.clk.Now(e.ctx).Add(-time.Hour)
	if err := e.st.ReplaceUnconfirmedFactor(e.ctx, store.FactorRecord{
		ID: token.NewUUID(), UserType: userType, UserID: userID, SecretEncrypted: payload,
		ConfirmedAt: &confirmed, CreatedAt: confirmed,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedOrForeignSecretNeverVerifies(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		secret := "JBSWY3DPEHPK3PXP"
		good := e.cipher.EncryptString(secret)

		raw, _ := base64.StdEncoding.DecodeString(good)
		var p map[string]string
		_ = json.Unmarshal(raw, &p)
		val, _ := base64.StdEncoding.DecodeString(p["value"])
		val[0] ^= 0x01
		p["value"] = base64.StdEncoding.EncodeToString(val)
		tamperedRaw, _ := json.Marshal(p)
		tampered := base64.StdEncoding.EncodeToString(tamperedRaw)

		otherKey := "base64:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
		foreignCipher, err := crypt.New(otherKey, crypt.AES256GCM)
		if err != nil {
			t.Fatal(err)
		}
		uids := map[string]string{"tampered": "101", "other key": "102", "garbage": "103"}
		for name, payload := range map[string]string{"tampered": tampered, "other key": foreignCipher.EncryptString(secret), "garbage": "not a payload"} {
			uid := uids[name]
			seedConfirmed(t, e, uid, payload)
			step := e.clk.Step()
			c, _ := totp.Code(secret, step, 6)
			done, err := e.svc.TOTP.VerifyTOTP(e.ctx, e.challenge(uid).ID, c)
			if err == nil || done != nil {
				t.Errorf("%s: the factor verified (%+v)", name, done)
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), payload)) {
				t.Errorf("%s: the error leaks a secret: %v", name, err)
			}
		}
	})
}
