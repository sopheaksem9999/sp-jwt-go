package mfa_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/mfa"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

func TestContextSerializesLikePHP(t *testing.T) {
	c := mfa.Context{Scopes: []string{"a", "b"}, Claims: map[string]any{"tenant": "acme"}, SessionID: "s1", DeviceID: "d1"}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"scopes":["a","b"],"claims":{"tenant":"acme"},"subject_type":null,"subject_id":null,"audience":null,"device_id":"d1","device_name":null,"session_id":"s1","metadata":[]}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
	var back mfa.Context
	if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back.Scopes, c.Scopes) || back.Claims["tenant"] != "acme" || back.DeviceID != "d1" || back.SubjectType != "" {
		t.Fatalf("round trip: %+v, %v", back, err)
	}
	// PHP writes [] for an empty array wherever a map is expected, and may omit keys.
	var php mfa.Context
	if err := json.Unmarshal([]byte(`{"scopes":[],"claims":[],"subject_type":"user","subject_id":"9","metadata":[]}`), &php); err != nil || php.SubjectType != "user" || php.SubjectID != "9" || len(php.Claims) != 0 {
		t.Fatalf("php shape: %+v, %v", php, err)
	}
	req := mfa.Context{Scopes: []string{"x"}, SubjectType: "user", SubjectID: "9", Audience: "aud", DeviceID: "d", DeviceName: "n", SessionID: "sid"}.IssueRequest(userType, "42")
	if req.UserType != userType || req.UserID != "42" || req.SessionID != "sid" || req.Audience != "aud" || req.DeviceName != "n" || req.SubjectID != "9" || !reflect.DeepEqual(req.Scopes, []string{"x"}) {
		t.Fatalf("IssueRequest = %+v", req)
	}
}

func TestChallengeLifecycle(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				e := newEnv(t, kind, idType)
				uid := "42"
				if idType == "uuid" {
					uid = "5d0c7c1e-2b5e-4a0e-9b0e-0d1f6c1f9a11"
				}
				c, err := e.svc.Challenges.Create(e.ctx, e.subject(uid), mfa.Context{Scopes: []string{"records:read"}, Claims: map[string]any{"tenant": "acme"}})
				if err != nil {
					t.Fatal(err)
				}
				if !token.IsUUID(c.ID) || !token.IsUUID(c.SessionID) || !reflect.DeepEqual(c.Methods, []string{"otp"}) {
					t.Fatalf("challenge = %+v", c)
				}
				if !c.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(5 * time.Minute)) {
					t.Fatalf("expires %v", c.ExpiresAt)
				}
				if e.rec.count(events.MfaChallengeCreated{}) != 1 {
					t.Fatal("MfaChallengeCreated was not dispatched")
				}
				got, err := e.svc.Challenges.Resolve(e.ctx, c.ID)
				if err != nil || got.UserID != uid || got.UserType != userType || got.SessionID != c.SessionID || got.Context.Claims["tenant"] != "acme" {
					t.Fatalf("Resolve = %+v, %v", got, err)
				}
				done, err := e.svc.Challenges.Complete(e.ctx, c.ID)
				if err != nil || done.UserID != uid || done.SessionID != c.SessionID || !reflect.DeepEqual(done.Context.Scopes, []string{"records:read"}) || done.Context.SessionID != c.SessionID {
					t.Fatalf("Complete = %+v, %v", done, err)
				}
				if e.rec.count(events.MfaChallengeCompleted{}) != 1 {
					t.Fatal("MfaChallengeCompleted was not dispatched")
				}
				if _, err := e.svc.Challenges.Complete(e.ctx, c.ID); !isUnauth(err) {
					t.Fatalf("a completed challenge completes again: %v", err)
				}
				if _, err := e.svc.Challenges.Resolve(e.ctx, c.ID); !isUnauth(err) {
					t.Fatalf("a completed challenge resolves: %v", err)
				}
			})
		}
	})
}

func TestChallengeKeepsAGivenSessionAndRejectsEveryBadId(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		sid := token.NewUUID()
		c, err := e.svc.Challenges.Create(e.ctx, e.subject("1"), mfa.Context{SessionID: sid})
		if err != nil {
			t.Fatal(err)
		}
		if c.SessionID != sid {
			t.Fatalf("session id = %q", c.SessionID)
		}
		for name, id := range map[string]string{"unknown": token.NewUUID(), "malformed": "not-a-uuid", "empty": "", "injection": "x' OR '1'='1", "upper": strings.ToUpper(c.ID) + "x"} {
			if _, err := e.svc.Challenges.Resolve(e.ctx, id); !isUnauth(err) {
				t.Errorf("%s: Resolve = %v, want ErrUnauthenticated", name, err)
			}
		}
		// expiry
		e.clk.Advance(5*time.Minute + time.Second)
		if _, err := e.svc.Challenges.Resolve(e.ctx, c.ID); !isUnauth(err) {
			t.Fatalf("an expired challenge resolves: %v", err)
		}
		c2 := e.challenge("1")
		if err := e.svc.Challenges.Expire(e.ctx, c2.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Challenges.Complete(e.ctx, c2.ID); !isUnauth(err) {
			t.Fatalf("an expired-by-hand challenge completes: %v", err)
		}
	})
}

func TestChallengeMethodsIncludeTotpOnlyForAConfirmedFactor(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		if c := e.challenge("7"); !reflect.DeepEqual(c.Methods, []string{"otp"}) {
			t.Fatalf("methods = %v", c.Methods)
		}
		if _, err := e.svc.TOTP.Enrol(e.ctx, e.subject("7")); err != nil { // enrolled, not confirmed
			t.Fatal(err)
		}
		if c := e.challenge("7"); !reflect.DeepEqual(c.Methods, []string{"otp"}) {
			t.Fatalf("an unconfirmed factor counts: %v", c.Methods)
		}
		e.enrolled("8")
		if c := e.challenge("8"); !reflect.DeepEqual(c.Methods, []string{"otp", "totp"}) {
			t.Fatalf("methods = %v", c.Methods)
		}
		if c := e.challenge("9"); !reflect.DeepEqual(c.Methods, []string{"otp"}) {
			t.Fatalf("another user's factor counts: %v", c.Methods)
		}
	})
}

var dest = mfa.Destination{Channel: "email", Normalized: "user@example.test", Masked: "u***@example.test"}

func TestOTPCreateStoresOnlyAHashAndDeliversThePlaintext(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, err := e.svc.OTP.Create(e.ctx, c, dest)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Code) != 6 || strings.Trim(d.Code, "0123456789") != "" {
			t.Fatalf("code %q is not six digits", d.Code)
		}
		if got := e.send.last(t); got.Code != d.Code || got.Destination != dest.Normalized || got.Channel != "email" {
			t.Fatalf("sent %+v", got)
		}
		rec, err := e.st.FindOTP(e.ctx, d.OTPID)
		if err != nil || rec == nil {
			t.Fatalf("row: %v, %v", rec, err)
		}
		hashed := e.hasher.Hash(d.Code)
		if rec.CodeHash != hashed.Hash || rec.HashKeyID != hashed.KeyID || rec.CodeHash == d.Code {
			t.Fatalf("code_hash is not the keyed hash: %+v", rec)
		}
		if rec.DestinationHash != e.hasher.Hash(dest.Normalized).Hash || rec.DestinationMasked != dest.Masked || rec.MaxAttempts != 5 || rec.Attempts != 0 || rec.Channel != "email" {
			t.Fatalf("row = %+v", rec)
		}
		if !rec.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(5 * time.Minute)) {
			t.Fatalf("expires %v", rec.ExpiresAt)
		}
		for _, s := range []string{fmt.Sprint(d), fmt.Sprintf("%#v", d), fmt.Sprintf("%+v", d)} {
			if strings.Contains(s, d.Code) {
				t.Fatalf("Dispatch prints the code: %s", s)
			}
		}
		if e.rec.count(events.OtpCodeCreated{}) != 1 {
			t.Fatal("OtpCodeCreated was not dispatched")
		}
	})
}

func TestOTPDeliveryFailureRollsTheCodeBack(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		e.send.fail = fmt.Errorf("gateway down")
		if _, err := e.svc.OTP.Create(e.ctx, c, dest); err == nil || !strings.Contains(err.Error(), "gateway down") {
			t.Fatalf("Create = %v, want the sender's error", err)
		}
		if open, _ := e.st.LatestOpenOTP(e.ctx, c.ID); open != nil {
			t.Fatal("a failed delivery left a code behind")
		}
		if e.rec.count(events.OtpCodeCreated{}) != 0 {
			t.Fatal("OtpCodeCreated was dispatched for a failed delivery")
		}
	})
}

func TestOTPWithoutASenderStillCreatesTheCode(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.Sender = nil })
		d, err := e.svc.OTP.Create(e.ctx, e.challenge("1"), dest)
		if err != nil || d.Code == "" {
			t.Fatalf("Create = %+v, %v", d, err)
		}
	})
}

func TestOTPVerifyCompletesTheChallengeOnce(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)
		done, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code)
		if err != nil || done.UserID != "1" || done.SessionID != c.SessionID {
			t.Fatalf("Verify = %+v, %v", done, err)
		}
		if e.rec.count(events.OtpCodeVerified{}) != 1 || e.rec.count(events.MfaChallengeCompleted{}) != 1 {
			t.Fatal("verified/completed events missing")
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); !isUnauth(err) {
			t.Fatalf("a replayed code verifies: %v", err)
		}
	})
}

func TestOTPUniformFailureAndDummyWorkOnUnknownPaths(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)

		before := e.hasher.DummyCount()
		for name, run := range map[string]func() error{
			"unknown challenge":   func() error { _, err := e.svc.OTP.Verify(e.ctx, token.NewUUID(), "123456"); return err },
			"malformed challenge": func() error { _, err := e.svc.OTP.Verify(e.ctx, "nope", "123456"); return err },
			"no code issued":      func() error { _, err := e.svc.OTP.Verify(e.ctx, e.challenge("2").ID, "123456"); return err },
		} {
			if err := run(); !isUnauth(err) {
				t.Errorf("%s: %v, want ErrUnauthenticated", name, err)
			}
		}
		if got := e.hasher.DummyCount() - before; got != 3 {
			t.Errorf("unknown paths did %d dummy HMACs, want 3", got)
		}

		wrong := "000000"
		if d.Code == wrong {
			wrong = "000001"
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, wrong); !isUnauth(err) {
			t.Fatalf("wrong code: %v", err)
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, ""); !isUnauth(err) {
			t.Fatalf("empty code: %v", err)
		}
		e.clk.Advance(5*time.Minute + time.Second) // expired code and challenge
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); !isUnauth(err) {
			t.Fatalf("expired: %v", err)
		}
	})
}

func TestOTPLocksAfterMaxAttemptsEvenForTheRightCode(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)
		wrong := "000000"
		if d.Code == wrong {
			wrong = "000001"
		}
		for i := 0; i < 5; i++ {
			if _, err := e.svc.OTP.Verify(e.ctx, c.ID, wrong); !isUnauth(err) {
				t.Fatal(err)
			}
		}
		if e.rec.count(events.OtpCodeFailed{}) != 5 || e.rec.count(events.OtpCodeLocked{}) < 1 {
			t.Fatalf("failed=%d locked=%d", e.rec.count(events.OtpCodeFailed{}), e.rec.count(events.OtpCodeLocked{}))
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); !isUnauth(err) {
			t.Fatalf("the right code works after the lock: %v", err)
		}
		rec, _ := e.st.FindOTP(e.ctx, d.OTPID)
		if rec.Attempts != 5 || rec.VerifiedAt != nil {
			t.Fatalf("row = %+v", rec)
		}
	})
}

// Lesson 3: the attempt slot is reserved by a conditional UPDATE before the
// comparison, so 80 concurrent guesses run at most max_attempts comparisons.
func TestOTPConcurrentGuessesRunAtMostMaxAttemptsComparisons(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *mfa.Options) { o.OTP.MaxAttempts = 5 })
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)
		var ok atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 80; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.OTP.Verify(e.ctx, c.ID, "00000"+fmt.Sprint(i%2)); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 0 && d.Code != "000000" && d.Code != "000001" {
			t.Fatalf("%d wrong guesses succeeded", ok.Load())
		}
		if got := e.rec.count(events.OtpCodeFailed{}); got > 5 {
			t.Fatalf("%d comparisons ran, want at most 5", got)
		}
		rec, _ := e.st.FindOTP(e.ctx, d.OTPID)
		if rec.Attempts != 5 {
			t.Fatalf("attempts = %d, want exactly the budget 5", rec.Attempts)
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); !isUnauth(err) {
			t.Fatalf("the right code works after the budget is spent: %v", err)
		}
	})
}

func TestOTPConcurrentRightCodeCompletesOnce(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)
		var ok atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 {
			t.Fatalf("%d concurrent verifies succeeded, want exactly 1", ok.Load())
		}
		if got := e.rec.count(events.MfaChallengeCompleted{}); got != 1 {
			t.Fatalf("MfaChallengeCompleted dispatched %d times", got)
		}
	})
}

func TestOTPResendRetiresTheOldCodeInFavourOfTheNewest(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		first, _ := e.svc.OTP.Create(e.ctx, c, dest)
		e.clk.Advance(2 * time.Second)
		second, err := e.svc.OTP.Resend(e.ctx, first.OTPID, mfa.Destination{Normalized: dest.Normalized})
		if err != nil {
			t.Fatal(err)
		}
		if second.OTPID == first.OTPID || e.send.last(t).Code != second.Code || e.send.last(t).Channel != "email" {
			t.Fatalf("resend sent %+v", e.send.last(t))
		}
		if e.rec.count(events.OtpCodeResent{}) != 1 {
			t.Fatal("OtpCodeResent missing")
		}
		if first.Code != second.Code { // a 1-in-10^6 collision would make this check meaningless
			if _, err := e.svc.OTP.Verify(e.ctx, c.ID, first.Code); !isUnauth(err) {
				t.Fatalf("the old code still verifies: %v", err)
			}
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, second.Code); err != nil {
			t.Fatalf("the new code: %v", err)
		}
		if _, err := e.svc.OTP.Resend(e.ctx, token.NewUUID(), dest); err == nil {
			t.Fatal("resend of an unknown code succeeded")
		}
	})
}

func TestOTPRevokeExpiresTheCode(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		c := e.challenge("1")
		d, _ := e.svc.OTP.Create(e.ctx, c, dest)
		if err := e.svc.OTP.Revoke(e.ctx, d.OTPID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.OTP.Verify(e.ctx, c.ID, d.Code); !isUnauth(err) {
			t.Fatalf("a revoked code verifies: %v", err)
		}
		if e.rec.count(events.OtpCodeExpired{}) != 1 {
			t.Fatal("OtpCodeExpired missing")
		}
	})
}

func TestOTPDigitsOption(t *testing.T) {
	e := newEnv(t, "memory", "integer", func(o *mfa.Options) { o.OTP.Digits = 8 })
	d, err := e.svc.OTP.Create(e.ctx, e.challenge("1"), dest)
	if err != nil || len(d.Code) != 8 {
		t.Fatalf("code %q, %v", d.Code, err)
	}
}
