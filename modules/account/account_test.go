package account_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

func TestVerificationTokenLifecycle(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				e := newEnv(t, kind, idType)
				sub := e.subject(2)
				d, err := e.svc.Verification.CreateVerificationToken(e.ctx, sub, "  Alice@Example.TEST ", map[string]any{"plan": "pro"})
				if err != nil {
					t.Fatal(err)
				}
				if !tokenShape.MatchString(d.Token) || !strings.HasPrefix(d.Token, d.TokenID+".") || d.Email != "alice@example.test" || d.Subject != sub {
					t.Fatalf("dispatch = %#v token shape %v", d, tokenShape.MatchString(d.Token))
				}
				if !d.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(60 * time.Minute)) {
					t.Fatalf("expires %v", d.ExpiresAt)
				}
				rec, err := e.st.FindEmailVerification(e.ctx, d.TokenID)
				if err != nil || rec == nil {
					t.Fatalf("stored row: %v %v", rec, err)
				}
				_, secret := secretOf(d.Token)
				if rec.TokenHash == secret || rec.TokenHash != e.hasher.Hash(secret).Hash || rec.HashKeyID != "k1" {
					t.Fatalf("the secret must be stored as its HMAC: %+v", rec)
				}
				if rec.EmailHash != e.hasher.Hash("alice@example.test").Hash || rec.EmailMasked != "a***@example.test" {
					t.Fatalf("email columns: %+v", rec)
				}
				if rec.UserType != sub.Type || rec.UserID != sub.ID || rec.Metadata["plan"] != "pro" || rec.VerifiedAt != nil || rec.SentAt == nil {
					t.Fatalf("row: %+v", rec)
				}
				if got := e.verify.last(t); got.Token != d.Token {
					t.Fatal("the sender did not get the token")
				}
				if e.rec.count(events.EmailVerificationTokenCreated{}) != 1 || e.rec.count(events.EmailVerificationSent{}) != 1 {
					t.Fatal("created/sent events missing")
				}
				if strings.Contains(e.rec.dump(), secret) || strings.Contains(e.rec.dump(), "alice@example") {
					t.Fatal("an event carries the secret or the address")
				}
				if strings.Contains(fmt.Sprintf("%v %+v %#v %s", d, d, d, d), secret) || strings.Contains(fmt.Sprintf("%v", *d), secret) {
					t.Fatal("Dispatch printed its token")
				}

				// A wrong secret spends nothing.
				if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, wrongSecretOf(d.Token)); !isInvalid(err) {
					t.Fatalf("wrong secret: %v", err)
				}
				res, err := e.svc.Verification.VerifyEmailToken(e.ctx, d.Token)
				if err != nil || res.Subject != sub || res.EmailMasked != "a***@example.test" {
					t.Fatalf("verify = %+v, %v", res, err)
				}
				if e.rec.count(events.EmailVerified{}) != 1 {
					t.Fatal("EmailVerified missing")
				}
				if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, d.Token); !isInvalid(err) {
					t.Fatalf("a used token verifies again: %v", err)
				}
			})
		}
	})
}

func TestVerificationRefusesMalformedUnknownAndExpired(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, err := e.svc.Verification.CreateVerificationToken(e.ctx, e.subject(1), "a@example.test", nil)
		if err != nil {
			t.Fatal(err)
		}
		before := e.hasher.DummyCount()
		for _, bad := range []string{"", ".", "abc", "abc.", ".def", d.TokenID, d.TokenID + ".", strings.ToUpper(d.Token), d.Token + "0", "not-a-uuid.0123", "00000000-0000-0000-0000-000000000000." + strings.Repeat("a", 64)} {
			if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, bad); !isInvalid(err) {
				t.Fatalf("%q: %v", bad, err)
			}
		}
		if e.hasher.DummyCount() == before {
			t.Fatal("unknown and malformed tokens must still cost one HMAC")
		}
		e.clk.Advance(61 * time.Minute)
		if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("expired: %v", err)
		}
	})
}

func TestVerificationSingleWinnerUnderConcurrency(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Verification.CreateVerificationToken(e.ctx, e.subject(1), "a@example.test", nil)
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, d.Token); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || e.rec.count(events.EmailVerified{}) != 1 {
			t.Fatalf("%d winners, %d events", wins.Load(), e.rec.count(events.EmailVerified{}))
		}
	})
}

func TestResendVerificationNeedsTheTokensAddress(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		sub := e.subject(1)
		d, _ := e.svc.Verification.CreateVerificationToken(e.ctx, sub, "a@example.test", map[string]any{"k": "v"})
		if _, err := e.svc.Verification.ResendVerificationToken(e.ctx, d.TokenID, "other@example.test"); !isInvalid(err) {
			t.Fatalf("another address: %v", err)
		}
		if _, err := e.svc.Verification.ResendVerificationToken(e.ctx, "5d0c7c1e-2b5e-4a0e-9b0e-0d1f6c1f9aff", "a@example.test"); !isInvalid(err) {
			t.Fatalf("unknown id: %v", err)
		}
		n, err := e.svc.Verification.ResendVerificationToken(e.ctx, d.TokenID, " A@Example.test ")
		if err != nil || n.TokenID == d.TokenID || n.Subject != sub || n.Email != "a@example.test" || !tokenShape.MatchString(n.Token) {
			t.Fatalf("resend = %+v, %v", n, err)
		}
		rec, _ := e.st.FindEmailVerification(e.ctx, n.TokenID)
		if rec == nil || rec.Metadata["k"] != "v" {
			t.Fatalf("metadata not carried over: %+v", rec)
		}
		if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, n.Token); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevokeVerificationTokensIsExactPerSubject(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				e := newEnv(t, kind, idType)
				a, b := e.subject(1), e.subject(2)
				da, _ := e.svc.Verification.CreateVerificationToken(e.ctx, a, "a@example.test", nil)
				db, _ := e.svc.Verification.CreateVerificationToken(e.ctx, b, "b@example.test", nil)
				// the same id under a type that differs only in case is another subject (BINARY on MySQL)
				other := account.Subject{Type: strings.ToLower(a.Type), ID: a.ID}
				do, _ := e.svc.Verification.CreateVerificationToken(e.ctx, other, "c@example.test", nil)
				if err := e.svc.Verification.RevokeVerificationTokens(e.ctx, a); err != nil {
					t.Fatal(err)
				}
				if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, da.Token); !isInvalid(err) {
					t.Fatalf("a revoked token verifies: %v", err)
				}
				for _, d := range []*account.Dispatch{db, do} {
					if _, err := e.svc.Verification.VerifyEmailToken(e.ctx, d.Token); err != nil {
						t.Fatalf("another subject's token was revoked: %v", err)
					}
				}
			})
		}
	})
}

func TestSenderFailureIsReportedWithoutTheToken(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		e.verify.fail, e.reset.fail = errors.New("smtp down"), errors.New("smtp down")
		_, err := e.svc.Verification.CreateVerificationToken(e.ctx, e.subject(1), "a@example.test", nil)
		if err == nil || !errors.Is(err, e.verify.fail) {
			t.Fatalf("verification: %v", err)
		}
		_, err = e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		if err == nil || !errors.Is(err, e.reset.fail) {
			t.Fatalf("reset: %v", err)
		}
		if e.rec.count(events.PasswordResetSent{}) != 0 || e.rec.count(events.EmailVerificationSent{}) != 0 {
			t.Fatal("a Sent event for a failed delivery")
		}
	})
}

func TestNoSenderBoundSendsNothing(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *account.Options) { o.VerificationSender, o.ResetSender = nil, nil })
		d, err := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		if err != nil || !tokenShape.MatchString(d.Token) {
			t.Fatalf("%v %v", d, err)
		}
		if e.rec.count(events.PasswordResetSent{}) != 0 || e.rec.count(events.PasswordResetTokenCreated{}) != 1 {
			t.Fatal("Sent is for delivered tokens only; Created always")
		}
	})
}

func TestResetTokenLifecycle(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				e := newEnv(t, kind, idType)
				sub := e.subject(3)
				d, err := e.svc.Reset.CreateResetToken(e.ctx, sub, "Bob@Example.test", map[string]any{"ip": "203.0.113.9"})
				if err != nil || !tokenShape.MatchString(d.Token) || d.Email != "bob@example.test" {
					t.Fatalf("create = %+v, %v", d, err)
				}
				rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID)
				_, secret := secretOf(d.Token)
				if rec == nil || rec.TokenHash != e.hasher.Hash(secret).Hash || rec.EmailHash != e.hasher.Hash("bob@example.test").Hash ||
					rec.MaxAttempts != 5 || rec.Attempts != 0 || rec.EmailMasked != "b***@example.test" || rec.Metadata["ip"] != "203.0.113.9" ||
					!rec.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(60*time.Minute)) {
					t.Fatalf("row: %+v", rec)
				}
				if e.rec.count(events.PasswordResetTokenCreated{}) != 1 || e.rec.count(events.PasswordResetSent{}) != 1 {
					t.Fatal("created/sent events missing")
				}
				if strings.Contains(e.rec.dump(), secret) {
					t.Fatal("an event carries the secret")
				}

				// Verify never spends the token and gives its attempt slot back.
				for i := 0; i < 8; i++ {
					res, err := e.svc.Reset.VerifyResetToken(e.ctx, d.Token)
					if err != nil || res.Subject != sub || res.EmailMasked != "b***@example.test" {
						t.Fatalf("verify %d = %+v, %v", i, res, err)
					}
				}
				if rec, _ = e.st.FindPasswordReset(e.ctx, d.TokenID); rec.Attempts != 0 || rec.UsedAt != nil {
					t.Fatalf("verify left attempts=%d used=%v", rec.Attempts, rec.UsedAt)
				}
				// Another open token of the subject, and one of someone else.
				d2, _ := e.svc.Reset.CreateResetToken(e.ctx, sub, "bob@example.test", nil)
				dOther, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(4), "carol@example.test", nil)

				res, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token)
				if err != nil || res.Subject != sub {
					t.Fatalf("consume = %+v, %v", res, err)
				}
				if e.rec.count(events.PasswordResetTokenConsumed{}) != 1 {
					t.Fatal("PasswordResetTokenConsumed missing")
				}
				if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token); !isInvalid(err) {
					t.Fatalf("a used token consumes again: %v", err)
				}
				if _, err := e.svc.Reset.VerifyResetToken(e.ctx, d2.Token); !isInvalid(err) {
					t.Fatalf("consuming must spend the subject's other open tokens: %v", err)
				}
				if _, err := e.svc.Reset.VerifyResetToken(e.ctx, dOther.Token); err != nil {
					t.Fatalf("another subject's token was spent: %v", err)
				}
			})
		}
	})
}

func TestResetRefusesMalformedUnknownAndExpired(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		before := e.hasher.DummyCount()
		for _, bad := range []string{"", ".", "x", "x.", ".y", d.TokenID, strings.ToUpper(d.Token), "00000000-0000-0000-0000-000000000000." + strings.Repeat("a", 64)} {
			if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, bad); !isInvalid(err) {
				t.Fatalf("%q: %v", bad, err)
			}
		}
		if e.hasher.DummyCount() == before {
			t.Fatal("unknown and malformed tokens must still cost one HMAC")
		}
		e.clk.Advance(61 * time.Minute)
		if _, err := e.svc.Reset.VerifyResetToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("expired: %v", err)
		}
	})
}

// The attempt counter is reserved by a conditional UPDATE before the secret is
// compared: a right secret that finds no slot left is refused.
func TestResetAttemptIsReservedBeforeTheCompare(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		for i := 1; i <= 5; i++ {
			if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, wrongSecretOf(d.Token)); !isInvalid(err) {
				t.Fatalf("wrong %d: %v", i, err)
			}
			if rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID); rec.Attempts != i {
				t.Fatalf("after %d wrong guesses attempts=%d", i, rec.Attempts)
			}
		}
		if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("the right secret with no slot left was accepted: %v", err)
		}
		if _, err := e.svc.Reset.VerifyResetToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("verify with no slot left: %v", err)
		}
		if rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID); rec.Attempts != 5 || rec.UsedAt != nil {
			t.Fatalf("row: %+v", rec)
		}
	})
}

func TestResetAttemptsHoldUnderConcurrentGuesses(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		var wg sync.WaitGroup
		var ok atomic.Int32
		for i := 0; i < 80; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, wrongSecretOf(d.Token)); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID)
		if ok.Load() != 0 || rec.Attempts != 5 {
			t.Fatalf("%d accepted, attempts=%d (want 0, exactly 5)", ok.Load(), rec.Attempts)
		}
		if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("the locked token consumed: %v", err)
		}
	})
}

func TestResetConsumeHasOneWinner(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *account.Options) { o.ResetMaxAttempts = 200 })
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || e.rec.count(events.PasswordResetTokenConsumed{}) != 1 {
			t.Fatalf("%d winners, %d events", wins.Load(), e.rec.count(events.PasswordResetTokenConsumed{}))
		}
	})
}

func TestResetMaxAttemptsFollowsTheOption(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer", func(o *account.Options) { o.ResetMaxAttempts = 2 })
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
		if rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID); rec.MaxAttempts != 2 {
			t.Fatalf("max_attempts=%d", rec.MaxAttempts)
		}
		for i := 0; i < 2; i++ {
			_, _ = e.svc.Reset.ConsumeResetToken(e.ctx, wrongSecretOf(d.Token))
		}
		if _, err := e.svc.Reset.ConsumeResetToken(e.ctx, d.Token); !isInvalid(err) {
			t.Fatalf("%v", err)
		}
	})
}

func TestResetResultEmailMatches(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "Bob@Example.test", nil)
		res, err := e.svc.Reset.VerifyResetToken(e.ctx, d.Token)
		if err != nil {
			t.Fatal(err)
		}
		for email, want := range map[string]bool{
			"bob@example.test": true, "  BOB@example.TEST ": true, "bob@example.test.": false, "rob@example.test": false, "": false, "bob@example.testx": false,
		} {
			if res.EmailMatches(email) != want {
				t.Fatalf("EmailMatches(%q) = %v, want %v", email, !want, want)
			}
		}
	})
}

// A consumption for another address is refused and spends nothing: the right
// address still works afterwards. The failed try counts as an attempt.
func TestConsumeForEmailMismatchIsRefused(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "bob@example.test", nil)
		if _, err := e.svc.Reset.ConsumeResetTokenForEmail(e.ctx, d.Token, "mallory@example.test"); !isInvalid(err) {
			t.Fatalf("another address: %v", err)
		}
		rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID)
		if rec.UsedAt != nil || rec.Attempts != 1 {
			t.Fatalf("after a mismatch: used=%v attempts=%d", rec.UsedAt, rec.Attempts)
		}
		if e.rec.count(events.PasswordResetTokenConsumed{}) != 0 {
			t.Fatal("a mismatch consumed the token")
		}
		res, err := e.svc.Reset.ConsumeResetTokenForEmail(e.ctx, d.Token, " BOB@example.test ")
		if err != nil || !res.EmailMatches("bob@example.test") {
			t.Fatalf("the right address: %+v %v", res, err)
		}
		if _, err := e.svc.Reset.ConsumeResetTokenForEmail(e.ctx, d.Token, "bob@example.test"); !isInvalid(err) {
			t.Fatalf("used: %v", err)
		}
	})
}

func TestRevokeResetTokensIsExactPerSubject(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		for _, idType := range []string{"integer", "uuid"} {
			t.Run(idType, func(t *testing.T) {
				e := newEnv(t, kind, idType)
				a := e.subject(1)
				da, _ := e.svc.Reset.CreateResetToken(e.ctx, a, "a@example.test", nil)
				other := account.Subject{Type: strings.ToLower(a.Type), ID: a.ID}
				do, _ := e.svc.Reset.CreateResetToken(e.ctx, other, "o@example.test", nil)
				if err := e.svc.Reset.RevokeResetTokens(e.ctx, a); err != nil {
					t.Fatal(err)
				}
				if _, err := e.svc.Reset.VerifyResetToken(e.ctx, da.Token); !isInvalid(err) {
					t.Fatalf("revoked: %v", err)
				}
				if _, err := e.svc.Reset.VerifyResetToken(e.ctx, do.Token); err != nil {
					t.Fatalf("a subject differing in case was revoked: %v", err)
				}
			})
		}
	})
}

func TestStoreRejectsUnknownIDsAsNil(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		for _, id := range []string{"", "nope", "5d0c7c1e-2b5e-4a0e-9b0e-0d1f6c1f9aff", strings.ToUpper("5d0c7c1e-2b5e-4a0e-9b0e-0d1f6c1f9aff")} {
			if r, err := e.st.FindPasswordReset(e.ctx, id); r != nil || err != nil {
				t.Fatalf("%q: %v %v", id, r, err)
			}
			if r, err := e.st.FindEmailVerification(e.ctx, id); r != nil || err != nil {
				t.Fatalf("%q: %v %v", id, r, err)
			}
			if won, err := e.st.ConsumePasswordReset(e.ctx, id, e.clk.Now(e.ctx)); won || err != nil {
				t.Fatalf("%q: %v %v", id, won, err)
			}
		}
	})
}

// A row PHP wrote (metadata "[]", its own timestamps) verifies in every store.
func TestPHPShapedRowsAreUsable(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, "integer")
		sub := e.subject(5)
		id, secret := "0195f7e0-1111-7222-8333-444455556666", strings.Repeat("ab", 32)
		h := e.hasher.Hash(secret)
		now := e.clk.Now(e.ctx)
		err := e.st.InsertPasswordReset(e.ctx, store.PasswordResetRecord{
			ID: id, UserType: sub.Type, UserID: sub.ID, EmailHash: e.hasher.Hash("php@example.test").Hash, EmailMasked: "p***@example.test",
			TokenHash: h.Hash, HashKeyID: h.KeyID, MaxAttempts: 5, Metadata: nil, SentAt: &now, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.svc.Reset.ConsumeResetTokenForEmail(e.ctx, id+"."+secret, "php@example.test")
		if err != nil || res.Subject != sub {
			t.Fatalf("%+v %v", res, err)
		}
	})
}
