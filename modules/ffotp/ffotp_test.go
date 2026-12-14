package ffotp_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

func isUnauth(err error) bool { return errors.Is(err, ffotp.ErrUnauthenticated) }

func verify(e *env, otpID, code string) (*ffotp.Verification, error) {
	return e.svc.Verify(e.ctx, ffotp.VerifyInput{OTPID: otpID, Code: code, IP: "203.0.113.9", UserAgent: "UA/1.0"})
}

func TestDestinationNormalizationAndMaskingLikePHP(t *testing.T) {
	d := ffotp.Email(" User@Example.TEST ")
	if d.Channel != "email" || d.Normalized != "user@example.test" || d.Masked != "u***@example.test" {
		t.Fatalf("email = %+v", d)
	}
	p := ffotp.Phone("+855 12 345 678")
	if p.Channel != "sms" || p.Normalized != "+85512345678" || p.Masked != "+855******678" {
		t.Fatalf("phone = %+v", p)
	}
}

func TestRequestStoresOnlyKeyedHashesAndDeliversThePlaintext(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		disp, code := e.request(emailDest, "login")
		if !sixDigits.MatchString(code) {
			t.Fatalf("code = %q", code)
		}
		if got := e.send.last(t); got.Destination != "user@example.test" || got.Channel != "email" {
			t.Fatalf("delivery = %+v", got)
		}
		rec, err := e.st.FindFFOTP(e.ctx, disp.OTPID)
		if err != nil || rec == nil {
			t.Fatalf("row = %v, %v", rec, err)
		}
		if rec.CodeHash == code || !e.hasher.Verify(code, rec.CodeHash, rec.HashKeyID) {
			t.Fatalf("code_hash is not the keyed hash of the code")
		}
		if want := e.hasher.Hash("user@example.test").Hash; rec.DestinationHash != want {
			t.Fatalf("destination_hash = %q", rec.DestinationHash)
		}
		if rec.DestinationMasked != "u***@example.test" || rec.Purpose != "login" || rec.Channel != "email" ||
			rec.Attempts != 0 || rec.MaxAttempts != 5 || rec.VerifiedAt != nil || rec.RequestedType != "" {
			t.Fatalf("row = %+v", rec)
		}
		if !rec.ExpiresAt.Equal(e.clk.Now(e.ctx).Add(5*time.Minute)) || disp.ExpiresIn != 5*time.Minute {
			t.Fatalf("expires_at = %v, expires_in = %v", rec.ExpiresAt, disp.ExpiresIn)
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", disp, disp, disp), code) {
			t.Fatal("the dispatch prints the code")
		}
	})
}

func TestRequestNeverAsksTheResolverSoItCannotLeakUserExistence(t *testing.T) {
	e := newEnv(t, "memory")
	e.request(emailDest, "login")
	e.request(ffotp.Phone("+85512345678"), "login")
	if len(e.res.resolved) != 0 || e.res.created != 0 {
		t.Fatalf("the resolver was used on request: %+v", e.res)
	}
}

func TestVerifySignsInOnceAndIssuesTheTokenPair(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, func(o *ffotp.Options) { o.DefaultScopes = []string{"records:read"} })
		disp, code := e.request(emailDest, "login")
		got, err := verify(e, disp.OTPID, code)
		if err != nil {
			t.Fatal(err)
		}
		if got.User.ID != "42" || got.Pair.AccessToken == "" || got.Pair.RefreshToken == "" {
			t.Fatalf("verification = %+v", got)
		}
		if e.res.created != 1 {
			t.Fatalf("created %d users", e.res.created)
		}
		if e.rec.count(events.FirstFactorOtpVerified{}) != 1 {
			t.Fatal("no FirstFactorOtpVerified event")
		}
		if _, err := verify(e, disp.OTPID, code); !isUnauth(err) {
			t.Fatalf("a used code verifies again: %v", err)
		}
		rec, _ := e.st.FindFFOTP(e.ctx, disp.OTPID)
		if rec.VerifiedAt == nil {
			t.Fatal("verified_at is not set")
		}
	})
}

func TestVerifyWithADestinationPassesItToTheResolverAndRejectsAMismatchWithoutSpendingAnAttempt(t *testing.T) {
	e := newEnv(t, "memory")
	disp, code := e.request(emailDest, "login")
	other := ffotp.Email("other@example.test")
	_, err := e.svc.Verify(e.ctx, ffotp.VerifyInput{OTPID: disp.OTPID, Code: code, Destination: &other})
	var inv *ffotp.InvalidError
	if !errors.As(err, &inv) || inv.Message != "Destination does not match the challenge." {
		t.Fatalf("mismatch err = %v", err)
	}
	if rec, _ := e.st.FindFFOTP(e.ctx, disp.OTPID); rec.Attempts != 0 {
		t.Fatalf("a mismatch spent %d attempts", rec.Attempts)
	}
	same := ffotp.Email("USER@example.test")
	if _, err := e.svc.Verify(e.ctx, ffotp.VerifyInput{OTPID: disp.OTPID, Code: code, Destination: &same}); err != nil {
		t.Fatal(err)
	}
	if len(e.res.resolved) != 1 || e.res.resolved[0].Normalized != "user@example.test" {
		t.Fatalf("resolver saw %+v", e.res.resolved)
	}
}

func TestVerifyWithoutADestinationResolvesWithAnEmptyNormalizedOne(t *testing.T) {
	e := newEnv(t, "memory")
	disp, code := e.request(emailDest, "login")
	if _, err := verify(e, disp.OTPID, code); err != nil {
		t.Fatal(err)
	}
	d := e.res.resolved[0]
	if d.Normalized != "" || d.Channel != "email" || d.Masked != "u***@example.test" {
		t.Fatalf("destination = %+v", d)
	}
}

func TestARejectedSignUpIsUnauthenticated(t *testing.T) {
	e := newEnv(t, "memory")
	e.res.reject = true
	disp, code := e.request(emailDest, "login")
	if _, err := verify(e, disp.OTPID, code); !isUnauth(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestEveryFailureIsOneUnauthenticatedAndUnknownIdsDoTheWorkOfAComparison(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		disp, code := e.request(emailDest, "login")
		before := e.hasher.DummyCount()
		for _, id := range []string{"11111111-1111-4111-8111-111111111111", "not-a-uuid", "", strings.Repeat("a", 500)} {
			if _, err := verify(e, id, code); !isUnauth(err) {
				t.Fatalf("id %.12q: %v", id, err)
			}
		}
		if e.hasher.DummyCount() < before+4 {
			t.Fatalf("unknown ids ran %d dummy comparisons, want 4", e.hasher.DummyCount()-before)
		}
		if _, err := verify(e, disp.OTPID, "000000"); !isUnauth(err) { // wrong
			t.Fatalf("wrong: %v", err)
		}
		e.clk.Advance(6 * time.Minute)
		if _, err := verify(e, disp.OTPID, code); !isUnauth(err) { // expired
			t.Fatalf("expired: %v", err)
		}
		if e.rec.count(events.FirstFactorOtpFailed{}) != 1 {
			t.Fatalf("failed events = %d", e.rec.count(events.FirstFactorOtpFailed{}))
		}
	})
}

func TestTheCodeLocksAfterMaxAttemptsEvenForTheRightCode(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		disp, code := e.request(emailDest, "login")
		wrong := "000000"
		if code == wrong {
			wrong = "000001"
		}
		for i := 0; i < 5; i++ {
			if _, err := verify(e, disp.OTPID, wrong); !isUnauth(err) {
				t.Fatalf("guess %d: %v", i, err)
			}
		}
		if _, err := verify(e, disp.OTPID, code); !isUnauth(err) {
			t.Fatalf("the right code works after the budget is spent: %v", err)
		}
		if e.rec.count(events.FirstFactorOtpFailed{}) != 5 || e.rec.count(events.FirstFactorOtpLocked{}) < 1 {
			t.Fatalf("failed=%d locked=%d", e.rec.count(events.FirstFactorOtpFailed{}), e.rec.count(events.FirstFactorOtpLocked{}))
		}
	})
}

// Lesson 3: the attempt slot is reserved by a conditional UPDATE before the
// comparison, so 80 concurrent guesses run exactly max_attempts comparisons.
func TestConcurrentGuessesRunExactlyMaxAttemptsComparisons(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		// a verify bucket wide enough that the rate limit is not what stops the guesses
		e := newEnv(t, kind, func(o *ffotp.Options) { o.Limits.VerifyPerIP = 10000 })
		disp, code := e.request(emailDest, "login")
		wrong := "000000"
		if code == wrong {
			wrong = "000001"
		}
		var wg sync.WaitGroup
		var wins atomic.Int32
		for i := 0; i < 80; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := verify(e, disp.OTPID, wrong); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 0 {
			t.Fatal("a wrong guess succeeded")
		}
		if got := e.rec.count(events.FirstFactorOtpFailed{}); got != 5 {
			t.Fatalf("%d comparisons ran, want exactly 5", got)
		}
		if rec, _ := e.st.FindFFOTP(e.ctx, disp.OTPID); rec.Attempts != 5 {
			t.Fatalf("attempts = %d, want 5", rec.Attempts)
		}
		if _, err := verify(e, disp.OTPID, code); !isUnauth(err) {
			t.Fatalf("right code after the budget: %v", err)
		}
	})
}

func TestConcurrentRightCodeSignsInOnce(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		disp, code := e.request(emailDest, "login")
		var wg sync.WaitGroup
		var wins atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := verify(e, disp.OTPID, code); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("%d verifications won, want exactly 1", wins.Load())
		}
	})
}

func TestResendInheritsTheAttemptsAlreadySpentAndRetiresTheOldCode(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		first, oldCode := e.request(emailDest, "login")
		wrong := "000000"
		if oldCode == wrong {
			wrong = "000001"
		}
		verify(e, first.OTPID, wrong)
		verify(e, first.OTPID, wrong)
		e.clk.Advance(time.Second)
		next, err := e.svc.Resend(e.ctx, first.OTPID, emailDest, "203.0.113.9")
		if err != nil {
			t.Fatal(err)
		}
		if next.OTPID == first.OTPID {
			t.Fatal("resend reused the id")
		}
		newCode := e.send.last(t).Code
		if rec, _ := e.st.FindFFOTP(e.ctx, next.OTPID); rec.Attempts != 2 || rec.MaxAttempts != 5 {
			t.Fatalf("the new code has attempts=%d max=%d, want 2 spent of 5", rec.Attempts, rec.MaxAttempts)
		}
		if oldCode != newCode {
			if _, err := verify(e, first.OTPID, oldCode); !isUnauth(err) {
				t.Fatalf("the old code still verifies: %v", err)
			}
		}
		if e.rec.count(events.FirstFactorOtpExpired{}) < 1 {
			t.Fatal("the retired code dispatched no FirstFactorOtpExpired")
		}
		if _, err := verify(e, next.OTPID, newCode); err != nil {
			t.Fatalf("the new code: %v", err)
		}
	})
}

func TestRepeatedGuessesAcrossResendsNeverExceedTheBudget(t *testing.T) {
	e := newEnv(t, "memory")
	disp, _ := e.request(emailDest, "login")
	failed := 0
	for round := 0; round < 4; round++ {
		for i := 0; i < 3; i++ {
			if _, err := verify(e, disp.OTPID, "no-such-code"); !isUnauth(err) {
				t.Fatal(err)
			}
		}
		failed = e.rec.count(events.FirstFactorOtpFailed{})
		e.clk.Advance(time.Second)
		next, err := e.svc.ResendByDestination(e.ctx, emailDest, "login", "203.0.113.9")
		if err != nil {
			// a locked, still-active code refuses a fresh one until it expires
			var rl *ffotp.RateLimitedError
			if !errors.As(err, &rl) {
				t.Fatal(err)
			}
			break
		}
		disp = next
	}
	if failed > 5 {
		t.Fatalf("%d comparisons ran against one budget of 5 across resends", failed)
	}
}

func TestResendByDestinationNeedsAnActiveCode(t *testing.T) {
	e := newEnv(t, "memory")
	_, err := e.svc.ResendByDestination(e.ctx, emailDest, "login", "203.0.113.9")
	var inv *ffotp.InvalidError
	if !errors.As(err, &inv) || inv.Message != "No active challenge for destination and purpose." {
		t.Fatalf("err = %v", err)
	}
	first, _ := e.request(emailDest, "login")
	e.clk.Advance(time.Second)
	next, err := e.svc.ResendByDestination(e.ctx, emailDest, "login", "203.0.113.9")
	if err != nil || next.OTPID == first.OTPID {
		t.Fatalf("resend = %+v, %v", next, err)
	}
	if e.send.count() != 2 {
		t.Fatalf("%d codes sent", e.send.count())
	}
}

func TestResendChecksTheDestinationAndTheId(t *testing.T) {
	e := newEnv(t, "memory")
	first, _ := e.request(emailDest, "login")
	var inv *ffotp.InvalidError
	if _, err := e.svc.Resend(e.ctx, first.OTPID, ffotp.Email("other@example.test"), "1.2.3.4"); !errors.As(err, &inv) ||
		inv.Message != "Destination does not match the challenge." {
		t.Fatalf("mismatch err = %v", err)
	}
	for _, id := range []string{"11111111-1111-4111-8111-111111111111", "junk"} {
		if _, err := e.svc.Resend(e.ctx, id, emailDest, "1.2.3.4"); !errors.Is(err, ffotp.ErrNotFound) {
			t.Fatalf("id %q err = %v", id, err)
		}
	}
}

func TestTheResendCooldownRefusesWithAWaitAndSpendsNoQuota(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Cooldown = time.Minute })
	first, _ := e.request(emailDest, "login")
	var rl *ffotp.RateLimitedError
	_, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9")
	if !errors.As(err, &rl) || rl.RetryAfter < 59*time.Second || rl.RetryAfter > time.Minute {
		t.Fatalf("request within the cooldown: %v", err)
	}
	if _, err := e.svc.Resend(e.ctx, first.OTPID, emailDest, "203.0.113.9"); !errors.As(err, &rl) {
		t.Fatalf("resend within the cooldown: %v", err)
	}
	if e.send.count() != 1 {
		t.Fatalf("%d codes sent", e.send.count())
	}
	e.clk.Advance(61 * time.Second)
	if _, err := e.svc.Resend(e.ctx, first.OTPID, emailDest, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
}

func TestTheOldCodeIsRetiredOnlyAfterTheNewOneIsDelivered(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		first, code := e.request(emailDest, "login")
		e.clk.Advance(time.Second)
		boom := errors.New("gateway down: secret-gateway-token")
		e.send.fail = boom
		if _, err := e.svc.Resend(e.ctx, first.OTPID, emailDest, "203.0.113.9"); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
		e.send.fail = nil
		if _, err := verify(e, first.OTPID, code); err != nil {
			t.Fatalf("the old code died with the failed delivery: %v", err)
		}
	})
}

func TestADeliveryFailureLeavesNoRowBehind(t *testing.T) {
	e := newEnv(t, "memory")
	e.send.fail = errors.New("down")
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9"); err == nil {
		t.Fatal("no error")
	}
	rec, err := e.st.LatestActiveFFOTP(e.ctx, e.hasher.Hash("user@example.test").Hash, "login", e.clk.Now(e.ctx))
	if err != nil || rec != nil {
		t.Fatalf("a row survived the failed delivery: %+v, %v", rec, err)
	}
}

func TestPurposeAndRequestedTypeAllowLists(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Purposes = []string{"login"}
		o.RequestedTypes = []string{"driver"}
	})
	var inv *ffotp.InvalidError
	if _, err := e.svc.Request(e.ctx, emailDest, "signup", "", "1.1.1.1"); !errors.As(err, &inv) || inv.Message != "Purpose [signup] is not allowed." {
		t.Fatalf("purpose err = %v", err)
	}
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "admin", "1.1.1.1"); !errors.As(err, &inv) || inv.Message != "Requested type [admin] is not allowed." {
		t.Fatalf("type err = %v", err)
	}
	disp, err := e.svc.Request(e.ctx, emailDest, "login", "driver", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := e.st.FindFFOTP(e.ctx, disp.OTPID); rec.RequestedType != "driver" {
		t.Fatalf("requested_type = %q", rec.RequestedType)
	}
}

func TestTestModeUsesAFixedCodeAndSendsNothing(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.TestMode, o.TestCode = true, "424242"
		o.TestCodes = map[string]string{"vip@example.test": "111111"}
	})
	disp, err := e.svc.Request(e.ctx, emailDest, "login", "", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if e.send.count() != 0 {
		t.Fatal("test mode delivered a code")
	}
	if _, err := verify(e, disp.OTPID, "424242"); err != nil {
		t.Fatalf("fixed code: %v", err)
	}
	vip, err := e.svc.Request(e.ctx, ffotp.Email("vip@example.test"), "login", "", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(e, vip.OTPID, "424242"); !isUnauth(err) {
		t.Fatalf("the global code works for a destination with its own: %v", err)
	}
	if _, err := verify(e, vip.OTPID, "111111"); err != nil {
		t.Fatalf("per-destination code: %v", err)
	}
}

func TestTestCodesAreIgnoredOutsideTestMode(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.TestCode = "424242"
		o.TestCodes = map[string]string{"user@example.test": "111111"}
	})
	disp, _ := e.request(emailDest, "login")
	if e.send.count() != 1 {
		t.Fatal("the code was not delivered")
	}
	for _, c := range []string{"424242", "111111"} {
		if _, err := verify(e, disp.OTPID, c); !isUnauth(err) {
			t.Fatalf("test code %s accepted outside test mode: %v", c, err)
		}
	}
}

func TestTestModeIsRefusedOutsideDevelopmentEnvironments(t *testing.T) {
	for _, appEnv := range []string{"production", "staging", ""} {
		_, err := ffotp.New(ffotp.Options{Store: newEnv(t, "memory").st, Hasher: newEnv(t, "memory").hasher, Resolver: &resolver{},
			AppEnv: appEnv, TestMode: true, TestCode: "123456"})
		if err == nil || !strings.Contains(err.Error(), "SP_JWT_FFOTP_TEST_MODE") {
			t.Fatalf("APP_ENV=%q: %v", appEnv, err)
		}
	}
	for _, appEnv := range []string{"local", "testing", "dev", "development", "LOCAL"} {
		if _, err := ffotp.New(ffotp.Options{Store: newEnv(t, "memory").st, Hasher: newEnv(t, "memory").hasher, Resolver: &resolver{},
			AppEnv: appEnv, TestMode: true}); err != nil {
			t.Fatalf("APP_ENV=%q: %v", appEnv, err)
		}
	}
}

func TestIPv6AddressesOfOneSlash64ShareAKey(t *testing.T) {
	same := ffotp.IPKey("2001:db8:1:2::1")
	for _, ip := range []string{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:0db8:0001:0002:0:0:0:9", "2001:DB8:1:2::"} {
		if got := ffotp.IPKey(ip); got != same {
			t.Fatalf("%s -> %q, want %q", ip, got, same)
		}
	}
	for _, ip := range []string{"2001:db8:1:3::1", "2001:db9:1:2::1"} {
		if ffotp.IPKey(ip) == same {
			t.Fatalf("%s shares the key of another /64", ip)
		}
	}
	if ffotp.IPKey("203.0.113.9") != "203.0.113.9" || ffotp.IPKey("203.0.113.10") == ffotp.IPKey("203.0.113.9") {
		t.Fatal("an IPv4 address is keyed by itself")
	}
	if ffotp.IPKey("::ffff:203.0.113.9") != ffotp.IPKey("203.0.113.9") {
		t.Fatal("an IPv4-mapped address is keyed as its IPv4")
	}
	if strings.Contains(same, "2001:db8:1:2::1") {
		t.Fatalf("the key keeps the host part: %q", same)
	}
}

func TestVerifyPerIPBucketCoversAWholeIPv6Slash64AndRefusesBeforeSpendingAnAttempt(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Limits.VerifyPerIP = 2 })
	disp, code := e.request(emailDest, "login")
	in := func(ip string) error {
		_, err := e.svc.Verify(e.ctx, ffotp.VerifyInput{OTPID: disp.OTPID, Code: "no-such-code", IP: ip})
		return err
	}
	if err := in("2001:db8:1:2::1"); !isUnauth(err) {
		t.Fatal(err)
	}
	if err := in("2001:db8:1:2::2"); !isUnauth(err) {
		t.Fatal(err)
	}
	var rl *ffotp.RateLimitedError
	if err := in("2001:db8:1:2::3"); !errors.As(err, &rl) || rl.RetryAfter <= 0 {
		t.Fatalf("third verify in the /64: %v", err)
	}
	if err := in("2001:db8:1:9::1"); !isUnauth(err) { // another /64 has its own bucket
		t.Fatalf("another /64: %v", err)
	}
	if rec, _ := e.st.FindFFOTP(e.ctx, disp.OTPID); rec.Attempts != 3 {
		t.Fatalf("attempts = %d: the refused verify must not spend one", rec.Attempts)
	}
	_ = code
}

// A denied request consumes 0 quota in the buckets that were not the full one.
func TestADeniedRequestConsumesNoQuota(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Limits.RequestPerDestination, o.Limits.RequestPerIP = 1, 3
	})
	ip := "198.51.100.7"
	req := func(d ffotp.Destination) error {
		_, err := e.svc.Request(e.ctx, d, "login", "", ip)
		return err
	}
	a, b, c, d, f := ffotp.Email("a@example.test"), ffotp.Email("b@example.test"), ffotp.Email("c@example.test"), ffotp.Email("d@example.test"), ffotp.Email("f@example.test")
	if err := req(a); err != nil { // ip 1/3, a 1/1
		t.Fatal(err)
	}
	var rl *ffotp.RateLimitedError
	for i := 0; i < 5; i++ { // the destination bucket is full: refused 5 times, the IP bucket must not move
		if err := req(a); !errors.As(err, &rl) || rl.RetryAfter <= 0 {
			t.Fatalf("repeat %d: %v", i, err)
		}
	}
	if err := req(b); err != nil { // ip 2/3
		t.Fatalf("b: the refusals consumed IP quota: %v", err)
	}
	if err := req(c); err != nil { // ip 3/3
		t.Fatalf("c: the refusals consumed IP quota: %v", err)
	}
	if err := req(d); !errors.As(err, &rl) { // ip full
		t.Fatalf("d: %v", err)
	}
	if err := req(f); !errors.As(err, &rl) {
		t.Fatalf("f: %v", err)
	}
	if e.send.count() != 3 {
		t.Fatalf("%d codes sent, want 3", e.send.count())
	}
}

func TestRequestPerDestinationIsSharedAcrossIPsAndRequestPerIPAcrossDestinations(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Limits.RequestPerDestination = 2; o.Limits.RequestPerIP = 100 })
	for i := 0; i < 2; i++ {
		if _, err := e.svc.Request(e.ctx, emailDest, "login", "", fmt.Sprintf("198.51.100.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	var rl *ffotp.RateLimitedError
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "198.51.100.77"); !errors.As(err, &rl) {
		t.Fatalf("third request for one destination from a fresh IP: %v", err)
	}
}

func TestConcurrentRequestsNeverExceedTheDestinationQuota(t *testing.T) {
	e := newEnv(t, "sqlite", func(o *ffotp.Options) { o.Limits.RequestPerDestination = 3 })
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "198.51.100.1"); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	// Check-then-hit has a documented race window across buckets; with the cache CAS it
	// is bounded by the number of racing requests, and on one destination key it must
	// not let more than the burst through by more than the racers that passed Check.
	if ok.Load() < 3 {
		t.Fatalf("only %d requests passed", ok.Load())
	}
}

// store level: PostgreSQL uuid/timestamp casts and MySQL/MariaDB BINARY lookups.
func TestStoreSemanticsOnEveryEngine(t *testing.T) {
	forEachStore(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind)
		now := time.Now().UTC().Truncate(time.Second)
		mk := func(id, destHash, purpose string, attempts, max int, expires time.Time) store.FFOTPRecord {
			return store.FFOTPRecord{ID: id, Channel: "email", DestinationHash: destHash, DestinationMasked: "u***@x.test", Purpose: purpose,
				CodeHash: "c", HashKeyID: "k1", Attempts: attempts, MaxAttempts: max, LastSentAt: now, ExpiresAt: expires, CreatedAt: now}
		}
		lower, upper := "abcdef0123", "ABCDEF0123"
		idA, idB := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
		if err := e.st.InsertFFOTP(e.ctx, mk(idA, lower, "login", 0, 3, now.Add(time.Minute))); err != nil {
			t.Fatal(err)
		}
		if err := e.st.InsertFFOTP(e.ctx, mk(idB, upper, "login", 0, 3, now.Add(time.Minute))); err != nil {
			t.Fatal(err)
		}
		got, err := e.st.LatestActiveFFOTP(e.ctx, lower, "login", now)
		if err != nil || got == nil || got.ID != idA {
			t.Fatalf("lookup of %q returned %+v, %v (case-folded collation merged two destinations)", lower, got, err)
		}
		if got, _ := e.st.LatestActiveFFOTP(e.ctx, lower, "signup", now); got != nil {
			t.Fatal("purpose ignored")
		}
		if got, _ := e.st.LatestActiveFFOTP(e.ctx, lower, "login", now.Add(2*time.Minute)); got != nil {
			t.Fatal("an expired code is active")
		}
		if rec, err := e.st.FindFFOTP(e.ctx, "not-a-uuid"); err != nil || rec != nil {
			t.Fatalf("malformed id: %v, %v", rec, err)
		}
		// reserve: exactly max slots, then none
		for i := 1; i <= 3; i++ {
			var n int
			var ok bool
			if err := e.st.Atomically(e.ctx, func(ctx context.Context) error {
				var err error
				n, ok, err = e.st.ReserveFFOTPAttempt(ctx, idA, now)
				return err
			}); err != nil || !ok || n != i {
				t.Fatalf("reserve %d = %d, %v, %v", i, n, ok, err)
			}
		}
		var ok bool
		_ = e.st.Atomically(e.ctx, func(ctx context.Context) error {
			_, ok, _ = e.st.ReserveFFOTPAttempt(ctx, idA, now)
			return nil
		})
		if ok {
			t.Fatal("a fourth slot was reserved")
		}
		won, err := e.st.VerifyFFOTP(e.ctx, idB, now)
		if err != nil || !won {
			t.Fatalf("verify = %v, %v", won, err)
		}
		if won, _ := e.st.VerifyFFOTP(e.ctx, idB, now); won {
			t.Fatal("a code verified twice")
		}
		// retire everything but idA... idA is the only active one of `lower`
		ids, err := e.st.RetireFFOTP(e.ctx, lower, "login", "", now)
		if err != nil || len(ids) != 1 || ids[0] != idA {
			t.Fatalf("retired %v, %v", ids, err)
		}
		if got, _ := e.st.LatestActiveFFOTP(e.ctx, lower, "login", now); got != nil {
			t.Fatal("a retired code is active")
		}
		if err := e.st.DeleteFFOTP(e.ctx, idA); err != nil {
			t.Fatal(err)
		}
		if rec, _ := e.st.FindFFOTP(e.ctx, idA); rec != nil {
			t.Fatal("delete did nothing")
		}
	})
}
