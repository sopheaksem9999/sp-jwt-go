package ffotp_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

func TestParsePolicyReadsMaxAndDecaySecondsWithPHPClampsAndDefaults(t *testing.T) {
	for raw, want := range map[string]*ffotp.Policy{
		"":         nil,
		"  ":       nil,
		"30:3600":  {MaxAttempts: 30, Decay: time.Hour},
		" 7 : 90 ": {MaxAttempts: 7, Decay: 90 * time.Second},
		"4":        {MaxAttempts: 4, Decay: time.Minute}, // decay_seconds defaults to 60
		"0:0":      {MaxAttempts: 1, Decay: time.Second}, // max(1, ...) like PHP
		"-5:-5":    {MaxAttempts: 1, Decay: time.Second},
	} {
		got, err := ffotp.ParsePolicy(raw)
		if err != nil || (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("ParsePolicy(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	for _, bad := range []string{"x", "1:y", "1:2:3", ":5", "1.5:3"} {
		if p, err := ffotp.ParsePolicy(bad); err == nil {
			t.Errorf("ParsePolicy(%q) = %+v, want an error", bad, p)
		}
	}
}

func rateLimited(err error) bool {
	var rl *ffotp.RateLimitedError
	return errors.As(err, &rl)
}

func TestSendPerDestinationPolicyReplacesTheLegacyCountAndKeepsItsOwnWindow(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Limits.RequestPerDestination = 100 // legacy fallback, ignored while a policy is set
		o.Limits.SendPerDestination = &ffotp.Policy{MaxAttempts: 2, Decay: time.Hour}
	})
	for i := 0; i < 2; i++ {
		if _, err := e.svc.Request(e.ctx, emailDest, "login", "", fmt.Sprintf("198.51.100.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "198.51.100.9"); !rateLimited(err) {
		t.Fatalf("third request: %v", err)
	}
}

func TestSendPerIPPolicyReplacesTheLegacyCount(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Limits.SendPerIP = &ffotp.Policy{MaxAttempts: 2, Decay: time.Hour}
	})
	for i, d := range []string{"a@example.test", "b@example.test"} {
		if _, err := e.svc.Request(e.ctx, ffotp.Email(d), "login", "", "198.51.100.1"); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if _, err := e.svc.Request(e.ctx, ffotp.Email("c@example.test"), "login", "", "198.51.100.1"); !rateLimited(err) {
		t.Fatalf("third request from the IP: %v", err)
	}
	if _, err := e.svc.Request(e.ctx, ffotp.Email("c@example.test"), "login", "", "198.51.100.2"); err != nil {
		t.Fatalf("another IP: %v", err)
	}
}

func TestSMSPerProjectQuotaCapsSMSAcrossDestinationsAndIPsButNotEmail(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Limits.SMSPerProject = &ffotp.Policy{MaxAttempts: 2, Decay: time.Hour}
	})
	for i := 0; i < 2; i++ {
		if _, err := e.svc.Request(e.ctx, ffotp.Phone(fmt.Sprintf("+8551234567%d", i)), "login", "", fmt.Sprintf("198.51.100.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Request(e.ctx, ffotp.Phone("+85512345999"), "login", "", "198.51.100.77"); !rateLimited(err) {
		t.Fatalf("third SMS: %v", err)
	}
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "198.51.100.78"); err != nil {
		t.Fatalf("e-mail is not under the SMS quota: %v", err)
	}
	if e.send.count() != 3 {
		t.Fatalf("%d codes sent, want 3 (2 SMS, 1 e-mail)", e.send.count())
	}
}

func TestVerifyPerIPPolicyReplacesTheLegacyCount(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) {
		o.Limits.VerifyPerIP = 1000
		o.Limits.VerifyPerIPPolicy = &ffotp.Policy{MaxAttempts: 1, Decay: time.Hour}
	})
	disp, _ := e.request(emailDest, "login")
	if _, err := verify(e, disp.OTPID, "no-such-code"); !isUnauth(err) {
		t.Fatal(err)
	}
	if _, err := verify(e, disp.OTPID, "no-such-code"); !rateLimited(err) {
		t.Fatalf("second verify: %v", err)
	}
}
