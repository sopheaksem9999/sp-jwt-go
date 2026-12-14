package ffotp_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

// awareSender is a result-aware sender (PHP OtpDeliveryAwareSender): the broker
// prefers Deliver over Send.
type awareSender struct {
	result ffotp.DeliveryResult
	err    error
	codes  []string
	sends  int
}

func (s *awareSender) Send(context.Context, string, string, string) error { s.sends++; return nil }

func (s *awareSender) Deliver(_ context.Context, _, _, code string) (ffotp.DeliveryResult, error) {
	s.codes = append(s.codes, code)
	return s.result, s.err
}

func (r *recorder) first(sample any) any {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.ev {
		if fmt.Sprintf("%T", e) == fmt.Sprintf("%T", sample) {
			return e
		}
	}
	return nil
}

func TestALegacySenderSuccessDispatchesOtpCodeSentWithoutAResult(t *testing.T) {
	e := newEnv(t, "memory")
	disp, code := e.request(emailDest, "login")
	sent, _ := e.rec.first(events.OtpCodeSent{}).(events.OtpCodeSent)
	if e.rec.count(events.OtpCodeSent{}) != 1 || sent.OTPID != disp.OTPID || sent.ChallengeID != disp.OTPID || sent.Channel != "email" || sent.Delivery != nil {
		t.Fatalf("OtpCodeSent = %+v", sent)
	}
	if e.rec.count(events.OtpDeliveryFailed{}) != 0 {
		t.Fatal("a delivery that worked dispatched OtpDeliveryFailed")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", sent, sent, sent), code) {
		t.Fatal("the event prints the code")
	}
}

func TestAResultAwareSenderIsPreferredAndItsResultRidesOnOtpCodeSent(t *testing.T) {
	aware := &awareSender{result: ffotp.DeliveryResult{Successful: true, ProviderReference: "msg-1"}}
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Sender = aware })
	disp, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if aware.sends != 0 || len(aware.codes) != 1 {
		t.Fatalf("Send = %d, Deliver = %d", aware.sends, len(aware.codes))
	}
	sent, _ := e.rec.first(events.OtpCodeSent{}).(events.OtpCodeSent)
	if sent.OTPID != disp.OTPID || sent.Delivery == nil || !sent.Delivery.Successful || sent.Delivery.ProviderReference != "msg-1" {
		t.Fatalf("OtpCodeSent = %+v", sent)
	}
}

func TestAReportedDeliveryFailureRollsBackDispatchesTheEventAndIsA502(t *testing.T) {
	aware := &awareSender{result: ffotp.DeliveryResult{ProviderReference: "ref-9", FailureReason: "gateway rejected"}}
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Sender = aware })
	_, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9")
	var failed *ffotp.DeliveryFailedError
	if !errors.As(err, &failed) || failed.FailureReason != "gateway rejected" || failed.ProviderReference != "ref-9" || err.Error() != "gateway rejected" {
		t.Fatalf("err = %v", err)
	}
	ev, _ := e.rec.first(events.OtpDeliveryFailed{}).(events.OtpDeliveryFailed)
	if ev.OTPID == "" || ev.Channel != "email" || ev.Result.Successful || ev.Result.FailureReason != "gateway rejected" || ev.Result.ProviderReference != "ref-9" {
		t.Fatalf("OtpDeliveryFailed = %+v", ev)
	}
	if e.rec.count(events.OtpCodeSent{}) != 0 || e.rec.count(events.OtpCodeCreated{}) != 0 {
		t.Fatal("a failed delivery announced a sent or created code")
	}
	if rec, _ := e.st.FindFFOTP(e.ctx, ev.OTPID); rec != nil {
		t.Fatal("the challenge survived the failed delivery")
	}
}

func TestADefaultFailureReasonIsEmptyAndAnEmptyResultIsAFailure(t *testing.T) {
	aware := &awareSender{}
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.Sender = aware })
	_, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9")
	var failed *ffotp.DeliveryFailedError
	if !errors.As(err, &failed) || err.Error() != "OTP delivery failed." {
		t.Fatalf("err = %v", err)
	}
}

func TestARaisingSenderRecordsTheErrorTypeNeverItsMessageAndRethrowsUnchanged(t *testing.T) {
	for name, mut := range map[string]func(*env){
		"legacy": func(e *env) { e.send.fail = errors.New("POST https://gw.example/send?key=SECRET failed") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "memory")
			mut(e)
			cause := e.send.fail
			_, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9")
			if !errors.Is(err, cause) {
				t.Fatalf("err = %v, want the sender's error unchanged", err)
			}
			ev, _ := e.rec.first(events.OtpDeliveryFailed{}).(events.OtpDeliveryFailed)
			if ev.Result.Successful || ev.Result.FailureReason != "*errors.errorString" || strings.Contains(fmt.Sprintf("%+v", ev), "SECRET") {
				t.Fatalf("OtpDeliveryFailed = %+v", ev)
			}
			if e.rec.count(events.OtpCodeSent{}) != 0 {
				t.Fatal("OtpCodeSent after a raising sender")
			}
		})
	}
	t.Run("aware", func(t *testing.T) {
		aware := &awareSender{err: context.DeadlineExceeded}
		e := newEnv(t, "memory", func(o *ffotp.Options) { o.Sender = aware })
		if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		ev, _ := e.rec.first(events.OtpDeliveryFailed{}).(events.OtpDeliveryFailed)
		if ev.Result.FailureReason != "context.deadlineExceededError" {
			t.Fatalf("reason = %q", ev.Result.FailureReason)
		}
	})
}

func TestTestModeDeliversNothingAndDispatchesNoDeliveryEvents(t *testing.T) {
	e := newEnv(t, "memory", func(o *ffotp.Options) { o.TestMode, o.TestCode = true, "424242" })
	if _, err := e.svc.Request(e.ctx, emailDest, "login", "", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if e.rec.count(events.OtpCodeSent{})+e.rec.count(events.OtpDeliveryFailed{}) != 0 {
		t.Fatal("test mode dispatched a delivery event")
	}
}
