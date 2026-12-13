package devices

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTheVerifierTimeoutIsFiveSeconds(t *testing.T) {
	if AttestationTimeout != 5*time.Second {
		t.Fatalf("timeout %s", AttestationTimeout)
	}
	if MaxAttestationBytes != 8192 {
		t.Fatalf("max %d", MaxAttestationBytes)
	}
}

func TestRunVerifierAcceptsOnlyATrueAnswerWithoutAnError(t *testing.T) {
	cases := []struct {
		name string
		v    AttestationVerifier
		want bool
	}{
		{"accept", VerifierFunc(func(context.Context, AttestationRequest) (bool, error) { return true, nil }), true},
		{"reject", VerifierFunc(func(context.Context, AttestationRequest) (bool, error) { return false, nil }), false},
		{"error with true", VerifierFunc(func(context.Context, AttestationRequest) (bool, error) { return true, errors.New("boom") }), false},
		{"error", VerifierFunc(func(context.Context, AttestationRequest) (bool, error) { return false, errors.New("boom") }), false},
		{"panic", VerifierFunc(func(context.Context, AttestationRequest) (bool, error) { panic("verifier bug") }), false},
	}
	for _, c := range cases {
		if got := runVerifier(context.Background(), c.v, time.Second, AttestationRequest{}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRunVerifierFailsClosedWhenTheVerifierIgnoresItsDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	slow := VerifierFunc(func(context.Context, AttestationRequest) (bool, error) {
		<-release // never looks at ctx
		return true, nil
	})
	start := time.Now()
	if runVerifier(context.Background(), slow, 50*time.Millisecond, AttestationRequest{}) {
		t.Fatal("a verifier that does not answer in time must fail")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("returned after %s, the timeout was 50ms", d)
	}
}

func TestRunVerifierHandsTheVerifierADeadlineContext(t *testing.T) {
	var got time.Duration
	v := VerifierFunc(func(ctx context.Context, _ AttestationRequest) (bool, error) {
		d, ok := ctx.Deadline()
		if !ok {
			return false, errors.New("no deadline")
		}
		got = time.Until(d)
		return true, nil
	})
	if !runVerifier(context.Background(), v, AttestationTimeout, AttestationRequest{}) {
		t.Fatal("rejected")
	}
	if got < 4*time.Second || got > AttestationTimeout {
		t.Fatalf("deadline in %s, want about 5s", got)
	}
}

func TestRunVerifierFailsWhenTheParentContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v := VerifierFunc(func(ctx context.Context, _ AttestationRequest) (bool, error) {
		<-ctx.Done()
		return true, nil
	})
	if runVerifier(ctx, v, time.Second, AttestationRequest{}) {
		t.Fatal("a cancelled request must not pass attestation")
	}
}
