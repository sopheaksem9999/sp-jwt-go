package devices

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// AttestationTimeout is how long a verifier may take; a verifier that does not
// answer within it has failed (the attestation is refused).
const AttestationTimeout = 5 * time.Second

// MaxAttestationBytes caps the JSON size of the attestation object a client may send.
const MaxAttestationBytes = 8 << 10

// AttestationRequest is what a verifier is asked about: exactly one of
// Registration (a device about to be created, nothing stored yet) and Device (a
// registered device exchanging its credential) is set.
type AttestationRequest struct {
	Registration *Registration
	Device       *Device
	// Data is the attestation object the client sent (Apple App Attest, Google
	// Play Integrity, ...). It is never stored or logged by this package.
	Data map[string]any
}

// AttestationVerifier is the host's platform attestation check. Return true to
// accept. false, an error, a panic or no answer within AttestationTimeout is a
// failed attestation (the error text is dropped). ctx is cancelled at the
// timeout, so honour it (a verifier may use httpclient with ctx).
type AttestationVerifier interface {
	Verify(ctx context.Context, req AttestationRequest) (bool, error)
}

// VerifierFunc adapts a function to AttestationVerifier.
type VerifierFunc func(ctx context.Context, req AttestationRequest) (bool, error)

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, req AttestationRequest) (bool, error) {
	return f(ctx, req)
}

// runVerifier asks v under the timeout and fails closed.
func runVerifier(ctx context.Context, v AttestationVerifier, timeout time.Duration, req AttestationRequest) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.ErrorContext(ctx, "sp-jwt: the attestation verifier panicked", "error_type", fmt.Sprintf("%T", r))
				done <- false
			}
		}()
		ok, err := v.Verify(ctx, req)
		done <- ok && err == nil
	}()
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}
