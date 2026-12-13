package ffotp

import (
	"context"
	"strings"
)

// Destination is where a code goes. Normalized is what the Sender receives and
// what is hashed; Masked is what is stored and shown.
type Destination struct{ Channel, Normalized, Masked string }

// Email normalizes an e-mail address like PHP OtpDestination::email: trimmed and
// lowercased, masked as the first character, ***, then the domain.
func Email(addr string) Destination {
	n := strings.ToLower(strings.TrimSpace(addr))
	name, domain, _ := strings.Cut(n, "@")
	first := "*"
	if name != "" {
		first = string([]rune(name)[:1])
	}
	return Destination{Channel: "email", Normalized: n, Masked: first + "***@" + domain}
}

// Phone normalizes a phone number like PHP OtpDestination::phone: whitespace
// removed (channel sms), masked as the first 4 characters, ******, the last 3.
func Phone(number string) Destination {
	n := strings.Join(strings.Fields(number), "")
	if n == "" {
		n = number
	}
	b := []byte(n) // PHP substr is byte-wise
	head, tail := b[:min(4, len(b))], b[max(0, len(b)-3):]
	return Destination{Channel: "sms", Normalized: n, Masked: string(head) + "******" + string(tail)}
}

// User is the host user a verified code signs in. Type is what PHP stores as
// user_type ($user::class); Attributes is the `user` object of non-raw envelopes
// (PHP ResponseEnvelope::serializeUser), nil means {"id": ID}.
type User struct {
	Type, ID   string
	Attributes map[string]any
}

// UserResolver is PHP's FirstFactorUserResolver.
type UserResolver interface {
	// Resolve returns the existing user for the destination, nil, nil when none.
	// A verify without destination and channel in the body resolves with an empty
	// Normalized (the broker stores only hashes), like PHP.
	Resolve(ctx context.Context, d Destination, purpose string) (*User, error)
	// Create makes a user for the destination; nil, nil rejects the sign-up (401).
	Create(ctx context.Context, d Destination, purpose, requestedType string) (*User, error)
}

// VerifiedMarker is optional: a resolver that also implements it is told which
// channel was proven (PHP sets email_verified_at / phone_verified_at).
type VerifiedMarker interface {
	MarkVerified(ctx context.Context, u *User, channel string) error
}
