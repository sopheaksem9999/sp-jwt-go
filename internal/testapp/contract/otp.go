package main

import (
	"context"

	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

// otpHost is the harness's first-factor user resolver: one seeded user answers to
// every destination (a verify without destination resolves with an empty one).
// Sign-up is never needed, so Create refuses.
type otpHost struct{ id, email string }

func (h otpHost) Resolve(context.Context, ffotp.Destination, string) (*ffotp.User, error) {
	return &ffotp.User{Type: "user", ID: h.id, Attributes: map[string]any{"id": h.id, "email": h.email}}, nil
}

func (otpHost) Create(context.Context, ffotp.Destination, string, string) (*ffotp.User, error) {
	return nil, nil
}
