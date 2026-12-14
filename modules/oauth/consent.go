package oauth

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// ConsentRepository records what a user granted a client (PHP OAuthConsentRepository). The
// package never asks it to skip a consent screen: the host's consent page decides, using
// HasConsent, and passes Consent.Remember when approving to have the grant recorded.
// Replace it with spjwt.WithOAuthConsentRepository.
type ConsentRepository interface {
	// HasConsent reports whether the user's unrevoked consent for the client covers every
	// scope (no scopes: any unrevoked consent).
	HasConsent(ctx context.Context, user User, clientID string, scopes []string) (bool, error)
	// RememberConsent stores the scopes, replacing earlier ones, and clears a revocation.
	RememberConsent(ctx context.Context, user User, clientID string, scopes []string) error
	// RevokeConsent marks the consent revoked and dispatches events.OAuthConsentRevoked, also when
	// there was none. It does not revoke issued tokens.
	RevokeConsent(ctx context.Context, user User, clientID string) error
}

// storeConsents is the default repository, over store.OAuthConsentStore (sp_oauth_consents).
type storeConsents struct {
	store    store.OAuthConsentStore
	clock    func(ctx context.Context) time.Time
	dispatch func(ctx context.Context, event any) error
}

// NewConsentRepository returns the default repository.
func NewConsentRepository(st store.OAuthConsentStore, clock func(ctx context.Context) time.Time, dispatch func(ctx context.Context, event any) error) ConsentRepository {
	return &storeConsents{store: st, clock: clock, dispatch: dispatch}
}

var errConsentUser = errors.New("sp-jwt: an OAuth consent needs a user")

func (u User) valid() bool { return u.Type != "" && u.ID != "" }

func (c *storeConsents) HasConsent(ctx context.Context, user User, clientID string, scopes []string) (bool, error) {
	if !user.valid() {
		return false, nil
	}
	row, err := c.store.FindOAuthConsent(ctx, clientID, user.Type, user.ID)
	if err != nil || row == nil || row.RevokedAt != nil {
		return false, err
	}
	for _, s := range scopes {
		if !slices.Contains(row.Scopes, s) {
			return false, nil
		}
	}
	return true, nil
}

func (c *storeConsents) RememberConsent(ctx context.Context, user User, clientID string, scopes []string) error {
	if !user.valid() {
		return errConsentUser
	}
	return c.store.SaveOAuthConsent(ctx, clientID, user.Type, user.ID, slices.Clone(scopes), c.clock(ctx).UTC().Truncate(time.Second))
}

func (c *storeConsents) RevokeConsent(ctx context.Context, user User, clientID string) error {
	if !user.valid() {
		return errConsentUser
	}
	if _, err := c.store.RevokeOAuthConsent(ctx, clientID, user.Type, user.ID, c.clock(ctx).UTC().Truncate(time.Second)); err != nil {
		return err
	}
	return c.dispatch(ctx, events.OAuthConsentRevoked{ClientID: clientID, UserType: user.Type, UserID: user.ID})
}
