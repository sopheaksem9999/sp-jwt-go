package oauth

import (
	"context"
	"errors"
	"slices"

	"github.com/sopheaksem9999/sp-jwt-go/events"
)

// tokenExchangeGrant is RFC 8693, access token to access token only: the scope can only
// shrink (a subset of the subject's and of this client's), the lifetime can only shorten
// (never past the subject's), the user stays the same, `act` records who acted (a chain
// across exchanges), `exchanged_from` the subject token and `exchange_depth` the chain length,
// which is limited. No refresh token is issued.
func (s *Service) tokenExchangeGrant(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	if !s.o.TokenExchange {
		return nil, unsupportedGrant()
	}
	client, err := s.authenticate(ctx, c, GrantTokenExchange)
	if err != nil {
		return nil, err
	}
	subjectToken := p.Get("subject_token")
	if subjectToken == "" {
		return nil, invalidRequest("subject_token is required.")
	}
	if p.Get("subject_token_type") != TokenTypeAccess {
		return nil, invalidRequest("subject_token_type must be " + TokenTypeAccess + ".")
	}
	subject, err := s.ValidateResourceToken(ctx, subjectToken)
	if errors.Is(err, ErrInvalidToken) {
		return nil, invalidGrant("The subject token is invalid.")
	}
	if err != nil {
		return nil, err
	}
	// the same answer for "not yours to exchange" and "not valid": nothing to learn about other clients' tokens
	if subject.ClientID != client.ID && !slices.Contains(client.ExchangeSubjectClients, subject.ClientID) {
		return nil, invalidGrant("The subject token is invalid.")
	}
	depth := 1
	switch v := subject.Claims["exchange_depth"].(type) {
	case float64:
		depth += int(v)
	case int:
		depth += v
	case int64:
		depth += int(v)
	}
	if depth > s.o.TokenExchangeDepth {
		return nil, invalidGrant("The subject token has been exchanged too many times.")
	}
	var scopes []string
	if requested := parseScopes(p.Get("scope")); len(requested) == 0 {
		// nothing asked for: what both the subject and this client allow
		for _, sc := range subject.Scopes {
			if slices.Contains(client.AllowedScopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	} else {
		if scopes, err = s.scopesForClient(client, requested); err != nil {
			return nil, err
		}
		for _, sc := range scopes {
			if !slices.Contains(subject.Scopes, sc) {
				return nil, invalidScope("OAuth scope is not allowed for this subject token.")
			}
		}
	}
	claims := maps2(subject.Claims)
	actor := map[string]any{"client_id": client.ID}
	if prev, ok := claims["act"].(map[string]any); ok {
		actor["act"] = prev
	}
	claims["act"], claims["exchanged_from"], claims["exchange_depth"] = actor, subject.TokenID, depth

	resource, err := s.inheritResource(subject.Resource, p.Get("resource"))
	if err != nil {
		return nil, err
	}
	now := s.now(ctx)
	var res *TokenResponse
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		tok, access, err := s.issueAccess(ctx, client, GrantTokenExchange, scopes, claims, userRef{subject.UserType, subject.UserID}, &subject.ExpiresAt, resource)
		if err != nil {
			return err
		}
		res = &TokenResponse{AccessToken: tok, TokenType: "Bearer", ExpiresIn: expiresIn(now, access.ExpiresAt), Scopes: scopes}
		return s.o.Dispatch(ctx, events.OAuthTokenExchanged{ClientID: client.ID, AccessTokenID: access.ID, SubjectTokenID: subject.TokenID})
	})
	return res, err
}
