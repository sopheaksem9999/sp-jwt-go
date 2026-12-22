// Package oauth is the OAuth 2.0 authorization server of sp-jwt-auth: authorization code with
// PKCE, client credentials, refresh tokens with rotation and reuse detection, the device
// authorization grant (RFC 8628), token exchange (RFC 8693), introspection (RFC 7662) and
// revocation (RFC 7009). Its tokens are opaque rows of the sp_oauth_* tables, never JWTs.
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Grant types and token types.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantClientCredentials = "client_credentials"
	GrantRefreshToken      = "refresh_token"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccess        = "urn:ietf:params:oauth:token-type:access_token"
)

// ErrInvalidToken is returned by ValidateResourceToken for an unknown, malformed, expired,
// revoked or wrongly-secreted token: callers cannot tell them apart.
var ErrInvalidToken = errors.New("sp-jwt: OAuth token is invalid")

// ErrClientNotFound means no client has the id.
var ErrClientNotFound = errors.New("sp-jwt: OAuth client not found")

// Error is an RFC 6749 error: the JSON body is {"error": Code, "error_description": Description}.
type Error struct {
	Code        string
	Description string
	Status      int
}

func (e *Error) Error() string { return e.Code + ": " + e.Description }

// MalformedTokenMessage is the description of the invalid_grant that PHP raises as
// OAuthMalformedTokenException (a RuntimeException, unlike the other invalid_grant errors).
const MalformedTokenMessage = "OAuth token is malformed."

func oerr(status int, code, description string) *Error {
	return &Error{Code: code, Description: description, Status: status}
}

func invalidClient() *Error { return oerr(401, "invalid_client", "OAuth client is invalid.") }
func invalidGrant(msg string) *Error {
	return oerr(400, "invalid_grant", msg)
}
func invalidRequest(msg string) *Error { return oerr(400, "invalid_request", msg) }
func invalidScope(msg string) *Error   { return oerr(400, "invalid_scope", msg) }
func unsupportedGrant() *Error {
	return oerr(400, "unsupported_grant_type", "OAuth grant type is unsupported.")
}

// DeviceOptions are SP_JWT_OAUTH_DEVICE_*.
type DeviceOptions struct {
	Enabled             bool
	TTL                 time.Duration // default 15 min
	Interval            int           // seconds, default 5
	VerificationURI     string        // default {Issuer}/device
	MaxUserCodeAttempts int           // default 5
}

// Options configure a Service (SP_JWT_OAUTH_*).
type Options struct {
	Store  store.OAuthStore
	Hasher *token.SecretHasher

	Issuer               string
	AccessTTL            time.Duration // default 60 min
	RefreshTTL           time.Duration // default 30 days
	AuthCodeTTL          time.Duration // default 10 min
	RequirePKCEForPublic bool
	PKCEStrict           bool
	// RevokeFamily is the opt-in stricter mode (SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY): revoking a
	// refresh token, or replaying a retired one, revokes the whole grant (every refresh and access
	// row of its family). Off by default: like PHP, only the presented row is affected.
	RevokeFamily bool
	// Resources are the RFC 8707 resource URIs tokens may be bound to; with RequireResource a
	// grant must name one. Both empty: the parameter is ignored.
	Resources       []string
	RequireResource bool
	// AcceptUnlistedScopes ignores requested scopes, instead of refusing them, for a client
	// that lists none.
	AcceptUnlistedScopes bool
	OwnerClaims          bool
	TokenExchange        bool
	TokenExchangeDepth   int // 1..5, default 2
	Device               DeviceOptions
	LastUsedInterval     time.Duration

	// Consents records remembered consents; nil uses the default repository over Store.
	Consents ConsentRepository

	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service is safe for concurrent use.
type Service struct{ o Options }

// New validates the options and builds the service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the OAuth server needs a store and a secret hasher")
	}
	if o.AccessTTL <= 0 {
		o.AccessTTL = time.Hour
	}
	if o.RefreshTTL <= 0 {
		o.RefreshTTL = 30 * 24 * time.Hour
	}
	if o.AuthCodeTTL <= 0 {
		o.AuthCodeTTL = 10 * time.Minute
	}
	if o.TokenExchangeDepth < 1 || o.TokenExchangeDepth > 5 {
		o.TokenExchangeDepth = 2
	}
	if o.Device.TTL <= 0 {
		o.Device.TTL = 15 * time.Minute
	}
	if o.Device.Interval < 1 {
		o.Device.Interval = 5
	}
	if o.Device.MaxUserCodeAttempts < 1 {
		o.Device.MaxUserCodeAttempts = 5
	}
	if o.Device.VerificationURI == "" {
		o.Device.VerificationURI = strings.TrimRight(o.Issuer, "/") + "/device"
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	if o.Consents == nil {
		o.Consents = NewConsentRepository(o.Store, o.Clock, o.Dispatch)
	}
	return &Service{o: o}, nil
}

// Consents returns the consent repository (the host's, or the default over sp_oauth_consents).
func (s *Service) Consents() ConsentRepository { return s.o.Consents }

func (s *Service) now(ctx context.Context) time.Time {
	return s.o.Clock(ctx).UTC().Truncate(time.Second)
}

// Credentials are the client credentials of a request (HTTP Basic wins over the body).
type Credentials struct {
	ClientID      string
	Secret        string
	HasSecret     bool
	SecretInQuery bool // a client_secret in the query string is refused
}

// Params are the request's body parameters.
type Params map[string]string

// Get returns the parameter or "".
func (p Params) Get(k string) string { return p[k] }

// TokenResponse is the answer of the token endpoint. It hides the tokens when printed.
type TokenResponse struct {
	AccessToken  string
	TokenType    string
	ExpiresIn    int
	RefreshToken string
	Scopes       []string
}

func (r TokenResponse) String() string { return "oauth.TokenResponse{}" }

// GoString keeps %#v redacted too.
func (r TokenResponse) GoString() string { return r.String() }

// Token handles POST /oauth/token.
func (s *Service) Token(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	switch p.Get("grant_type") {
	case GrantAuthorizationCode:
		return s.authorizationCodeGrant(ctx, c, p)
	case GrantClientCredentials:
		return s.clientCredentialsGrant(ctx, c, p)
	case GrantRefreshToken:
		return s.refreshTokenGrant(ctx, c, p)
	case GrantTokenExchange:
		return s.tokenExchangeGrant(ctx, c, p)
	case GrantDeviceCode:
		return s.deviceCodeGrant(ctx, c, p)
	}
	return nil, unsupportedGrant()
}

// authenticate finds the calling client and checks its secret in constant time. grant, when
// set, must be one of the client's allowed grants; confidential refuses public clients. Every
// failure is the same invalid_client, and an unknown client still costs one HMAC.
func (s *Service) authenticate(ctx context.Context, c Credentials, grant string) (*store.OAuthClientRecord, error) {
	if c.SecretInQuery {
		return nil, oerr(401, "invalid_client", "OAuth client secret is not accepted in the query string.")
	}
	rec, err := s.findActiveClient(ctx, c.ClientID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		s.o.Hasher.DummyVerify()
		return nil, invalidClient()
	}
	secretOK := !rec.Confidential
	if rec.Confidential {
		secretOK = c.HasSecret && c.Secret != "" && rec.SecretHash != "" && s.o.Hasher.Verify(c.Secret, rec.SecretHash, rec.HashKeyID)
	}
	if !secretOK || (grant != "" && !slices.Contains(rec.AllowedGrants, grant)) {
		return nil, invalidClient()
	}
	return rec, nil
}

func (s *Service) findActiveClient(ctx context.Context, id string) (*store.OAuthClientRecord, error) {
	if !token.IsUUID(id) {
		return nil, nil
	}
	rec, err := s.o.Store.FindOAuthClient(ctx, id)
	if err != nil || rec == nil || rec.RevokedAt != nil {
		return nil, err
	}
	return rec, nil
}

// parseScopes splits a space-separated scope parameter.
func parseScopes(scope string) []string {
	out := []string{}
	for _, v := range strings.Split(strings.TrimSpace(scope), " ") {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// scopesForClient checks every scope against the client's allowed scopes and removes duplicates.
func (s *Service) scopesForClient(c *store.OAuthClientRecord, scopes []string) ([]string, error) {
	out := make([]string, 0, len(scopes))
	// Connectors send scopes such as `openid` that a server without scopes has never heard of.
	if s.o.AcceptUnlistedScopes && len(c.AllowedScopes) == 0 {
		return out, nil
	}
	for _, sc := range scopes {
		if sc == "" || !slices.Contains(c.AllowedScopes, sc) {
			return nil, invalidScope("OAuth scope is not allowed for this client.")
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out, nil
}

const idAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// opaque makes "<prefix>_<24 lowercase alphanumerics>.<64 hex>": the public id, the secret and the token.
func opaque(prefix string) (publicID, secret, tok string, err error) {
	id := make([]byte, 0, 24)
	buf := make([]byte, 48)
	for len(id) < 24 {
		if _, err = rand.Read(buf); err != nil {
			return "", "", "", err
		}
		for _, b := range buf {
			if b < 252 && len(id) < 24 { // 252 = 7 * 36: no modulo bias
				id = append(id, idAlphabet[int(b)%36])
			}
		}
	}
	sec := make([]byte, 32)
	if _, err = rand.Read(sec); err != nil {
		return "", "", "", err
	}
	publicID, secret = prefix+"_"+string(id), hex.EncodeToString(sec)
	return publicID, secret, publicID + "." + secret, nil
}

// maxPublicID bounds the public id column (80).
const maxPublicID = 80

// parseToken cuts "<public id>.<secret>" at the first dot; both parts must be non-empty.
func parseToken(tok string) (publicID, secret string, ok bool) {
	publicID, secret, ok = strings.Cut(tok, ".")
	return publicID, secret, ok && publicID != "" && secret != "" && len(publicID) <= maxPublicID && len(tok) <= 512
}

// stripFamily returns a copy of claims without the internal family marker.
func stripFamily(claims map[string]any) map[string]any {
	out := make(map[string]any, len(claims))
	for k, v := range claims {
		if k != store.FamilyClaim {
			out[k] = v
		}
	}
	return out
}

func familyOf(claims map[string]any) string {
	f, _ := claims[store.FamilyClaim].(string)
	return f
}

func expiresIn(now, at time.Time) int { return max(0, int(at.Sub(now).Seconds())) }

// userRef is the resource owner of a token ("" for client credentials).
type userRef struct{ Type, ID string }

// issueAccess stores one access token and returns it with its record.
func (s *Service) issueAccess(ctx context.Context, c *store.OAuthClientRecord, grant string, scopes []string, claims map[string]any, u userRef, notAfter *time.Time, resource string) (string, *store.OAuthAccessRecord, error) {
	now := s.now(ctx)
	publicID, secret, tok, err := opaque("spoat")
	if err != nil {
		return "", nil, err
	}
	h := s.o.Hasher.Hash(secret)
	exp := now.Add(s.o.AccessTTL)
	if notAfter != nil && notAfter.Before(exp) {
		exp = *notAfter
	}
	rec := store.OAuthAccessRecord{
		ID: token.NewUUID(), ClientID: c.ID, UserType: u.Type, UserID: u.ID, GrantType: grant, PublicID: publicID,
		SecretHash: h.Hash, HashKeyID: h.KeyID, Scopes: slices.Clone(scopes), Claims: claims, ExpiresAt: exp, CreatedAt: now, Resource: resource,
	}
	if err := s.o.Store.InsertOAuthAccess(ctx, rec); err != nil {
		return "", nil, err
	}
	if err := s.o.Dispatch(ctx, events.OAuthTokenIssued{ClientID: c.ID, AccessTokenID: rec.ID, GrantType: grant}); err != nil {
		return "", nil, err
	}
	return tok, &rec, nil
}

// issuePair issues an access token and, when the client may use refresh tokens, a refresh
// token. claims is copied; family ties this pair to the grant it came from (a new one when empty).
func (s *Service) issuePair(ctx context.Context, c *store.OAuthClientRecord, grant string, scopes []string, claims map[string]any, u userRef, family, resource string) (*TokenResponse, error) {
	now := s.now(ctx)
	claims = maps2(claims)
	withRefresh := slices.Contains(c.AllowedGrants, GrantRefreshToken)
	if withRefresh {
		if family == "" {
			family = token.NewUUID()
		}
		claims[store.FamilyClaim] = family
	}
	accessTok, access, err := s.issueAccess(ctx, c, grant, scopes, claims, u, nil, resource)
	if err != nil {
		return nil, err
	}
	res := &TokenResponse{AccessToken: accessTok, TokenType: "Bearer", ExpiresIn: expiresIn(now, access.ExpiresAt), Scopes: slices.Clone(scopes)}
	if !withRefresh {
		return res, nil
	}
	publicID, secret, tok, err := opaque("sport")
	if err != nil {
		return nil, err
	}
	h := s.o.Hasher.Hash(secret)
	err = s.o.Store.InsertOAuthRefresh(ctx, store.OAuthRefreshRecord{
		ID: token.NewUUID(), AccessTokenID: access.ID, ClientID: c.ID, UserType: u.Type, UserID: u.ID, PublicID: publicID,
		SecretHash: h.Hash, HashKeyID: h.KeyID, Scopes: slices.Clone(scopes), Claims: claims,
		ExpiresAt: now.Add(s.o.RefreshTTL), CreatedAt: now, Resource: resource,
	})
	res.RefreshToken = tok
	return res, err
}

func maps2(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// clientCredentialsGrant is RFC 6749 4.4: confidential clients only, no refresh token.
func (s *Service) clientCredentialsGrant(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	client, err := s.authenticate(ctx, c, GrantClientCredentials)
	if err != nil {
		return nil, err
	}
	scopes, err := s.scopesForClient(client, parseScopes(p.Get("scope")))
	if err != nil {
		return nil, err
	}
	resource, err := s.resolveResource(p.Get("resource"))
	if err != nil {
		return nil, err
	}
	claims := map[string]any{}
	if s.o.OwnerClaims && client.OwnerType != "" && client.OwnerID != "" {
		claims["owner_type"], claims["owner_id"] = client.OwnerType, client.OwnerID
	}
	now := s.now(ctx)
	var res *TokenResponse
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		tok, access, err := s.issueAccess(ctx, client, GrantClientCredentials, scopes, claims, userRef{}, nil, resource)
		if err != nil {
			return err
		}
		res = &TokenResponse{AccessToken: tok, TokenType: "Bearer", ExpiresIn: expiresIn(now, access.ExpiresAt), Scopes: scopes}
		return nil
	})
	return res, err
}

// Principal is a verified OAuth access token.
type Principal struct {
	ClientID, UserType, UserID, GrantType string
	Scopes                                []string
	Claims                                map[string]any
	TokenID                               string
	ExpiresAt                             time.Time
	// Resource is the RFC 8707 resource the token was issued for ("" when unbound); a
	// resource server compares it with its own URI.
	Resource string
}

// ValidateResourceToken verifies an access token for a resource server. It returns
// ErrInvalidToken for every kind of invalid token.
func (s *Service) ValidateResourceToken(ctx context.Context, tok string) (*Principal, error) {
	publicID, secret, ok := parseToken(tok)
	if !ok {
		s.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	rec, err := s.o.Store.FindOAuthAccess(ctx, publicID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		s.o.Hasher.DummyVerify()
		return nil, ErrInvalidToken
	}
	now := s.now(ctx)
	if !s.o.Hasher.Verify(secret, rec.SecretHash, rec.HashKeyID) || rec.RevokedAt != nil || !now.Before(rec.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	client, err := s.findActiveClient(ctx, rec.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrInvalidToken
	}
	if rec.LastUsedAt == nil || s.o.LastUsedInterval <= 0 || now.Sub(*rec.LastUsedAt) >= s.o.LastUsedInterval {
		_ = s.o.Store.TouchOAuthAccess(ctx, rec.ID, now) // a failed write never fails the request
	}
	return &Principal{
		ClientID: rec.ClientID, UserType: rec.UserType, UserID: rec.UserID, GrantType: rec.GrantType, Scopes: slices.Clone(rec.Scopes),
		Claims: stripFamily(rec.Claims), TokenID: rec.ID, ExpiresAt: rec.ExpiresAt, Resource: rec.Resource,
	}, nil
}

// Introspection is an RFC 7662 answer. Only Active is set for an inactive token.
type Introspection struct {
	Active    bool
	ClientID  string
	Subject   string
	Scope     string
	TokenID   string
	ExpiresAt time.Time
	// The remaining fields feed only the legacy body (SP_JWT_OAUTH_LEGACY_RESPONSES), PHP's
	// OAuthIntrospectionPayload cast to an array.
	UserType, GrantType string
	Scopes              []string
	Claims              map[string]any
}

// Introspect handles POST /oauth/introspect: the calling client is authenticated, and a
// malformed, unknown, foreign or invalid token is inactive, never an error.
func (s *Service) Introspect(ctx context.Context, c Credentials, tok string) (*Introspection, error) {
	client, err := s.authenticate(ctx, c, "")
	if err != nil {
		return nil, err
	}
	p, err := s.ValidateResourceToken(ctx, tok)
	if errors.Is(err, ErrInvalidToken) {
		return &Introspection{}, nil
	}
	if err != nil {
		return nil, err
	}
	if p.ClientID != client.ID {
		return &Introspection{}, nil
	}
	return &Introspection{Active: true, ClientID: p.ClientID, Subject: p.UserID, Scope: strings.Join(p.Scopes, " "), TokenID: p.TokenID, ExpiresAt: p.ExpiresAt,
		UserType: p.UserType, GrantType: p.GrantType, Scopes: p.Scopes, Claims: p.Claims}, nil
}

// Revoke handles POST /oauth/revoke (RFC 7009). Only the calling client's tokens are affected
// and an unusable token is not an error. Like PHP, a refresh token revokes only its own row and
// an access token only itself; with Options.RevokeFamily a refresh token takes its whole family
// and the access token it was issued with.
func (s *Service) Revoke(ctx context.Context, c Credentials, tok, hint string) error {
	client, err := s.authenticate(ctx, c, "")
	if err != nil {
		return err
	}
	publicID, secret, ok := parseToken(tok)
	if !ok {
		return nil
	}
	now := s.now(ctx)
	revokedKind := ""
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		revokedKind = ""
		// the locking read first: an in-flight rotation commits before the revoke runs
		rec, err := s.o.Store.FindOAuthRefresh(ctx, publicID, true)
		if err != nil {
			return err
		}
		if rec != nil && rec.ClientID == client.ID && s.o.Hasher.Verify(secret, rec.SecretHash, rec.HashKeyID) {
			if s.o.RevokeFamily {
				err = s.revokeGrant(ctx, rec, now)
			} else {
				_, err = s.o.Store.ClaimOAuthRefresh(ctx, rec.ID, now)
			}
			if err != nil {
				return err
			}
			revokedKind = "refresh_token"
		}
		if hint == "refresh_token" {
			return nil
		}
		hit, err := s.o.Store.RevokeOAuthAccess(ctx, client.ID, publicID, now)
		if hit {
			revokedKind = "access_token"
		}
		return err
	})
	if err != nil {
		return err
	}
	if revokedKind != "" {
		return s.o.Dispatch(ctx, events.OAuthTokenRevoked{ClientID: client.ID, Kind: revokedKind})
	}
	return nil
}

// revokeGrant revokes the refresh token's family (or, for a row without one, the row and its
// access token). The caller holds the row's lock.
func (s *Service) revokeGrant(ctx context.Context, rec *store.OAuthRefreshRecord, now time.Time) error {
	if fam := familyOf(rec.Claims); fam != "" {
		if _, err := s.o.Store.RevokeOAuthFamily(ctx, rec.ClientID, rec.UserType, rec.UserID, fam, now); err != nil {
			return err
		}
	}
	if _, err := s.o.Store.ClaimOAuthRefresh(ctx, rec.ID, now); err != nil {
		return err
	}
	return s.o.Store.RevokeOAuthAccessByID(ctx, rec.AccessTokenID, now)
}

// refreshTokenGrant is RFC 6749 6 with rotation: the old token is retired and a new pair
// issued in one transaction, so concurrent refreshes have exactly one winner. A retired token
// presented with its real secret is reuse: the grant's whole family is revoked. A wrong secret
// changes nothing.
func (s *Service) refreshTokenGrant(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	client, err := s.authenticate(ctx, c, GrantRefreshToken)
	if err != nil {
		return nil, err
	}
	publicID, secret, ok := parseToken(p.Get("refresh_token"))
	if !ok {
		s.o.Hasher.DummyVerify()
		return nil, invalidGrant(MalformedTokenMessage)
	}
	var res *TokenResponse
	reuse := ""
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		res, reuse = nil, ""
		now := s.now(ctx)
		rec, err := s.o.Store.FindOAuthRefresh(ctx, publicID, true)
		if err != nil {
			return err
		}
		if rec == nil || rec.ClientID != client.ID {
			s.o.Hasher.DummyVerify()
			return invalidGrant("OAuth refresh token is invalid.")
		}
		if !s.o.Hasher.Verify(secret, rec.SecretHash, rec.HashKeyID) {
			return invalidGrant("OAuth refresh token is invalid.")
		}
		won := false
		resource := rec.Resource
		if rec.RevokedAt == nil && now.Before(rec.ExpiresAt) {
			if resource, err = s.inheritResource(rec.Resource, p.Get("resource")); err != nil {
				return err
			}
			if won, err = s.o.Store.ClaimOAuthRefresh(ctx, rec.ID, now); err != nil {
				return err
			}
		} else if rec.RevokedAt == nil {
			return invalidGrant("OAuth refresh token is invalid.") // expired, never rotated
		}
		if !won {
			if !s.o.RevokeFamily {
				// PHP: a retired token is just invalid, nothing else is revoked
				return invalidGrant("OAuth refresh token is invalid.")
			}
			reuse = rec.ID
			return s.revokeGrant(ctx, rec, now) // committed with the refusal below
		}
		res, err = s.issuePair(ctx, client, GrantRefreshToken, rec.Scopes, rec.Claims, userRef{rec.UserType, rec.UserID}, familyOf(rec.Claims), resource)
		return err
	})
	if err != nil {
		return nil, err
	}
	if reuse != "" {
		if err := s.o.Dispatch(ctx, events.OAuthRefreshReuseDetected{ClientID: client.ID, RefreshTokenID: reuse}); err != nil {
			return nil, err
		}
		return nil, invalidGrant("OAuth refresh token is invalid.")
	}
	return res, nil
}

// CountLive counts a client's live rows.
func (s *Service) CountLive(ctx context.Context, clientID string) (store.OAuthCounts, error) {
	return s.o.Store.CountLiveOAuth(ctx, clientID, s.now(ctx))
}
