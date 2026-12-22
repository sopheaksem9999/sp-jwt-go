package oauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Client is an OAuth client without its secret hash.
type Client struct {
	ID                     string
	OwnerType, OwnerID     string
	Name                   string
	Confidential           bool
	FirstParty             bool
	RedirectURIs           []string
	AllowedGrants          []string
	AllowedScopes          []string
	ExchangeSubjectClients []string
	SecretPreview          string
}

func clientOf(r *store.OAuthClientRecord) Client {
	return Client{
		ID: r.ID, OwnerType: r.OwnerType, OwnerID: r.OwnerID, Name: r.Name, Confidential: r.Confidential, FirstParty: r.FirstParty,
		RedirectURIs: slices.Clone(r.RedirectURIs), AllowedGrants: slices.Clone(r.AllowedGrants), AllowedScopes: slices.Clone(r.AllowedScopes),
		ExchangeSubjectClients: slices.Clone(r.ExchangeSubjectClients), SecretPreview: r.SecretPreview,
	}
}

// ClientData describes a client to create.
type ClientData struct {
	OwnerType, OwnerID     string
	Name                   string
	Confidential           bool
	FirstParty             bool
	RedirectURIs           []string
	AllowedGrants          []string
	AllowedScopes          []string
	ExchangeSubjectClients []string
}

// ClientSecret is a created client with its secret, shown once (empty for a public client).
type ClientSecret struct {
	Client Client
	Secret string
}

func (c ClientSecret) String() string { return "oauth.ClientSecret{client=" + c.Client.ID + "}" }

// GoString keeps %#v redacted too.
func (c ClientSecret) GoString() string { return c.String() }

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return slices.Clone(l)
}

func newSecret() (secret, preview string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	secret = hex.EncodeToString(b)
	return secret, secret[:8] + "..." + secret[len(secret)-4:], nil
}

// CreateClient registers a client. A confidential client gets a 64-hex secret, shown once; only
// its HMAC is stored.
func (s *Service) CreateClient(ctx context.Context, d ClientData) (*ClientSecret, error) {
	rec := store.OAuthClientRecord{
		ID: token.NewUUID(), OwnerType: d.OwnerType, OwnerID: d.OwnerID, Name: d.Name, Confidential: d.Confidential, FirstParty: d.FirstParty,
		RedirectURIs: nonNil(d.RedirectURIs), AllowedGrants: nonNil(d.AllowedGrants), AllowedScopes: nonNil(d.AllowedScopes),
		ExchangeSubjectClients: nonNil(d.ExchangeSubjectClients), CreatedAt: s.now(ctx),
	}
	secret := ""
	if d.Confidential {
		var err error
		if secret, rec.SecretPreview, err = newSecret(); err != nil {
			return nil, err
		}
		h := s.o.Hasher.Hash(secret)
		rec.SecretHash, rec.HashKeyID = h.Hash, h.KeyID
	}
	if err := s.o.Store.InsertOAuthClient(ctx, rec); err != nil {
		return nil, err
	}
	if err := s.o.Dispatch(ctx, events.OAuthClientCreated{ClientID: rec.ID}); err != nil {
		return nil, err
	}
	return &ClientSecret{Client: clientOf(&rec), Secret: secret}, nil
}

// RotateClientSecret replaces a client's secret (the client becomes confidential, like PHP).
func (s *Service) RotateClientSecret(ctx context.Context, id string) (*ClientSecret, error) {
	rec, err := s.findClient(ctx, id)
	if err != nil {
		return nil, err
	}
	secret, preview, err := newSecret()
	if err != nil {
		return nil, err
	}
	h := s.o.Hasher.Hash(secret)
	if ok, err := s.o.Store.SetOAuthClientSecret(ctx, id, h.Hash, h.KeyID, preview, s.now(ctx)); err != nil || !ok {
		if err == nil {
			err = ErrClientNotFound
		}
		return nil, err
	}
	rec.Confidential, rec.SecretPreview = true, preview
	if err := s.o.Dispatch(ctx, events.OAuthClientSecretRotated{ClientID: id}); err != nil {
		return nil, err
	}
	return &ClientSecret{Client: clientOf(rec), Secret: secret}, nil
}

func (s *Service) findClient(ctx context.Context, id string) (*store.OAuthClientRecord, error) {
	if !token.IsUUID(id) {
		return nil, ErrClientNotFound
	}
	rec, err := s.o.Store.FindOAuthClient(ctx, id)
	if err == nil && rec == nil {
		err = ErrClientNotFound
	}
	return rec, err
}

// RevokeClient revokes a client: it can no longer authenticate and its tokens stop validating.
func (s *Service) RevokeClient(ctx context.Context, id string) error {
	if !token.IsUUID(id) {
		return nil
	}
	if _, err := s.o.Store.RevokeOAuthClient(ctx, id, s.now(ctx)); err != nil {
		return err
	}
	return s.o.Dispatch(ctx, events.OAuthClientRevoked{ClientID: id})
}

// User is the resource owner of a grant.
type User struct{ Type, ID string }

// isDevice reports whether the owner is a device subject: devices never own an authorization.
func (u User) isDevice() bool {
	return u.Type == token.DeviceUserType || u.Type == token.DeviceSubjectType || u.Type == "device"
}

// Consent narrows (never widens beyond the client) the scope of an approval and adds claims.
//
// Remember records the approved scopes with the ConsentRepository (PHP OAuthConsentContext
// remember), so the host's next consent page can skip the screen when HasConsent says so.
type Consent struct {
	Scopes   []string
	Claims   map[string]any
	Remember bool
}

// AuthorizationParams are the query parameters of an authorization request.
type AuthorizationParams struct {
	ResponseType, ClientID, RedirectURI, Scope, State string
	CodeChallenge, CodeChallengeMethod                string
	Resource                                          string // RFC 8707
}

// AuthorizationRequest is a validated authorization request.
type AuthorizationRequest struct {
	Client                             Client
	RedirectURI                        string
	Scopes                             []string
	State                              string
	CodeChallenge, CodeChallengeMethod string
	// Resource is what the tokens will be bound to; keep it across the consent page.
	Resource string
}

// AuthorizationCode is an approved request: Code is shown once.
type AuthorizationCode struct {
	Code        string
	RedirectURI string
	State       string
}

func (c AuthorizationCode) String() string { return "oauth.AuthorizationCode{}" }

// GoString keeps %#v redacted too.
func (c AuthorizationCode) GoString() string { return c.String() }

// ValidateAuthorizationRequest checks an authorization request for the host's consent page.
// A public client (and every client in strict mode) must send an S256 challenge; a
// confidential client may use plain or none outside strict mode.
func (s *Service) ValidateAuthorizationRequest(ctx context.Context, p AuthorizationParams) (*AuthorizationRequest, error) {
	if p.ResponseType != "code" {
		return nil, invalidRequest("Only authorization-code response type is supported.")
	}
	rec, err := s.findActiveClient(ctx, p.ClientID)
	if err != nil {
		return nil, err
	}
	if rec == nil || !slices.Contains(rec.AllowedGrants, GrantAuthorizationCode) {
		return nil, invalidRequest("OAuth client is invalid.")
	}
	if !slices.Contains(rec.RedirectURIs, p.RedirectURI) {
		return nil, invalidRequest("OAuth redirect URI is invalid.")
	}
	method := p.CodeChallengeMethod
	if p.CodeChallenge != "" && method == "" {
		method = "plain"
	}
	if p.CodeChallenge == "" {
		switch {
		case s.o.PKCEStrict:
			return nil, invalidRequest("OAuth clients must use PKCE.")
		case !rec.Confidential && s.o.RequirePKCEForPublic:
			return nil, invalidRequest("Public OAuth clients must use PKCE.")
		}
	}
	if method != "" && method != "S256" && (s.o.PKCEStrict || method != "plain") {
		return nil, invalidRequest("OAuth PKCE code challenge method is invalid.")
	}
	scopes, err := s.scopesForClient(rec, parseScopes(p.Scope))
	if err != nil {
		return nil, err
	}
	resource, err := s.resolveResource(p.Resource)
	if err != nil {
		return nil, err
	}
	return &AuthorizationRequest{Client: clientOf(rec), RedirectURI: p.RedirectURI, Scopes: scopes, State: p.State, CodeChallenge: p.CodeChallenge, CodeChallengeMethod: method, Resource: resource}, nil
}

// ApproveAuthorizationRequest stores an authorization code for the user. The code is returned
// once; only its HMAC is stored. A device subject cannot own an authorization.
func (s *Service) ApproveAuthorizationRequest(ctx context.Context, r *AuthorizationRequest, u User, c *Consent) (*AuthorizationCode, error) {
	if u.isDevice() || u.Type == "" || u.ID == "" {
		return nil, invalidRequest("An authorization needs a user.")
	}
	rec, err := s.findActiveClient(ctx, r.Client.ID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, invalidRequest("OAuth client is invalid.")
	}
	want, claims := r.Scopes, map[string]any{}
	if c != nil {
		if len(c.Scopes) > 0 {
			want = c.Scopes
		}
		for k, v := range c.Claims {
			claims[k] = v
		}
	}
	scopes, err := s.scopesForClient(rec, want)
	if err != nil {
		return nil, err
	}
	// A host may rebuild the request from its consent form, so the resource is checked again.
	resource, err := s.resolveResource(r.Resource)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	code := hex.EncodeToString(raw)
	h := s.o.Hasher.Hash(code)
	now := s.now(ctx)
	row := store.OAuthAuthCodeRecord{
		ID: token.NewUUID(), ClientID: rec.ID, UserType: u.Type, UserID: u.ID, CodeHash: h.Hash, HashKeyID: h.KeyID, RedirectURI: r.RedirectURI,
		Scopes: scopes, Claims: claims, CodeChallenge: r.CodeChallenge, CodeChallengeMethod: r.CodeChallengeMethod,
		ExpiresAt: now.Add(s.o.AuthCodeTTL), CreatedAt: now, Resource: resource,
	}
	if err := s.o.Store.InsertOAuthAuthCode(ctx, row); err != nil {
		return nil, err
	}
	if c != nil && c.Remember {
		if err := s.o.Consents.RememberConsent(ctx, u, rec.ID, scopes); err != nil {
			return nil, err
		}
	}
	if err := s.o.Dispatch(ctx, events.OAuthAuthorizationApproved{ClientID: rec.ID, UserType: u.Type, UserID: u.ID, CodeID: row.ID}); err != nil {
		return nil, err
	}
	return &AuthorizationCode{Code: code, RedirectURI: r.RedirectURI, State: r.State}, nil
}

// DenyAuthorizationRequest returns the RFC 6749 4.1.2.1 access_denied redirect URL.
func (s *Service) DenyAuthorizationRequest(r *AuthorizationRequest) string {
	q := url.Values{"error": {"access_denied"}, "error_description": {"The resource owner denied the request."}}
	if r.State != "" {
		q.Set("state", r.State)
	}
	sep := "?"
	if strings.Contains(r.RedirectURI, "?") {
		sep = "&"
	}
	return r.RedirectURI + sep + q.Encode()
}

// authorizationCodeGrant is RFC 6749 4.1.3 with PKCE. The code is found by its HMAC under a
// row lock and consumed by a conditional UPDATE: of any number of concurrent exchanges exactly
// one wins. A wrong verifier or redirect URI is invalid_grant and does not burn the code.
func (s *Service) authorizationCodeGrant(ctx context.Context, c Credentials, p Params) (*TokenResponse, error) {
	client, err := s.authenticate(ctx, c, GrantAuthorizationCode)
	if err != nil {
		return nil, err
	}
	code := p.Get("code")
	if code == "" || len(code) > 512 {
		s.o.Hasher.DummyVerify()
		return nil, invalidGrant("OAuth authorization code is invalid.")
	}
	var hashes []string
	for _, h := range s.o.Hasher.Candidates(code) {
		hashes = append(hashes, h.Hash)
	}
	var res *TokenResponse
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		res = nil
		now := s.now(ctx)
		rec, err := s.o.Store.FindLiveOAuthAuthCode(ctx, client.ID, hashes, now, true)
		if err != nil {
			return err
		}
		if rec == nil || !s.o.Hasher.Verify(code, rec.CodeHash, rec.HashKeyID) ||
			rec.RedirectURI != p.Get("redirect_uri") || !s.validPKCE(rec, p.Get("code_verifier")) {
			return invalidGrant("OAuth authorization code is invalid.")
		}
		resource, err := s.inheritResource(rec.Resource, p.Get("resource"))
		if err != nil {
			return err
		}
		won, err := s.o.Store.ClaimOAuthAuthCode(ctx, rec.ID, now)
		if err != nil {
			return err
		}
		if !won {
			return invalidGrant("OAuth authorization code is invalid.")
		}
		res, err = s.issuePair(ctx, client, GrantAuthorizationCode, rec.Scopes, rec.Claims, userRef{rec.UserType, rec.UserID}, "", resource)
		return err
	})
	return res, err
}
