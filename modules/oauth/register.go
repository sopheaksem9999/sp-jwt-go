package oauth

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// RFC 7591 Dynamic Client Registration. The caller is anonymous, so it only ever gets a public
// PKCE client with the code and refresh grants, scopes capped to the configured ones and
// redirect URIs that are HTTPS or loopback.

const (
	maxRedirectURIs = 10
	maxURILen       = 2048
)

// Registration is the settings of dynamic client registration (SP_JWT_OAUTH_DCR_*).
type Registration struct {
	AllowedRedirectHosts []string // empty allows any HTTPS or loopback URI
	AllowedScopes        []string // the most a registered client can be granted
}

// RegisteredClient is the answer to a registration.
type RegisteredClient struct {
	Client   Client
	IssuedAt int64
}

func invalidMetadata(msg string) *Error { return oerr(400, "invalid_client_metadata", msg) }
func invalidRedirect(msg string) *Error { return oerr(400, "invalid_redirect_uri", msg) }

// ValidRedirectURI says a URI may be registered anonymously.
func ValidRedirectURI(uri string) bool {
	// url.Parse forgives what a browser reads differently, so refuse it as text first.
	if uri == "" || len(uri) > maxURILen || strings.ContainsFunc(uri, func(r rune) bool {
		return r <= 0x20 || r == 0x7f || r == '\\' || r == '#' || r == '*'
	}) {
		return false
	}
	scheme, rest, ok := strings.Cut(uri, "://")
	if !ok || rest == "" || rest[0] == '/' || rest[0] == '?' {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return false
	}
	switch strings.ToLower(scheme) {
	case "https":
		return true
	case "http":
		return slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, strings.ToLower(u.Hostname()))
	}
	return false
}

func redirectHostAllowed(uri string, hosts []string) bool {
	if len(hosts) == 0 {
		return true
	}
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, host) })
}

// RegisterClient handles the metadata of POST /oauth/register.
func (s *Service) RegisterClient(ctx context.Context, cfg Registration, metadata map[string]any) (*RegisteredClient, error) {
	raw, _ := metadata["redirect_uris"].([]any)
	if len(raw) == 0 || len(raw) > maxRedirectURIs {
		return nil, invalidRedirect("redirect_uris must list 1 to 10 URIs.")
	}
	uris := make([]string, len(raw))
	for i, v := range raw {
		uri, ok := v.(string)
		if !ok || !ValidRedirectURI(uri) || !redirectHostAllowed(uri, cfg.AllowedRedirectHosts) {
			return nil, invalidRedirect("Each redirect URI must be an allowed HTTPS or loopback URI without credentials or a fragment.")
		}
		uris[i] = uri
	}
	if m := metadata["token_endpoint_auth_method"]; m != nil && m != "none" {
		return nil, invalidMetadata(`Only public clients (token_endpoint_auth_method "none") can register.`)
	}
	name := "MCP client"
	if v := metadata["client_name"]; v != nil {
		text, ok := v.(string)
		if !ok || strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > 255 {
			return nil, invalidMetadata("client_name must be 1 to 255 characters.")
		}
		name = text
	}
	scope, _ := metadata["scope"].(string)
	requested := parseScopes(scope)
	// Never beyond the cap; a request naming nothing inside it gets the cap.
	var scopes []string
	for _, sc := range cfg.AllowedScopes {
		if slices.Contains(requested, sc) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		scopes = cfg.AllowedScopes
	}
	issued := s.now(ctx)
	c, err := s.CreateClient(ctx, ClientData{
		Name: name, RedirectURIs: uris, AllowedGrants: []string{GrantAuthorizationCode, GrantRefreshToken}, AllowedScopes: scopes,
	})
	if err != nil {
		return nil, err
	}
	return &RegisteredClient{Client: c.Client, IssuedAt: issued.Unix()}, nil
}
