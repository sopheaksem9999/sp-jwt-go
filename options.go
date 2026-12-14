package spjwt

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/oauth"
)

// Option configures the package. Options are applied on every Register to a
// fresh state, so a Package value can register on several applications.
type Option func(*settings)

type settings struct {
	resolver any // SubjectResolver[U]
	// userExists is the type-erased lookup of the resolver, for package routes
	// that cannot be generic (revoke checks the bearer's user like PHP's guard).
	userExists func(ctx context.Context, id string) (bool, error)
	envelope   *envelope.Registry
	envErr     error
	otp        OTPSender
	ffResolver ffotp.UserResolver

	// sessionMiddleware runs after the guard on the session routes (PHP
	// session_routes.middleware, e.g. a throttle).
	sessionMiddleware []web.Middleware

	attestation devices.AttestationVerifier

	oauthConsents                 oauth.ConsentRepository
	sessions, mfa, devices, oauth bool
	account, apiKeys, external    bool

	verifySender account.EmailVerificationSender
	resetSender  account.PasswordResetSender
}

// SubjectResolver loads the host user for a verified subject. The host user type
// must satisfy auth.Authenticatable (AuthIdentifier, AuthPassword,
// AuthRememberToken); the last two may return "". FindByID returns nil, nil for
// an unknown id (a 401); an error is a 500.
type SubjectResolver[U auth.Authenticatable] interface {
	FindByID(ctx context.Context, id string) (*U, error)
}

// OTPSender delivers one-time codes (email/SMS), supplied by the host.
type OTPSender interface {
	Send(ctx context.Context, destination, channel, code string) error
}

// WithSubjectResolver sets how verified subjects become host users.
func WithSubjectResolver[U auth.Authenticatable](r SubjectResolver[U]) Option {
	return func(s *settings) {
		s.resolver = r
		s.userExists = func(ctx context.Context, id string) (bool, error) {
			u, err := r.FindByID(ctx, id)
			return u != nil && err == nil, err
		}
	}
}

// WithEnvelope registers a custom success envelope under name, the value of
// SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE / SP_JWT_FFOTP_RESPONSE_ENVELOPE.
func WithEnvelope(name string, e envelope.Envelope) Option {
	return func(s *settings) {
		if err := s.envelope.Register(name, e); err != nil && s.envErr == nil {
			s.envErr = err
		}
	}
}

// WithOTPSender sets the code delivery used by OTP and first-factor OTP.
func WithOTPSender(o OTPSender) Option { return func(s *settings) { s.otp = o } }

// Module options: stubs until their tasks land. They record intent only.

// WithSessions enables the session module (stub).
func WithSessions() Option { return func(s *settings) { s.sessions = true } }

// WithSessionMiddleware adds middleware to the session routes, after the
// guard (PHP session_routes.middleware), for example a rate limit. Calls add up.
func WithSessionMiddleware(m ...web.Middleware) Option {
	return func(s *settings) { s.sessionMiddleware = append(s.sessionMiddleware, m...) }
}

// WithMFA enables the MFA module: Package.MFA() returns the challenge, OTP and
// TOTP brokers (the host owns the HTTP routes). SP_JWT_MFA_ENABLED=true enables it
// too; TOTP additionally needs SP_JWT_TOTP_ENABLED and SP_JWT_TOTP_ENCRYPTION_KEY,
// OTP delivery an OTPSender (WithOTPSender).
func WithMFA() Option { return func(s *settings) { s.mfa = true } }

// DeviceOption configures the devices module.
type DeviceOption func(*settings)

// WithAttestation binds the host's platform attestation verifier.
func WithAttestation(v devices.AttestationVerifier) DeviceOption {
	return func(s *settings) { s.attestation = v }
}

// WithDevices enables the devices module.
func WithDevices(opts ...DeviceOption) Option {
	return func(s *settings) {
		s.devices = true
		for _, o := range opts {
			o(s)
		}
	}
}

// WithOAuthServer enables the OAuth server module (stub).
func WithOAuthServer() Option { return func(s *settings) { s.oauth = true } }

// WithOAuthConsentRepository replaces the repository that remembers OAuth consents
// (PHP OAuthConsentRepository, default: the sp_oauth_consents table). Package.OAuth().Consents()
// returns it, and ApproveAuthorizationRequest calls it for a Consent with Remember.
func WithOAuthConsentRepository(r oauth.ConsentRepository) Option {
	return func(s *settings) { s.oauthConsents = r }
}

// WithAccountSecurity enables the account security module: Package.Account()
// returns the e-mail verification and password reset brokers (the host owns the
// HTTP routes, like PHP). SP_JWT_PASSWORD_RESET_ENABLED and
// SP_JWT_EMAIL_VERIFICATION_ENABLED enable each broker alone.
func WithAccountSecurity() Option { return func(s *settings) { s.account = true } }

// WithEmailVerificationSender sets the delivery of verification tokens (PHP
// EmailVerificationSender). Without one nothing is sent.
func WithEmailVerificationSender(sender account.EmailVerificationSender) Option {
	return func(s *settings) { s.verifySender = sender }
}

// WithPasswordResetSender sets the delivery of reset tokens (PHP PasswordResetSender).
// Without one nothing is sent.
func WithPasswordResetSender(sender account.PasswordResetSender) Option {
	return func(s *settings) { s.resetSender = sender }
}

// WithAPIKeys enables the API key module (SP_JWT_API_KEYS_ENABLED=true does too):
// Package.APIKeys() returns the service and AuthenticateApiKey guards routes.
func WithAPIKeys() Option { return func(s *settings) { s.apiKeys = true } }

// WithExternalIdentities enables the external identities module (SP_JWT_EXTERNAL_IDENTITIES_ENABLED=true
// does too): Package.ExternalIdentities() returns the store.
func WithExternalIdentities() Option { return func(s *settings) { s.external = true } }
