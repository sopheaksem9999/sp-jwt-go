package spjwt

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"go.laravel.com/config"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Config holds the SP_JWT_* settings, read once from the environment. Secrets
// are never printed: Config has no String method that exposes them (see
// redactedString).
type Config struct {
	AppEnv string // APP_ENV

	Algorithm        string   // SP_JWT_ALGORITHM
	ActiveKID        string   // SP_JWT_ACTIVE_KID (fallback SP_JWT_KEY_ID)
	PreviousKIDs     []string // SP_JWT_PREVIOUS_KIDS
	CompromisedKIDs  []string // SP_JWT_COMPROMISED_KIDS
	PrivateKeyPath   string   // SP_JWT_PRIVATE_KEY_PATH
	PublicKeyPath    string   // SP_JWT_PUBLIC_KEY_PATH
	PrivateKey       string   // SP_JWT_PRIVATE_KEY (PEM value, secret)
	PublicKey        string   // SP_JWT_PUBLIC_KEY (PEM value)
	PreviousKeyPaths []string // SP_JWT_PREVIOUS_KEY_PATHS: kid=public-key-path (Go extension)

	Issuer         string // SP_JWT_ISSUER (fallback APP_URL)
	Audience       string // SP_JWT_AUDIENCE
	AccessTTLMin   int    // SP_JWT_ACCESS_TTL_MINUTES
	RefreshTTLDays int    // SP_JWT_REFRESH_TTL_DAYS
	ClockSkewSecs  int    // SP_JWT_CLOCK_SKEW_SECONDS, max(0, v), no cap

	RefreshHashKey        string   // SP_JWT_REFRESH_HASH_KEY (secret)
	RefreshHashKeyID      string   // SP_JWT_HASH_KEY_ID
	ReuseDetection        string   // SP_JWT_REUSE_DETECTION: revoke_session|revoke_user|revoke_all|none
	LegacyHashKeys        []string // SP_JWT_LEGACY_HASH_KEYS: id=key list, still verify (Go extension)
	CompromisedHashKeyIDs []string // SP_JWT_COMPROMISED_HASH_KEY_IDS: never verify (Go extension)

	IDType              string // SP_JWT_ID_TYPE: integer|uuid (type of user_id)
	LastUsedIntervalMin int    // SP_JWT_LAST_USED_INTERVAL_MINUTES, 0 = every request

	RefreshTransport      string // SP_JWT_REFRESH_TRANSPORT: cookie|body|both
	RefreshCookieName     string // SP_JWT_REFRESH_COOKIE_NAME
	RefreshCookiePath     string // SP_JWT_REFRESH_COOKIE_PATH; empty = /{prefix}/token
	RefreshCookieSameSite string // SP_JWT_REFRESH_COOKIE_SAME_SITE: strict|lax|none
	RefreshCookieSecure   bool   // SP_JWT_REFRESH_COOKIE_SECURE
	secureSet             bool
	RefreshCookieDomain   string // SP_JWT_REFRESH_COOKIE_DOMAIN
	CSRFEnabled           bool   // SP_JWT_REFRESH_CSRF_ENABLED
	CSRFCookie            string // SP_JWT_REFRESH_CSRF_COOKIE
	CSRFHeader            string // SP_JWT_REFRESH_CSRF_HEADER

	TokenEndpointsEnabled  bool   // SP_JWT_TOKEN_ENDPOINTS_ENABLED
	TokenEndpointsPrefix   string // SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX
	TokenEndpointsEnvelope string // SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE

	JWKSEnabled bool   // SP_JWT_JWKS_ENABLED (default true)
	JWKSRoute   string // SP_JWT_JWKS_ROUTE

	MFAEnabled         bool // SP_JWT_MFA_ENABLED (spjwt.WithMFA also enables the module)
	MFAChallengeTTLMin int  // SP_JWT_MFA_CHALLENGE_TTL_MINUTES
	OTPEnabled         bool // SP_JWT_OTP_ENABLED
	OTPTTLMin          int  // SP_JWT_OTP_TTL_MINUTES
	OTPDigits          int  // SP_JWT_OTP_DIGITS
	OTPMaxAttempts     int  // SP_JWT_OTP_MAX_ATTEMPTS

	TOTPEnabled       bool   // SP_JWT_TOTP_ENABLED
	TOTPEncryptionKey string // SP_JWT_TOTP_ENCRYPTION_KEY (secret): 32 raw bytes or base64: + 32 bytes, never APP_KEY
	TOTPIssuer        string // SP_JWT_TOTP_ISSUER (fallback APP_NAME, then Laravel)
	TOTPDigits        int    // SP_JWT_TOTP_DIGITS, clamped 6..10
	TOTPPeriod        int    // SP_JWT_TOTP_PERIOD seconds
	TOTPWindow        int    // SP_JWT_TOTP_WINDOW steps either side
	TOTPMaxAttempts   int    // SP_JWT_TOTP_MAX_ATTEMPTS
	TOTPLockoutMin    int    // SP_JWT_TOTP_LOCKOUT_MINUTES
	TOTPRecoveryCodes int    // SP_JWT_TOTP_RECOVERY_CODES

	FFOTPEnabled          bool   // SP_JWT_FFOTP_ENABLED
	FFOTPTestMode         bool   // SP_JWT_FFOTP_TEST_MODE
	FFOTPResponseEnvelope string // SP_JWT_FFOTP_RESPONSE_ENVELOPE
	FFOTPPrefix           string // SP_JWT_FFOTP_ROUTE_PREFIX, default otp
	FFOTPDigits           int    // SP_JWT_FFOTP_DIGITS
	FFOTPTTLMin           int    // SP_JWT_FFOTP_TTL_MINUTES
	FFOTPMaxAttempts      int    // SP_JWT_FFOTP_MAX_ATTEMPTS
	FFOTPCooldownSecs     int    // SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS
	FFOTPTestCode         string // SP_JWT_FFOTP_TEST_CODE (secret-ish; only with test mode)
	FFOTPTestCodes        string // SP_JWT_FFOTP_TEST_CODES: destination:code,... (only with test mode)
	FFOTPLimitDest        int    // SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION
	FFOTPLimitIP          int    // SP_JWT_FFOTP_LIMIT_REQUEST_IP
	FFOTPLimitVerifyIP    int    // SP_JWT_FFOTP_LIMIT_VERIFY_IP
	FFOTPLimitDecayMin    int    // SP_JWT_FFOTP_LIMIT_DECAY_MINUTES
	// Go envs for the PHP limits.send_per_destination, send_per_ip, sms_per_project and
	// verify_per_ip policy arrays, each "max_attempts:decay_seconds"; empty = off.
	FFOTPPolicySendDest   string   // SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION
	FFOTPPolicySendIP     string   // SP_JWT_FFOTP_POLICY_SEND_PER_IP
	FFOTPPolicySMSProject string   // SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT
	FFOTPPolicyVerifyIP   string   // SP_JWT_FFOTP_POLICY_VERIFY_PER_IP
	FFOTPDefaultScopes    []string // SP_JWT_FFOTP_DEFAULT_SCOPES (Go env; PHP config array), default *
	FFOTPPurposes         []string // SP_JWT_FFOTP_PURPOSES (Go env), empty = any
	FFOTPRequestedTypes   []string // SP_JWT_FFOTP_REQUESTED_TYPES (Go env), empty = any

	PasswordResetEnabled     bool // SP_JWT_PASSWORD_RESET_ENABLED (spjwt.WithAccountSecurity also enables the module)
	PasswordResetTTLMin      int  // SP_JWT_PASSWORD_RESET_TTL_MINUTES
	PasswordResetMaxAttempts int  // SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS
	EmailVerifyEnabled       bool // SP_JWT_EMAIL_VERIFICATION_ENABLED (spjwt.WithAccountSecurity also enables the module)
	EmailVerifyTTLMin        int  // SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES

	APIKeysEnabled          bool   // SP_JWT_API_KEYS_ENABLED (spjwt.WithAPIKeys also enables the module)
	APIKeyPrefix            string // SP_JWT_API_KEY_PREFIX
	APIKeyEnvironment       string // SP_JWT_API_KEY_ENVIRONMENT
	APIKeyDefaultTTLDays    int    // SP_JWT_API_KEY_DEFAULT_TTL_DAYS, 0 = none
	APIKeyMaxTTLDays        int    // SP_JWT_API_KEY_MAX_TTL_DAYS, 0 = no cap
	APIKeyAllowNeverExpires bool   // SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES

	NewDeviceEvent       bool   // SP_JWT_NEW_DEVICE_EVENT
	SessionRoutesEnabled bool   // SP_JWT_SESSION_ROUTES_ENABLED
	SessionRoutesPrefix  string // SP_JWT_SESSION_ROUTES_PREFIX

	DevicesEnabled        bool     // SP_JWT_DEVICES_ENABLED (spjwt.WithDevices also enables the module)
	DevicesPrefix         string   // SP_JWT_DEVICES_ROUTE_PREFIX, default auth
	DevicesRateLimit      int      // SP_JWT_DEVICES_RATE_LIMIT per minute per client address, default 10
	DevicesAttestationReq bool     // SP_JWT_DEVICES_ATTESTATION_REQUIRED
	DevicesPruneDays      int      // SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS, default 180
	DevicesPlatforms      []string // SP_JWT_DEVICES_PLATFORMS (Go env for PHP's config array), default web,ios,android,desktop
	DevicesDefaultScopes  []string // SP_JWT_DEVICES_DEFAULT_SCOPES (Go env for PHP's config array), default device
	DevicesAttestOnAuth   bool     // SP_JWT_DEVICES_ATTESTATION_ON_AUTHENTICATE (Go env for PHP's config key)

	OAuthEnabled          bool   // SP_JWT_OAUTH_SERVER_ENABLED (spjwt.WithOAuthServer also enables the module)
	OAuthPrefix           string // SP_JWT_OAUTH_ROUTE_PREFIX, default oauth
	OAuthAccessTTLMin     int    // SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES, default 60
	OAuthRefreshTTLDays   int    // SP_JWT_OAUTH_REFRESH_TOKEN_TTL_DAYS, default 30
	OAuthAuthCodeTTLMin   int    // SP_JWT_OAUTH_AUTH_CODE_TTL_MINUTES, default 10
	OAuthRequirePKCE      bool   // SP_JWT_OAUTH_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS, default true
	OAuthPKCEStrict       bool   // SP_JWT_OAUTH_PKCE_STRICT, default false
	OAuthRevokeFamily     bool   // SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY, default false (PHP revokes one row)
	OAuthLegacyResponses  bool   // SP_JWT_OAUTH_LEGACY_RESPONSES, default false: the pre-0.1.25 PHP response shapes
	OAuthIssuer           string // SP_JWT_OAUTH_ISSUER (fallback SP_JWT_ISSUER, then APP_URL)
	OAuthOwnerClaims      bool   // SP_JWT_OAUTH_OWNER_CLAIMS
	OAuthExchangeEnabled  bool   // SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED
	OAuthExchangeMaxDepth int    // SP_JWT_OAUTH_TOKEN_EXCHANGE_MAX_DEPTH, default 2, 1..5
	OAuthDeviceEnabled    bool   // SP_JWT_OAUTH_DEVICE_ENABLED
	OAuthDeviceTTLMin     int    // SP_JWT_OAUTH_DEVICE_TTL_MINUTES, default 15
	OAuthDeviceInterval   int    // SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS, default 5
	OAuthDeviceURI        string // SP_JWT_OAUTH_DEVICE_VERIFICATION_URI, default {issuer}/device
	OAuthDeviceMaxCodes   int    // SP_JWT_OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS, default 5

	ExternalEnabled       bool // SP_JWT_EXTERNAL_IDENTITIES_ENABLED (spjwt.WithExternalIdentities also enables the module)
	ExternalStoreTokens   bool // SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS, default false
	ExternalEncryptTokens bool // SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS, default true
	AppKeySet             bool // whether APP_KEY is set (the value is never kept here)

	Store         string // SP_JWT_STORE: database|memory
	SchedulePrune bool   // SP_JWT_SCHEDULE_PRUNE (Go extension, default false)
	CacheStore    string // CACHE_STORE (framework setting, default memory): read to warn that the schedule needs a shared store
	// What MCP connectors need; all off by default.
	OAuthAuthorizationEndpoint string   // SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT: the host's consent page; serves the RFC 8414 metadata
	OAuthDCREnabled            bool     // SP_JWT_OAUTH_DCR_ENABLED
	OAuthDCRRedirectHosts      []string // SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS, comma separated
	OAuthDCRScopes             []string // SP_JWT_OAUTH_DCR_ALLOWED_SCOPES, comma separated
	OAuthDCRRate               int      // SP_JWT_OAUTH_DCR_RATE_LIMIT_PER_MINUTE, default 10
	OAuthResources             []string // SP_JWT_OAUTH_RESOURCES, comma separated
	OAuthRequireResource       bool     // SP_JWT_OAUTH_REQUIRE_RESOURCE
	OAuthAcceptUnlistedScopes  bool     // SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES
}

// ReadConfig reads the settings from env. It does not validate; see Validate.
func ReadConfig(env *config.Env) Config {
	_, secureSet := env.Lookup("SP_JWT_REFRESH_COOKIE_SECURE")
	kid := env.String("SP_JWT_ACTIVE_KID", env.String("SP_JWT_KEY_ID", ""))
	skew := env.Int("SP_JWT_CLOCK_SKEW_SECONDS", 60)
	if skew < 0 {
		skew = 0
	}
	return Config{
		AppEnv:           strings.ToLower(env.String("APP_ENV", "production")),
		Algorithm:        env.String("SP_JWT_ALGORITHM", "RS256"),
		ActiveKID:        kid,
		PreviousKIDs:     env.List("SP_JWT_PREVIOUS_KIDS"),
		CompromisedKIDs:  env.List("SP_JWT_COMPROMISED_KIDS"),
		PrivateKeyPath:   env.String("SP_JWT_PRIVATE_KEY_PATH", ""),
		PublicKeyPath:    env.String("SP_JWT_PUBLIC_KEY_PATH", ""),
		PrivateKey:       env.String("SP_JWT_PRIVATE_KEY", ""),
		PublicKey:        env.String("SP_JWT_PUBLIC_KEY", ""),
		PreviousKeyPaths: env.List("SP_JWT_PREVIOUS_KEY_PATHS"),

		Issuer:         env.String("SP_JWT_ISSUER", env.String("APP_URL", "")),
		Audience:       env.String("SP_JWT_AUDIENCE", ""),
		AccessTTLMin:   env.Int("SP_JWT_ACCESS_TTL_MINUTES", 15),
		RefreshTTLDays: env.Int("SP_JWT_REFRESH_TTL_DAYS", 60),
		ClockSkewSecs:  skew,

		RefreshHashKey:        env.String("SP_JWT_REFRESH_HASH_KEY", ""),
		RefreshHashKeyID:      env.String("SP_JWT_HASH_KEY_ID", "default"),
		ReuseDetection:        env.String("SP_JWT_REUSE_DETECTION", "revoke_session"),
		LegacyHashKeys:        env.List("SP_JWT_LEGACY_HASH_KEYS"),
		CompromisedHashKeyIDs: env.List("SP_JWT_COMPROMISED_HASH_KEY_IDS"),

		IDType:              strings.ToLower(env.String("SP_JWT_ID_TYPE", "integer")),
		LastUsedIntervalMin: max(0, env.Int("SP_JWT_LAST_USED_INTERVAL_MINUTES", 0)),

		RefreshTransport:      strings.ToLower(env.String("SP_JWT_REFRESH_TRANSPORT", "body")),
		RefreshCookieName:     env.String("SP_JWT_REFRESH_COOKIE_NAME", "sp_refresh_token"),
		RefreshCookiePath:     env.String("SP_JWT_REFRESH_COOKIE_PATH", ""),
		RefreshCookieSameSite: strings.ToLower(env.String("SP_JWT_REFRESH_COOKIE_SAME_SITE", "strict")),
		RefreshCookieSecure:   env.Bool("SP_JWT_REFRESH_COOKIE_SECURE", true),
		secureSet:             secureSet,
		RefreshCookieDomain:   env.String("SP_JWT_REFRESH_COOKIE_DOMAIN", ""),
		CSRFEnabled:           env.Bool("SP_JWT_REFRESH_CSRF_ENABLED", true),
		CSRFCookie:            env.String("SP_JWT_REFRESH_CSRF_COOKIE", "sp_csrf"),
		CSRFHeader:            env.String("SP_JWT_REFRESH_CSRF_HEADER", "X-SP-CSRF"),

		TokenEndpointsEnabled:  env.Bool("SP_JWT_TOKEN_ENDPOINTS_ENABLED", false),
		TokenEndpointsPrefix:   strings.Trim(env.String("SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX", "auth"), "/"),
		TokenEndpointsEnvelope: envelope.Normalize(env.String("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "raw")),

		JWKSEnabled: env.Bool("SP_JWT_JWKS_ENABLED", true),
		JWKSRoute:   env.String("SP_JWT_JWKS_ROUTE", "/.well-known/sp-jwt-auth/jwks.json"),

		MFAEnabled:         env.Bool("SP_JWT_MFA_ENABLED", false),
		MFAChallengeTTLMin: env.Int("SP_JWT_MFA_CHALLENGE_TTL_MINUTES", 5),
		OTPEnabled:         env.Bool("SP_JWT_OTP_ENABLED", false),
		OTPTTLMin:          env.Int("SP_JWT_OTP_TTL_MINUTES", 5),
		OTPDigits:          env.Int("SP_JWT_OTP_DIGITS", 6),
		OTPMaxAttempts:     env.Int("SP_JWT_OTP_MAX_ATTEMPTS", 5),

		TOTPEnabled:       env.Bool("SP_JWT_TOTP_ENABLED", false),
		TOTPEncryptionKey: env.String("SP_JWT_TOTP_ENCRYPTION_KEY", ""),
		TOTPIssuer:        env.String("SP_JWT_TOTP_ISSUER", env.String("APP_NAME", "Laravel")),
		TOTPDigits:        env.Int("SP_JWT_TOTP_DIGITS", 6),
		TOTPPeriod:        env.Int("SP_JWT_TOTP_PERIOD", 30),
		TOTPWindow:        env.Int("SP_JWT_TOTP_WINDOW", 1),
		TOTPMaxAttempts:   env.Int("SP_JWT_TOTP_MAX_ATTEMPTS", 5),
		TOTPLockoutMin:    env.Int("SP_JWT_TOTP_LOCKOUT_MINUTES", 15),
		TOTPRecoveryCodes: env.Int("SP_JWT_TOTP_RECOVERY_CODES", 10),

		FFOTPEnabled:          env.Bool("SP_JWT_FFOTP_ENABLED", false),
		FFOTPTestMode:         env.Bool("SP_JWT_FFOTP_TEST_MODE", false),
		FFOTPResponseEnvelope: envelope.Normalize(env.String("SP_JWT_FFOTP_RESPONSE_ENVELOPE", "raw")),
		FFOTPPrefix:           strings.Trim(env.String("SP_JWT_FFOTP_ROUTE_PREFIX", "otp"), "/"),
		FFOTPDigits:           env.Int("SP_JWT_FFOTP_DIGITS", 6),
		FFOTPTTLMin:           env.Int("SP_JWT_FFOTP_TTL_MINUTES", 5),
		FFOTPMaxAttempts:      env.Int("SP_JWT_FFOTP_MAX_ATTEMPTS", 5),
		FFOTPCooldownSecs:     env.Int("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", 60),
		FFOTPTestCode:         env.String("SP_JWT_FFOTP_TEST_CODE", ""),
		FFOTPTestCodes:        env.String("SP_JWT_FFOTP_TEST_CODES", ""),
		FFOTPLimitDest:        env.Int("SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION", 5),
		FFOTPLimitIP:          env.Int("SP_JWT_FFOTP_LIMIT_REQUEST_IP", 20),
		FFOTPLimitVerifyIP:    env.Int("SP_JWT_FFOTP_LIMIT_VERIFY_IP", 30),
		FFOTPLimitDecayMin:    env.Int("SP_JWT_FFOTP_LIMIT_DECAY_MINUTES", 60),
		FFOTPPolicySendDest:   strings.TrimSpace(env.String("SP_JWT_FFOTP_POLICY_SEND_PER_DESTINATION", "")),
		FFOTPPolicySendIP:     strings.TrimSpace(env.String("SP_JWT_FFOTP_POLICY_SEND_PER_IP", "")),
		FFOTPPolicySMSProject: strings.TrimSpace(env.String("SP_JWT_FFOTP_POLICY_SMS_PER_PROJECT", "")),
		FFOTPPolicyVerifyIP:   strings.TrimSpace(env.String("SP_JWT_FFOTP_POLICY_VERIFY_PER_IP", "")),
		FFOTPDefaultScopes:    env.List("SP_JWT_FFOTP_DEFAULT_SCOPES"),
		FFOTPPurposes:         env.List("SP_JWT_FFOTP_PURPOSES"),
		FFOTPRequestedTypes:   env.List("SP_JWT_FFOTP_REQUESTED_TYPES"),

		PasswordResetEnabled:     env.Bool("SP_JWT_PASSWORD_RESET_ENABLED", false),
		PasswordResetTTLMin:      env.Int("SP_JWT_PASSWORD_RESET_TTL_MINUTES", 60),
		PasswordResetMaxAttempts: env.Int("SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS", 5),
		EmailVerifyEnabled:       env.Bool("SP_JWT_EMAIL_VERIFICATION_ENABLED", false),
		EmailVerifyTTLMin:        env.Int("SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES", 60),

		APIKeysEnabled:          env.Bool("SP_JWT_API_KEYS_ENABLED", false),
		APIKeyPrefix:            env.String("SP_JWT_API_KEY_PREFIX", "spak"),
		APIKeyEnvironment:       env.String("SP_JWT_API_KEY_ENVIRONMENT", "live"),
		APIKeyDefaultTTLDays:    env.Int("SP_JWT_API_KEY_DEFAULT_TTL_DAYS", 0),
		APIKeyMaxTTLDays:        env.Int("SP_JWT_API_KEY_MAX_TTL_DAYS", 365),
		APIKeyAllowNeverExpires: env.Bool("SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES", false),

		NewDeviceEvent:       env.Bool("SP_JWT_NEW_DEVICE_EVENT", false),
		SessionRoutesEnabled: env.Bool("SP_JWT_SESSION_ROUTES_ENABLED", false),
		SessionRoutesPrefix:  strings.Trim(env.String("SP_JWT_SESSION_ROUTES_PREFIX", "auth/sessions"), "/"),

		DevicesEnabled:        env.Bool("SP_JWT_DEVICES_ENABLED", false),
		DevicesPrefix:         strings.Trim(env.String("SP_JWT_DEVICES_ROUTE_PREFIX", "auth"), "/"),
		DevicesRateLimit:      max(1, env.Int("SP_JWT_DEVICES_RATE_LIMIT", 10)),
		DevicesAttestationReq: env.Bool("SP_JWT_DEVICES_ATTESTATION_REQUIRED", false),
		DevicesAttestOnAuth:   env.Bool("SP_JWT_DEVICES_ATTESTATION_ON_AUTHENTICATE", false),
		DevicesPruneDays:      max(1, env.Int("SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS", 180)),
		DevicesPlatforms:      listOr(env.List("SP_JWT_DEVICES_PLATFORMS"), "web", "ios", "android", "desktop"),
		DevicesDefaultScopes:  listOr(env.List("SP_JWT_DEVICES_DEFAULT_SCOPES"), "device"),

		OAuthEnabled:          env.Bool("SP_JWT_OAUTH_SERVER_ENABLED", false),
		OAuthPrefix:           strings.Trim(env.String("SP_JWT_OAUTH_ROUTE_PREFIX", "oauth"), "/"),
		OAuthAccessTTLMin:     env.Int("SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES", 60),
		OAuthRefreshTTLDays:   env.Int("SP_JWT_OAUTH_REFRESH_TOKEN_TTL_DAYS", 30),
		OAuthAuthCodeTTLMin:   env.Int("SP_JWT_OAUTH_AUTH_CODE_TTL_MINUTES", 10),
		OAuthRequirePKCE:      env.Bool("SP_JWT_OAUTH_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS", true),
		OAuthPKCEStrict:       env.Bool("SP_JWT_OAUTH_PKCE_STRICT", false),
		OAuthRevokeFamily:     env.Bool("SP_JWT_OAUTH_REFRESH_REVOKE_FAMILY", false),
		OAuthLegacyResponses:  env.Bool("SP_JWT_OAUTH_LEGACY_RESPONSES", false),
		OAuthIssuer:           env.String("SP_JWT_OAUTH_ISSUER", env.String("SP_JWT_ISSUER", env.String("APP_URL", ""))),
		OAuthOwnerClaims:      env.Bool("SP_JWT_OAUTH_OWNER_CLAIMS", false),
		OAuthExchangeEnabled:  env.Bool("SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED", false),
		OAuthExchangeMaxDepth: env.Int("SP_JWT_OAUTH_TOKEN_EXCHANGE_MAX_DEPTH", 2),
		OAuthDeviceEnabled:    env.Bool("SP_JWT_OAUTH_DEVICE_ENABLED", false),
		OAuthDeviceTTLMin:     env.Int("SP_JWT_OAUTH_DEVICE_TTL_MINUTES", 15),
		OAuthDeviceInterval:   env.Int("SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS", 5),
		OAuthDeviceURI:        env.String("SP_JWT_OAUTH_DEVICE_VERIFICATION_URI", ""),
		OAuthDeviceMaxCodes:   env.Int("SP_JWT_OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS", 5),

		OAuthAuthorizationEndpoint: env.String("SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT", ""),
		OAuthDCREnabled:            env.Bool("SP_JWT_OAUTH_DCR_ENABLED", false),
		OAuthDCRRedirectHosts:      commaList(env.String("SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS", "")),
		OAuthDCRScopes:             commaList(env.String("SP_JWT_OAUTH_DCR_ALLOWED_SCOPES", "")),
		OAuthDCRRate:               env.Int("SP_JWT_OAUTH_DCR_RATE_LIMIT_PER_MINUTE", 10),
		OAuthResources:             commaList(env.String("SP_JWT_OAUTH_RESOURCES", "")),
		OAuthRequireResource:       env.Bool("SP_JWT_OAUTH_REQUIRE_RESOURCE", false),
		OAuthAcceptUnlistedScopes:  env.Bool("SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES", false),

		ExternalEnabled:       env.Bool("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", false),
		ExternalStoreTokens:   env.Bool("SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS", false),
		ExternalEncryptTokens: env.Bool("SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS", true),
		AppKeySet:             env.String("APP_KEY", "") != "",

		Store:         strings.ToLower(env.String("SP_JWT_STORE", "database")),
		SchedulePrune: env.Bool("SP_JWT_SCHEDULE_PRUNE", false),
		CacheStore:    strings.ToLower(env.String("CACHE_STORE", "memory")),
	}
}

// commaList splits a comma separated setting, dropping blanks.
func commaList(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// listOr returns l, or def when l is empty.
func listOr(l []string, def ...string) []string {
	if len(l) == 0 {
		return def
	}
	return l
}

// String is redacted: it never prints a key, hash key or PEM.
func (c Config) String() string {
	return fmt.Sprintf("spjwt.Config{alg=%s kid=%s issuer=%s store=%s}", c.Algorithm, c.ActiveKID, c.Issuer, c.Store)
}

// GoString keeps %#v redacted too.
func (c Config) GoString() string { return c.String() }

// IsLocalEnv reports whether APP_ENV allows dev-only features.
func IsLocalEnv(appEnv string) bool {
	switch strings.ToLower(appEnv) {
	case "local", "testing", "dev", "development":
		return true
	}
	return false
}

// Validate runs the strict startup checks. Errors name the config key only,
// never a value. have reports whether an extra capability was supplied.
func (c Config) Validate(reg *envelope.Registry, hasResolver, hasOTP bool) error {
	var errs []error
	bad := func(key, why string) { errs = append(errs, fmt.Errorf("sp-jwt: %s %s", key, why)) }

	if c.ActiveKID == "" {
		bad("SP_JWT_ACTIVE_KID", "is required")
	}
	if c.PrivateKeyPath == "" && c.PublicKeyPath == "" && c.PrivateKey == "" && c.PublicKey == "" {
		bad("SP_JWT_PRIVATE_KEY_PATH", "is required (or SP_JWT_PUBLIC_KEY_PATH / SP_JWT_PRIVATE_KEY / SP_JWT_PUBLIC_KEY)")
	}
	if hashKeyLen(c.RefreshHashKey) < 32 {
		bad("SP_JWT_REFRESH_HASH_KEY", "must be at least 32 bytes")
	}
	if _, err := token.ParseReuseMode(c.ReuseDetection); err != nil {
		bad("SP_JWT_REUSE_DETECTION", "must be revoke_session, revoke_user (alias revoke_all) or none")
	}
	if c.IDType != "integer" && c.IDType != "uuid" {
		bad("SP_JWT_ID_TYPE", "must be integer or uuid")
	}
	switch c.RefreshTransport {
	case "cookie", "body", "both":
	default:
		bad("SP_JWT_REFRESH_TRANSPORT", "must be cookie, body or both")
	}
	if c.RefreshCookieSameSite == "none" && c.secureSet && !c.RefreshCookieSecure {
		bad("SP_JWT_REFRESH_COOKIE_SECURE", "must be true when SP_JWT_REFRESH_COOKIE_SAME_SITE is none")
	}
	if c.FFOTPTestMode && !IsLocalEnv(c.AppEnv) {
		bad("SP_JWT_FFOTP_TEST_MODE", "is only allowed when APP_ENV is local, testing, dev or development")
	}
	if c.Store == "memory" && !IsLocalEnv(c.AppEnv) {
		bad("SP_JWT_STORE", "memory is only allowed when APP_ENV is local, testing, dev or development")
	} else if c.Store != "memory" && c.Store != "database" {
		bad("SP_JWT_STORE", "must be database or memory")
	}
	if !reg.Has(c.TokenEndpointsEnvelope) {
		bad("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "names an envelope nobody registered (spjwt.WithEnvelope)")
	}
	if !reg.Has(c.FFOTPResponseEnvelope) {
		bad("SP_JWT_FFOTP_RESPONSE_ENVELOPE", "names an envelope nobody registered (spjwt.WithEnvelope)")
	}
	if c.TokenEndpointsEnabled && !hasResolver {
		bad("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "needs a SubjectResolver (spjwt.WithSubjectResolver)")
	}
	if (c.OTPEnabled || c.FFOTPEnabled) && !hasOTP {
		bad("SP_JWT_OTP_ENABLED", "or SP_JWT_FFOTP_ENABLED needs an OTPSender (spjwt.WithOTPSender)")
	}
	if c.SessionRoutesEnabled && c.SessionRoutesPrefix == "" {
		bad("SP_JWT_SESSION_ROUTES_PREFIX", "must not be empty")
	}
	if c.TOTPEnabled {
		switch {
		case c.TOTPEncryptionKey == "":
			bad("SP_JWT_TOTP_ENCRYPTION_KEY", "is required when SP_JWT_TOTP_ENABLED is true")
		case hashKeyLen(c.TOTPEncryptionKey) != 32:
			// PHP's Encrypter takes the raw 32 bytes or base64: + their base64 (TotpFactorBroker.php:404-418).
			bad("SP_JWT_TOTP_ENCRYPTION_KEY", "must be 32 bytes: raw, or base64: followed by their base64 (php -r \"echo 'base64:'.base64_encode(random_bytes(32));\"); it never falls back to APP_KEY")
		}
	}
	return errors.Join(errs...)
}

// hashKeyLen is the byte length of the key: base64:-prefixed keys are decoded.
func hashKeyLen(key string) int {
	if rest, ok := strings.CutPrefix(key, "base64:"); ok {
		if b, err := base64.StdEncoding.DecodeString(rest); err == nil {
			return len(b)
		}
		return 0
	}
	return len(key)
}

// validateOAuth checks the OAuth server settings; errors name the key only.
func (c Config) validateOAuth() error {
	var errs []error
	bad := func(key, why string) { errs = append(errs, fmt.Errorf("sp-jwt: %s %s", key, why)) }
	if c.OAuthExchangeMaxDepth < 1 || c.OAuthExchangeMaxDepth > 5 {
		bad("SP_JWT_OAUTH_TOKEN_EXCHANGE_MAX_DEPTH", "must be between 1 and 5")
	}
	for key, v := range map[string]int{
		"SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES": c.OAuthAccessTTLMin, "SP_JWT_OAUTH_REFRESH_TOKEN_TTL_DAYS": c.OAuthRefreshTTLDays,
		"SP_JWT_OAUTH_AUTH_CODE_TTL_MINUTES": c.OAuthAuthCodeTTLMin, "SP_JWT_OAUTH_DEVICE_TTL_MINUTES": c.OAuthDeviceTTLMin,
		"SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS": c.OAuthDeviceInterval, "SP_JWT_OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS": c.OAuthDeviceMaxCodes,
	} {
		if v < 1 {
			bad(key, "must be at least 1")
		}
	}
	return errors.Join(errs...)
}
