// Package events holds the events sp-jwt-go dispatches. They carry identifiers
// only: never a token, a secret, a hash or a key. Listen with event.Listen.
package events

// TokenIssued is dispatched once per issued pair (also when a rotation issues one).
type TokenIssued struct {
	UserType       string
	UserID         string
	AccessTokenID  string
	RefreshTokenID string
	SessionID      string
}

// TokenRefreshed is dispatched when a refresh token is exchanged for a new pair.
type TokenRefreshed struct {
	UserType               string
	UserID                 string
	PreviousRefreshTokenID string
	RefreshTokenID         string
	AccessTokenID          string
	SessionID              string
}

// TokenRevoked is dispatched when one access token (and its refresh tokens) is revoked.
type TokenRevoked struct {
	AccessTokenID string
}

// RefreshTokenReuseDetected is dispatched when a revoked refresh token is
// presented with its correct secret (a stolen or replayed token). A replay with a
// wrong secret dispatches nothing.
type RefreshTokenReuseDetected struct {
	RefreshTokenID string
	SessionID      string
	UserType       string
	UserID         string
}

// AllUserTokensRevoked is dispatched when every session of a subject is revoked.
type AllUserTokensRevoked struct {
	UserType string
	UserID   string
}

// SessionRevoked is dispatched when a session is revoked.
type SessionRevoked struct {
	SessionID string
}

// NewDeviceLogin is dispatched on a login (never a refresh) from a device, or
// without a device id from an IP address and user agent, that none of the
// subject's earlier sessions used. It is not dispatched for a subject's first
// ever sign-in. It is off unless SP_JWT_NEW_DEVICE_EVENT=true.
type NewDeviceLogin struct {
	UserType      string
	UserID        string
	AccessTokenID string
	SessionID     string
	DeviceID      string
	DeviceName    string
	IPAddress     string
	UserAgent     string
}

// MfaChallengeCreated is dispatched when a challenge is created.
type MfaChallengeCreated struct {
	ChallengeID string
	UserType    string
	UserID      string
}

// MfaChallengeCompleted is dispatched when a challenge is answered.
type MfaChallengeCompleted struct {
	ChallengeID string
	UserType    string
	UserID      string
}

// OtpCodeCreated, OtpCodeResent, OtpCodeVerified, OtpCodeFailed, OtpCodeLocked
// and OtpCodeExpired track an MFA one-time code. They never carry the code.
type (
	OtpCodeCreated  struct{ OTPID, ChallengeID string }
	OtpCodeResent   struct{ OTPID, ChallengeID string }
	OtpCodeVerified struct{ OTPID, ChallengeID string }
	OtpCodeFailed   struct{ OTPID, ChallengeID string }
	OtpCodeLocked   struct{ OTPID, ChallengeID string }
	OtpCodeExpired  struct{ OTPID string }
)

// TotpFactorEvent carries the ids of an authenticator factor event.
type TotpFactorEvent struct {
	FactorID string
	UserType string
	UserID   string
}

// The authenticator-app events, each carrying TotpFactorEvent.
type (
	TotpEnrolled         struct{ TotpFactorEvent }
	TotpConfirmed        struct{ TotpFactorEvent }
	TotpDisabled         struct{ TotpFactorEvent }
	TotpCodeFailed       struct{ TotpFactorEvent }
	TotpLocked           struct{ TotpFactorEvent }
	TotpRecoveryCodeUsed struct{ TotpFactorEvent }
)

// First-factor OTP events (PHP FirstFactorOtpVerified, ...Failed, ...Locked,
// ...Expired). They carry the code id only, never the code, a hash or the destination.
type (
	FirstFactorOtpVerified struct{ OTPID string }
	FirstFactorOtpFailed   struct{ OTPID string }
	FirstFactorOtpLocked   struct{ OTPID string }
	FirstFactorOtpExpired  struct{ OTPID string }
)

// OtpDeliveryResult is the outcome a result-aware sender reported (PHP OtpDeliveryResult).
// FailureReason of a sender that raised is the error's Go type, never its text: messages
// routinely carry gateway URLs and credentials, and these events are meant to be logged.
type OtpDeliveryResult struct {
	Successful        bool
	ProviderReference string
	FailureReason     string
}

// OtpCodeSent is dispatched after a first-factor code was delivered (PHP OtpCodeSent).
// Delivery is nil for a plain sender, whose outcome is unknowable. It carries ids, the
// channel and the provider's result only: never the code or the destination. It is not
// dispatched in test mode, where nothing is delivered.
type OtpCodeSent struct {
	OTPID, ChallengeID, Channel string
	Delivery                    *OtpDeliveryResult
}

// OtpDeliveryFailed is dispatched when delivery was reported unsuccessful or the sender
// raised (PHP OtpDeliveryFailed); the challenge was rolled back. Same payload rules as OtpCodeSent.
type OtpDeliveryFailed struct {
	OTPID, ChallengeID, Channel string
	Result                      OtpDeliveryResult
}

// Account security events (PHP EmailVerificationTokenCreated, EmailVerificationSent,
// EmailVerified, PasswordResetTokenCreated, PasswordResetSent, PasswordResetTokenConsumed).
// They carry ids only: never the token, its secret, a hash or the e-mail address.
type (
	EmailVerificationTokenCreated struct{ TokenID, UserType, UserID string }
	EmailVerificationSent         struct{ TokenID, UserType, UserID string }
	EmailVerified                 struct{ TokenID, UserType, UserID string }
	PasswordResetTokenCreated     struct{ TokenID, UserType, UserID string }
	PasswordResetSent             struct{ TokenID, UserType, UserID string }
	PasswordResetTokenConsumed    struct{ TokenID, UserType, UserID string }
)

// API key events (PHP ApiKeyCreated, ApiKeyUsed, ApiKeyRevoked, ApiKeyRotated). They
// carry ids only: never the key, its secret or its hash.
type (
	ApiKeyCreated struct{ KeyID, OwnerType, OwnerID string }
	ApiKeyUsed    struct{ KeyID, OwnerType, OwnerID string }
	ApiKeyRevoked struct{ KeyID string }
	ApiKeyRotated struct{ OldKeyID, NewKeyID string }
)

// Device events (PHP DeviceRegistered, DeviceRevoked, DeviceUpgradedToUser). DeviceID is the
// public device id; they carry no credential, hash or attestation data. A DeviceRevoked
// without UserType/UserID revoked the whole device; with them it signed one user out of it.
type (
	DeviceRegistered     struct{ DeviceID, Platform string }
	DeviceRevoked        struct{ DeviceID, UserType, UserID string }
	DeviceUpgradedToUser struct{ DeviceID, UserType, UserID, SessionID string }
)

// OAuth server events (PHP OAuthTokenIssued, OAuthTokenRevoked, OAuthTokenExchanged,
// OAuthClientCreated, ...). They carry ids only: never a token, a secret, a code or a hash.
type (
	OAuthTokenIssued           struct{ ClientID, AccessTokenID, GrantType string }
	OAuthTokenRevoked          struct{ ClientID, Kind string } // Kind is access_token or refresh_token
	OAuthTokenExchanged        struct{ ClientID, AccessTokenID, SubjectTokenID string }
	OAuthRefreshReuseDetected  struct{ ClientID, RefreshTokenID string }
	OAuthClientCreated         struct{ ClientID string }
	OAuthClientRevoked         struct{ ClientID string }
	OAuthClientSecretRotated   struct{ ClientID string }
	OAuthAuthorizationApproved struct{ ClientID, UserType, UserID, CodeID string }
	OAuthAuthorizationDenied   struct{ ClientID string }
	OAuthDeviceCodeApproved    struct{ DeviceCodeID, ClientID, UserType, UserID string }
	OAuthDeviceCodeDenied      struct{ DeviceCodeID, ClientID string }
	OAuthConsentRevoked        struct{ ClientID, UserType, UserID string }
)

// ExternalIdentityResolved is dispatched after an external (social/SSO) identity was stored or
// refreshed. It carries identifiers only: never a provider token or profile data.
type ExternalIdentityResolved struct {
	RecordID       string
	Provider       string
	ProviderUserID string
	UserType       string // "" when the identity is not linked
	UserID         string
}
