// Package devices is the device registry of sp-jwt-auth: a device registers
// without a user (guest and pre-login sessions), gets a long-lived credential
// "<uuid>.<64 hex>" stored as an HMAC, exchanges it for device-scoped tokens, and
// later upgrades to a user. Device tokens never pass the user guards.
package devices

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/event"

	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
	"github.com/sopheaksem9999/sp-jwt-go/store"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// ErrUnauthenticated is wrapped by every refusal of a registration, credential
// exchange or upgrade; RefusedError carries the PHP message.
var ErrUnauthenticated = errors.New("sp-jwt: device not authenticated")

// RefusedError is a 401 with PHP's message ("Device credential is invalid.",
// "Device attestation is required.", ...).
type RefusedError struct{ Message string }

func (e *RefusedError) Error() string { return e.Message }

// Is makes errors.Is(err, ErrUnauthenticated) true.
func (e *RefusedError) Is(target error) bool { return target == ErrUnauthenticated }

// InvalidError is a 422: the client sent data the module refuses (an unknown platform,
// an oversized attestation).
type InvalidError struct{ Field, Message string }

func (e *InvalidError) Error() string { return e.Message }

// Device is a registered device without its credential hash.
type Device struct {
	ID            string // row key, what device tokens store as user_id
	PublicID      string // the device_id clients see
	Platform      string
	Name          string
	ClientVersion string
	Metadata      map[string]any
	AttestedAt    *time.Time
	LastSeenAt    *time.Time
	RevokedAt     *time.Time
	CreatedAt     time.Time
}

// Registration is what a client sends to register a device.
type Registration struct {
	Platform      string
	Name          string
	ClientVersion string
	Metadata      map[string]any
	// Attestation is the platform attestation object; nil or empty means none.
	Attestation map[string]any
	// IPAddress and UserAgent are recorded on the device's first session.
	IPAddress, UserAgent string
}

// Meta is the request metadata recorded on a session.
type Meta struct{ IPAddress, UserAgent string }

// Registered is a new device: Credential is shown once and never stored.
type Registered struct {
	Device     Device
	Credential string
	Tokens     *token.TokenPair
}

// String hides the credential.
func (r Registered) String() string { return "devices.Registered{device=" + r.Device.PublicID + "}" }

// GoString keeps %#v redacted too.
func (r Registered) GoString() string { return r.String() }

// Proof is proof that the holder owns a device: only Authenticate (the credential's
// secret verified) and ProofFromToken (a live device access token verified) make
// one. Upgrading a device to a user needs one, so nobody who merely knows a device
// id can attach a user to it and end its guest sessions.
type Proof struct{ device Device }

// Device returns the proven device.
func (p *Proof) Device() Device { return p.device }

// Options configure a Service (SP_JWT_DEVICES_*).
type Options struct {
	Store  store.DeviceStore
	Tokens *token.Service
	Hasher *token.SecretHasher
	// Sessions signs one user out of a device (RevokeForUser).
	Sessions *sessions.Service

	// Verifier is the host's attestation check; nil means none is bound.
	Verifier AttestationVerifier
	// AttestationRequired is SP_JWT_DEVICES_ATTESTATION_REQUIRED; OnAuthenticate asks
	// for it on every credential exchange too (PHP attestation.on_authenticate).
	AttestationRequired, AttestationOnAuthenticate bool
	// AttestationTimeout defaults to AttestationTimeout (5 s).
	AttestationTimeout time.Duration

	Platforms     []string // default web, ios, android, desktop
	DefaultScopes []string // default ["device"]
	// LastSeenInterval throttles last_seen_at writes of the device guard (0 = every request).
	LastSeenInterval time.Duration

	// Clock defaults to date.Now; Dispatch to event.Dispatch.
	Clock    func(ctx context.Context) time.Time
	Dispatch func(ctx context.Context, event any) error
}

// Service is safe for concurrent use.
type Service struct{ o Options }

// New validates the options and builds the service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Tokens == nil || o.Hasher == nil {
		return nil, errors.New("sp-jwt: the device module needs a store, the token service and a secret hasher")
	}
	if len(o.Platforms) == 0 {
		o.Platforms = []string{"web", "ios", "android", "desktop"}
	}
	if len(o.DefaultScopes) == 0 {
		o.DefaultScopes = []string{"device"}
	}
	if o.AttestationTimeout <= 0 {
		o.AttestationTimeout = AttestationTimeout
	}
	if o.Clock == nil {
		o.Clock = date.Now
	}
	if o.Dispatch == nil {
		o.Dispatch = event.Dispatch
	}
	return &Service{o: o}, nil
}

func (s *Service) now(ctx context.Context) time.Time { return s.o.Clock(ctx).UTC() }

func refuse(msg string) error { return &RefusedError{Message: msg} }

func device(r store.DeviceRecord) Device {
	return Device{
		ID: r.ID, PublicID: r.PublicID, Platform: r.Platform, Name: r.Name, ClientVersion: r.ClientVersion,
		Metadata: maps.Clone(r.Metadata), AttestedAt: r.AttestedAt, LastSeenAt: r.LastSeenAt, RevokedAt: r.RevokedAt, CreatedAt: r.CreatedAt,
	}
}

func isDeviceOwner(userType string) bool {
	return userType == token.DeviceUserType || userType == token.DeviceSubjectType
}

func checkAttestationSize(data map[string]any) error {
	if len(data) == 0 {
		return nil
	}
	if raw, err := json.Marshal(data); err != nil || len(raw) > MaxAttestationBytes {
		return &InvalidError{Field: "attestation", Message: "The attestation field must not be greater than 8192 bytes."}
	}
	return nil
}

// attest follows PHP DeviceService::attest and fails closed: it reports whether a real
// verifier accepted. Required without a verifier, without data, a rejection, an error, a
// panic or a verifier that does not answer within the timeout is a refusal.
func (s *Service) attest(ctx context.Context, req AttestationRequest, required bool) (bool, error) {
	if s.o.Verifier == nil {
		if required {
			return false, refuse("Device attestation is required but no verifier is bound.")
		}
		return false, nil
	}
	if len(req.Data) == 0 {
		if required {
			return false, refuse("Device attestation is required.")
		}
		return false, nil
	}
	if !runVerifier(ctx, s.o.Verifier, s.o.AttestationTimeout, req) {
		return false, refuse("Device attestation failed.")
	}
	return true, nil
}

// Register creates a device and its first token pair. The credential is in the result and
// nowhere else: only its HMAC is stored.
func (s *Service) Register(ctx context.Context, r Registration) (*Registered, error) {
	if !slices.Contains(s.o.Platforms, r.Platform) {
		return nil, &InvalidError{Field: "platform", Message: "The selected platform is invalid."}
	}
	if err := checkAttestationSize(r.Attestation); err != nil {
		return nil, err
	}
	reg := r
	attested, err := s.attest(ctx, AttestationRequest{Registration: &reg, Data: r.Attestation}, s.o.AttestationRequired)
	if err != nil {
		return nil, err
	}
	secret, err := token.NewRefreshSecret()
	if err != nil {
		return nil, err
	}
	hashed := s.o.Hasher.Hash(secret)
	now := s.now(ctx)
	rec := store.DeviceRecord{
		Platform: r.Platform, Name: r.Name, ClientVersion: r.ClientVersion, SecretHash: hashed.Hash, HashKeyID: hashed.KeyID,
		Metadata: r.Metadata, LastSeenAt: &now, CreatedAt: now,
	}
	if attested {
		rec.AttestedAt = &now
	}
	for attempt := 0; ; attempt++ {
		rec.PublicID = token.NewUUID()
		if rec.ID, err = s.o.Store.InsertDevice(ctx, rec); !errors.Is(err, store.ErrDuplicate) || attempt >= 2 {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	d := device(rec)
	pair, err := s.IssueTokens(ctx, d, Meta{IPAddress: r.IPAddress, UserAgent: r.UserAgent})
	if err != nil {
		// no device without a session: a credential nobody received must not stay valid
		_, _ = s.o.Store.RevokeDevice(ctx, d.ID, now)
		return nil, err
	}
	if err := s.o.Dispatch(ctx, events.DeviceRegistered{DeviceID: d.PublicID, Platform: d.Platform}); err != nil {
		return nil, err
	}
	return &Registered{Device: d, Credential: d.PublicID + "." + secret, Tokens: pair}, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Authenticate verifies "<public id>.<secret>" in constant time and returns a Proof. An
// unknown, malformed, wrongly-secreted or revoked device is one refusal. It writes
// last_seen_at (and attested_at after a real attestation).
func (s *Service) Authenticate(ctx context.Context, credential string, attestation map[string]any) (*Proof, error) {
	invalid := refuse("Device credential is invalid.")
	id, secret, ok := cutCredential(credential)
	if !ok {
		s.o.Hasher.DummyVerify()
		return nil, invalid
	}
	rec, err := s.o.Store.FindDeviceByPublicID(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		s.o.Hasher.DummyVerify()
		return nil, invalid
	}
	if !s.o.Hasher.Verify(secret, rec.SecretHash, rec.HashKeyID) || rec.RevokedAt != nil {
		return nil, invalid
	}
	if err := checkAttestationSize(attestation); err != nil {
		return nil, err
	}
	d := device(*rec)
	attested, err := s.attest(ctx, AttestationRequest{Device: &d, Data: attestation}, s.o.AttestationRequired && s.o.AttestationOnAuthenticate)
	if err != nil {
		return nil, err
	}
	now := s.now(ctx)
	if err := s.o.Store.TouchDevice(ctx, rec.ID, now, attested); err != nil {
		return nil, err
	}
	d.LastSeenAt = &now
	if attested {
		d.AttestedAt = &now
	}
	return &Proof{device: d}, nil
}

func cutCredential(c string) (id, secret string, ok bool) {
	for i := 0; i < len(c); i++ {
		if c[i] == '.' {
			id, secret = c[:i], c[i+1:]
			return id, secret, token.IsUUID(id) && isHex64(secret)
		}
	}
	return "", "", false
}

// IssueTokens issues a fresh device token pair (a new session) for a device.
func (s *Service) IssueTokens(ctx context.Context, d Device, m Meta) (*token.TokenPair, error) {
	return s.o.Tokens.Issue(ctx, token.IssueRequest{
		UserType: token.DeviceUserType, UserID: d.ID, Scopes: slices.Clone(s.o.DefaultScopes),
		SubjectType: token.DeviceSubjectType, SubjectID: d.PublicID,
		DeviceID: d.PublicID, DeviceName: d.Name, IPAddress: m.IPAddress, UserAgent: m.UserAgent,
	})
}

// ProofFromToken returns the Proof of a verified device access token: the token must be a
// device's (stored user type), and the device must exist and not be revoked.
func (s *Service) ProofFromToken(ctx context.Context, v *token.Validated) (*Proof, error) {
	invalid := refuse("Device credential is invalid.")
	if v == nil || !isDeviceOwner(v.Record.UserType) {
		return nil, invalid
	}
	rec, err := s.o.Store.FindDeviceByID(ctx, v.Record.UserID)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.RevokedAt != nil {
		return nil, invalid
	}
	return &Proof{device: device(*rec)}, nil
}

// NoteSeen writes last_seen_at when the configured interval has passed; a failed write is
// ignored (it must never fail a request).
func (s *Service) NoteSeen(ctx context.Context, d Device) {
	now := s.now(ctx)
	if token.LastUsedDue(d.LastSeenAt, s.o.LastSeenInterval, now) {
		_ = s.o.Store.TouchDevice(ctx, d.ID, now, false)
	}
}

// UpgradeOptions tune UpgradeToUser.
type UpgradeOptions struct {
	Scopes []string
	Claims map[string]any
	Meta
	// KeepGuestSessions leaves the device's own tokens alive (PHP endGuestSessions=false).
	KeepGuestSessions bool
}

// UpgradeToUser links the user to the device and issues the user's tokens with the device
// attached; unless KeepGuestSessions, the device's own (guest) tokens end, and no other
// session is touched. Moving guest data (a cart, say) is the host's job, in a
// DeviceUpgradedToUser listener. A revoked device is refused.
func (s *Service) UpgradeToUser(ctx context.Context, p *Proof, userType, userID string, o UpgradeOptions) (*token.TokenPair, error) {
	if p == nil {
		return nil, refuse("Device credential is invalid.")
	}
	if userType == "" || userID == "" {
		return nil, errors.New("sp-jwt: upgrading a device needs a user type and id")
	}
	d := p.device
	var pair *token.TokenPair
	err := s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		pair = nil
		now := s.now(ctx)
		// the row lock serializes this with a revoke of the same device
		live, err := s.o.Store.HoldDevice(ctx, d.ID, now)
		if err != nil {
			return err
		}
		if !live {
			return refuse("Device is revoked.")
		}
		if !o.KeepGuestSessions {
			if err := s.o.Tokens.RevokeAllForSubject(ctx, token.DeviceUserType, d.ID, ""); err != nil {
				return err
			}
		}
		if err := s.o.Store.LinkDeviceUser(ctx, d.ID, userType, userID, now); err != nil {
			return err
		}
		pair, err = s.o.Tokens.Issue(ctx, token.IssueRequest{
			UserType: userType, UserID: userID, Scopes: slices.Clone(o.Scopes), Claims: o.Claims,
			DeviceID: d.PublicID, DeviceName: d.Name, IPAddress: o.IPAddress, UserAgent: o.UserAgent,
		})
		if err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.DeviceUpgradedToUser{DeviceID: d.PublicID, UserType: userType, UserID: userID, SessionID: pair.SessionID})
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// Revoke revokes the device, its own tokens and every user's tokens issued on it. It
// reports false for an unknown or already revoked device.
func (s *Service) Revoke(ctx context.Context, publicID string) (bool, error) {
	rec, err := s.o.Store.FindDeviceByPublicID(ctx, publicID)
	if err != nil || rec == nil || rec.RevokedAt != nil {
		return false, err
	}
	// Refresh tokens carry no device column, so go through the sessions started on the device.
	// A plain read, before the transaction: the revoking transaction must open with a write.
	sessionIDs, err := s.o.Store.AppSessions(ctx, publicID)
	if err != nil {
		return false, err
	}
	var won bool
	err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
		won = false
		now := s.now(ctx)
		ok, err := s.o.Store.RevokeDevice(ctx, rec.ID, now)
		if err != nil || !ok {
			return err
		}
		won = true
		if err := s.o.Tokens.RevokeAllForSubject(ctx, token.DeviceUserType, rec.ID, ""); err != nil {
			return err
		}
		if err := s.revokeSessions(ctx, sessionIDs, now); err != nil {
			return err
		}
		if err := s.o.Store.RevokeDeviceUsers(ctx, rec.ID, now); err != nil {
			return err
		}
		return s.o.Dispatch(ctx, events.DeviceRevoked{DeviceID: publicID})
	})
	if err != nil || !won {
		return false, err
	}
	// A user who signed in on the device after the sessions were listed: no upgrade can
	// start now (the device is revoked), so a few sweeps end every session there is.
	for range 3 {
		more, err := s.o.Store.AppSessions(ctx, publicID)
		if err != nil {
			return true, err
		}
		var swept int
		err = s.o.Store.Atomically(ctx, func(ctx context.Context) error {
			swept = 0
			ids, err := s.o.Store.RevokeSessionIDs(ctx, more, s.now(ctx))
			if err != nil {
				return err
			}
			swept = len(ids)
			for _, id := range ids {
				if err := s.o.Dispatch(ctx, events.SessionRevoked{SessionID: id}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || swept == 0 {
			return true, err
		}
	}
	return true, nil
}

func (s *Service) revokeSessions(ctx context.Context, ids []string, at time.Time) error {
	revoked, err := s.o.Store.RevokeSessionIDs(ctx, ids, at)
	if err != nil {
		return err
	}
	for _, id := range revoked {
		if err := s.o.Dispatch(ctx, events.SessionRevoked{SessionID: id}); err != nil {
			return err
		}
	}
	return nil
}

// RevokeForUser signs one user out of a device: the link and the user's sessions started on
// it end; the device itself and everyone else stay. It reports false for an unknown device or
// when there was nothing left to revoke.
func (s *Service) RevokeForUser(ctx context.Context, userType, userID, publicID string) (bool, error) {
	if s.o.Sessions == nil {
		return false, errors.New("sp-jwt: the device module has no session service")
	}
	rec, err := s.o.Store.FindDeviceByPublicID(ctx, publicID)
	if err != nil || rec == nil {
		return false, err
	}
	_, signedOut, err := s.o.Sessions.RevokeDeviceSessions(ctx, sessions.Subject{UserType: userType, UserID: userID}, publicID)
	if err != nil {
		return false, err
	}
	linked, err := s.o.Store.RevokeDeviceUser(ctx, rec.ID, userType, userID, s.now(ctx))
	if err != nil {
		return false, err
	}
	if !signedOut && !linked {
		return false, nil
	}
	return true, s.o.Dispatch(ctx, events.DeviceRevoked{DeviceID: publicID, UserType: userType, UserID: userID})
}

// DevicesForUser lists the live devices linked to the user, most recently seen first (at most 500).
func (s *Service) DevicesForUser(ctx context.Context, userType, userID string) ([]Device, error) {
	rows, err := s.o.Store.DevicesForUser(ctx, userType, userID, 500)
	if err != nil {
		return nil, err
	}
	out := make([]Device, len(rows))
	for i, r := range rows {
		out[i] = device(r)
	}
	return out, nil
}

// Prune removes the devices inactive for inactiveDays (default 1 at least) with their own
// tokens, chunk devices at a time, and reports how many it removed (dryRun: would remove).
func (s *Service) Prune(ctx context.Context, inactiveDays, chunk int, dryRun bool) (int, error) {
	return Prune(ctx, s.o.Store, s.now(ctx), inactiveDays, chunk, dryRun)
}

// Prune is PHP's sp-jwt-auth:prune-devices: devices last seen, or (never seen) created, or
// (revoked) revoked, more than inactiveDays ago go, with their own tokens and links.
func Prune(ctx context.Context, st store.DeviceStore, now time.Time, inactiveDays, chunk int, dryRun bool) (int, error) {
	cutoff := now.UTC().AddDate(0, 0, -max(1, inactiveDays))
	chunk = max(1, chunk)
	if dryRun {
		return st.StaleDevices(ctx, cutoff)
	}
	total := 0
	for {
		n, err := st.PruneDevices(ctx, cutoff, chunk)
		total += n
		if err != nil || n < chunk {
			return total, err
		}
	}
}
