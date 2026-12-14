package devices_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/schema"

	spjwt "github.com/sopheaksem9999/sp-jwt-go"
	"github.com/sopheaksem9999/sp-jwt-go/events"
	"github.com/sopheaksem9999/sp-jwt-go/internal/testapp"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

const (
	userType = `App\Models\User`
	hashKey  = "0123456789abcdef0123456789abcdef" // testapp.Env's SP_JWT_REFRESH_HASH_KEY
)

var (
	t0         = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	credential = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{64}$`)
)

var kinds = []string{"memory", "sqlite", "postgres", "mysql"}

// forEach runs fn on the in-process store and every database engine that is configured.
func forEach(t *testing.T, fn func(t *testing.T, kind string)) {
	for _, k := range kinds {
		t.Run(k, func(t *testing.T) {
			if k != "memory" {
				testapp.RequireKind(t, testapp.Kind(k))
			}
			fn(t, k)
		})
	}
}

func newApp(t testing.TB, kind string, env map[string]string, opts ...spjwt.Option) *testapp.DBApp {
	t.Helper()
	all := map[string]string{"SP_JWT_DEVICES_ENABLED": "true"}
	for k, v := range env {
		all[k] = v
	}
	if kind == "memory" {
		all["SP_JWT_STORE"] = "memory"
		return testapp.NewDB(t, testapp.SQLite, all, opts...)
	}
	return testapp.NewDB(t, testapp.Kind(kind), all, opts...)
}

func register(t testing.TB, a *testapp.DBApp, name string) *devices.Registered {
	t.Helper()
	r, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Name: name, ClientVersion: "1.0", IPAddress: "10.0.0.1", UserAgent: "App/1"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func secretOf(cred string) string { return cred[strings.IndexByte(cred, '.')+1:] }

func hmacHex(secret string) string {
	m := hmac.New(sha256.New, []byte(hashKey))
	m.Write([]byte(secret))
	return hex.EncodeToString(m.Sum(nil))
}

func alive(t testing.TB, a *testapp.DBApp, p *token.TokenPair) bool {
	t.Helper()
	_, err := a.Service(t).ValidateAccess(a.Context(), p.AccessToken)
	if err != nil && !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatal(err)
	}
	return err == nil
}

func refreshAlive(t testing.TB, a *testapp.DBApp, p *token.TokenPair) bool {
	t.Helper()
	_, err := a.Service(t).Rotate(a.Context(), p.RefreshToken)
	if err != nil && !errors.Is(err, token.ErrUnauthenticated) {
		t.Fatal(err)
	}
	return err == nil
}

func userLogin(t testing.TB, a *testapp.DBApp, user string, d devices.Device) *token.TokenPair {
	t.Helper()
	p, err := a.Service(t).Issue(a.Context(), token.IssueRequest{
		UserType: userType, UserID: user, Scopes: []string{"a"}, DeviceID: d.PublicID, DeviceName: d.Name,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type accessRow struct {
	UserType    string  `db:"user_type"`
	UserID      string  `db:"user_id"`
	DeviceID    *string `db:"device_id"`
	SubjectType *string `db:"subject_type"`
	SubjectID   *string `db:"subject_id"`
	Scopes      string  `db:"scopes"`
	IPAddress   *string `db:"ip_address"`
	UserAgent   *string `db:"user_agent"`
}

type deviceRow struct {
	PublicID   string     `db:"public_id"`
	Platform   string     `db:"platform"`
	Name       *string    `db:"name"`
	SecretHash string     `db:"secret_hash"`
	HashKeyID  *string    `db:"hash_key_id"`
	AttestedAt *time.Time `db:"attested_at"`
	LastSeenAt *time.Time `db:"last_seen_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
}

func rowOf(t testing.TB, a *testapp.DBApp, publicID string) deviceRow {
	t.Helper()
	rows, err := db.Table("sp_jwt_devices").WhereEq("public_id", publicID).Get[deviceRow](a.Context())
	if err != nil || len(rows) != 1 {
		t.Fatalf("device row: %v (%d rows)", err, len(rows))
	}
	return rows[0]
}

func TestRegisterReturnsTheCredentialOnceAndStoresOnlyItsHMAC(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		r := register(t, a, "iPhone")
		if !credential.MatchString(r.Credential) {
			t.Fatalf("credential shape: %q", r.Credential)
		}
		if got := r.Credential[:strings.IndexByte(r.Credential, '.')]; got != r.Device.PublicID || !token.IsUUID(got) {
			t.Fatalf("credential prefix %q is not the device_id %q", got, r.Device.PublicID)
		}
		if strings.Contains(r.String()+fmt.Sprintf("%#v %+v", r, r), secretOf(r.Credential)) {
			t.Fatal("the credential leaks through String/GoString")
		}
		if r.Device.Platform != "ios" || r.Device.Name != "iPhone" || r.Device.ClientVersion != "1.0" || r.Device.LastSeenAt == nil || r.Device.AttestedAt != nil {
			t.Fatalf("device: %+v", r.Device)
		}
		if kind == "memory" {
			return
		}
		row := rowOf(t, a, r.Device.PublicID)
		secret := secretOf(r.Credential)
		if row.SecretHash == secret || row.SecretHash != hmacHex(secret) || row.HashKeyID == nil || *row.HashKeyID != "default" {
			t.Fatalf("stored hash %q (key %v) is not HMAC-SHA256(secret)", row.SecretHash, row.HashKeyID)
		}
	})
}

func TestRegisterIssuesDeviceTokensWithThePHPStoredIdentity(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		r := register(t, a, "iPhone")
		v, err := a.Service(t).ValidateAccess(a.Context(), r.Tokens.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if v.Record.UserType != token.DeviceUserType || v.Record.UserID != r.Device.ID || v.Record.DeviceID != r.Device.PublicID || v.Record.DeviceName != "iPhone" {
			t.Fatalf("row: %+v", v.Record)
		}
		if v.Record.IPAddress != "10.0.0.1" || v.Record.UserAgent != "App/1" {
			t.Fatalf("request meta not recorded: %+v", v.Record)
		}
		if len(v.Claims.Scopes) != 1 || v.Claims.Scopes[0] != "device" || v.Claims.Subject != r.Device.ID {
			t.Fatalf("claims: %+v", v.Claims)
		}
		if v.Claims.SubjectRef == nil || v.Claims.SubjectRef.Type != "device" || v.Claims.SubjectRef.ID != r.Device.PublicID {
			t.Fatalf("subject claim: %+v", v.Claims.SubjectRef)
		}
		if v.Record.SubjectType != "device" || v.Record.SubjectID != r.Device.PublicID {
			t.Fatalf("subject columns: %+v", v.Record)
		}
		if !token.IsDeviceToken(v) {
			t.Fatal("not recognised as a device token")
		}
		a.Events.AssertDispatchedTimes[events.DeviceRegistered](1)
	})
}

func TestRegisterRefusesAnUnknownPlatformAndStoresNothing(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		_, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "toaster"})
		var inv *devices.InvalidError
		if !errors.As(err, &inv) || inv.Field != "platform" {
			t.Fatalf("err = %v", err)
		}
		for _, ok := range []string{"web", "ios", "android", "desktop"} {
			if _, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: ok}); err != nil {
				t.Fatalf("%s: %v", ok, err)
			}
		}
		a.Events.AssertDispatchedTimes[events.DeviceRegistered](4)
	})
}

func TestRegisterRefusesAnOversizedAttestation(t *testing.T) {
	a := newApp(t, "memory", nil, spjwt.WithDevices(spjwt.WithAttestation(accepts())))
	big := map[string]any{"blob": strings.Repeat("x", devices.MaxAttestationBytes)}
	_, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Attestation: big})
	var inv *devices.InvalidError
	if !errors.As(err, &inv) || inv.Field != "attestation" {
		t.Fatalf("err = %v", err)
	}
	small := map[string]any{"token": "good", "blob": strings.Repeat("x", 100)}
	if _, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Attestation: small}); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticateGivesAProofAndEveryFailureIsTheSameRefusal(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		revoked := register(t, a, "Old")
		if ok, err := svc.Revoke(a.Context(), revoked.Device.PublicID); err != nil || !ok {
			t.Fatalf("revoke: %v %v", ok, err)
		}

		p, err := svc.Authenticate(a.Context(), r.Credential, nil)
		if err != nil || p.Device().PublicID != r.Device.PublicID {
			t.Fatalf("good credential: %v %+v", err, p)
		}
		bad := []string{
			r.Device.PublicID + "." + strings.Repeat("0", 64),                // wrong secret
			"00000000-0000-4000-8000-000000000000." + secretOf(r.Credential), // unknown device
			"nonsense", "", ".", r.Device.PublicID, r.Device.PublicID + ".", // malformed
			strings.ToUpper(r.Device.PublicID) + "." + secretOf(r.Credential), // not canonical
			r.Credential + "0", r.Credential[:len(r.Credential)-1], // secret length
			revoked.Credential, // revoked device
		}
		for _, c := range bad {
			_, err := svc.Authenticate(a.Context(), c, nil)
			var ref *devices.RefusedError
			if !errors.Is(err, devices.ErrUnauthenticated) || !errors.As(err, &ref) || ref.Message != "Device credential is invalid." {
				t.Errorf("credential %.20q: err = %v", c, err)
			}
		}
	})
}

func TestAuthenticateTouchesLastSeenAndAttestedOnlyWhenAttested(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		if kind == "memory" {
			t.Skip("raw row check")
		}
		a := newApp(t, kind, nil)
		a.TravelTo(t0)
		r := register(t, a, "iPhone")
		a.TravelTo(t0.Add(time.Hour))
		if _, err := a.Devices(t).Authenticate(a.Context(), r.Credential, nil); err != nil {
			t.Fatal(err)
		}
		row := rowOf(t, a, r.Device.PublicID)
		if row.LastSeenAt == nil || !row.LastSeenAt.UTC().Equal(t0.Add(time.Hour)) || row.AttestedAt != nil {
			t.Fatalf("row: %+v", row)
		}
	})
}

func TestIssueTokensStartsAFreshDeviceSession(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		r := register(t, a, "iPhone")
		p, err := a.Devices(t).IssueTokens(a.Context(), r.Device, devices.Meta{IPAddress: "10.0.0.2", UserAgent: "App/2"})
		if err != nil {
			t.Fatal(err)
		}
		if p.SessionID == r.Tokens.SessionID || !alive(t, a, p) || !alive(t, a, r.Tokens) {
			t.Fatal("a second device session must be independent of the first")
		}
		v, _ := a.Service(t).ValidateAccess(a.Context(), p.AccessToken)
		if v.Record.UserType != token.DeviceUserType || v.Record.DeviceID != r.Device.PublicID || v.Record.IPAddress != "10.0.0.2" {
			t.Fatalf("row %+v", v.Record)
		}
	})
}

func TestRotationKeepsTheDeviceIdentity(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		r := register(t, a, "iPhone")
		next, err := a.Service(t).Rotate(a.Context(), r.Tokens.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		v, err := a.Service(t).ValidateAccess(a.Context(), next.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if v.Record.UserType != token.DeviceUserType || v.Record.DeviceID != r.Device.PublicID || v.Claims.SubjectRef == nil || v.Claims.SubjectRef.Type != "device" || !token.IsDeviceToken(v) {
			t.Fatalf("rotated token lost the device identity: %+v %+v", v.Record, v.Claims)
		}
	})
}

func TestProofFromTokenNeedsALiveDeviceToken(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		user := userLogin(t, a, "42", r.Device)

		dv, _ := a.Service(t).ValidateAccess(a.Context(), r.Tokens.AccessToken)
		p, err := svc.ProofFromToken(a.Context(), dv)
		if err != nil || p.Device().PublicID != r.Device.PublicID {
			t.Fatalf("device token: %v %+v", err, p)
		}
		uv, _ := a.Service(t).ValidateAccess(a.Context(), user.AccessToken)
		if _, err := svc.ProofFromToken(a.Context(), uv); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("a user token is no proof of a device: %v", err)
		}
		if _, err := svc.ProofFromToken(a.Context(), nil); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("nil: %v", err)
		}
		if _, err := svc.Revoke(a.Context(), r.Device.PublicID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ProofFromToken(a.Context(), dv); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("a revoked device must not prove itself even with a stale validation: %v", err)
		}
	})
}

// --- attestation ------------------------------------------------------------------------

func accepts() devices.AttestationVerifier {
	return devices.VerifierFunc(func(_ context.Context, req devices.AttestationRequest) (bool, error) {
		return req.Data["token"] == "good", nil
	})
}

func refusal(t testing.TB, err error) string {
	t.Helper()
	var ref *devices.RefusedError
	if !errors.As(err, &ref) || !errors.Is(err, devices.ErrUnauthenticated) {
		t.Fatalf("want a refusal, got %v", err)
	}
	return ref.Message
}

func TestOptionalAttestationWithoutAVerifierRegistersUnattested(t *testing.T) {
	a := newApp(t, "memory", nil)
	r, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "x"}})
	if err != nil || r.Device.AttestedAt != nil {
		t.Fatalf("%v %+v", err, r.Device)
	}
}

func TestRequiredAttestationFailsClosedWithoutAVerifier(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, map[string]string{"SP_JWT_DEVICES_ATTESTATION_REQUIRED": "true"})
		_, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "good"}})
		if m := refusal(t, err); m != "Device attestation is required but no verifier is bound." {
			t.Fatalf("message %q", m)
		}
		a.Events.AssertNotDispatched[events.DeviceRegistered]()
		// nothing was stored: a fresh registration count stays zero
	})
}

func TestAttestationWithAVerifier(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil, spjwt.WithDevices(spjwt.WithAttestation(accepts())))
		svc := a.Devices(t)
		ok, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "good"}})
		if err != nil || ok.Device.AttestedAt == nil {
			t.Fatalf("accepted: %v %+v", err, ok)
		}
		// optional and absent: allowed, unattested
		none, err := svc.Register(a.Context(), devices.Registration{Platform: "ios"})
		if err != nil || none.Device.AttestedAt != nil {
			t.Fatalf("absent: %v %+v", err, none)
		}
		empty, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{}})
		if err != nil || empty.Device.AttestedAt != nil {
			t.Fatalf("empty: %v %+v", err, empty)
		}
		// present and rejected: refused even though optional
		_, err = svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "bad"}})
		if m := refusal(t, err); m != "Device attestation failed." {
			t.Fatalf("message %q", m)
		}
	})
}

func TestRequiredAttestationRefusesMissingAndRejectedData(t *testing.T) {
	a := newApp(t, "memory", map[string]string{"SP_JWT_DEVICES_ATTESTATION_REQUIRED": "true"}, spjwt.WithDevices(spjwt.WithAttestation(accepts())))
	svc := a.Devices(t)
	for _, att := range []map[string]any{nil, {}} {
		_, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: att})
		if m := refusal(t, err); m != "Device attestation is required." {
			t.Fatalf("message %q", m)
		}
	}
	if _, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "bad"}}); refusal(t, err) != "Device attestation failed." {
		t.Fatal("rejected data must fail")
	}
	if r, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "good"}}); err != nil || r.Device.AttestedAt == nil {
		t.Fatalf("%v", err)
	}
}

func TestAVerifierThatErrorsOrPanicsFailsTheAttestation(t *testing.T) {
	for name, v := range map[string]devices.AttestationVerifier{
		"error": devices.VerifierFunc(func(context.Context, devices.AttestationRequest) (bool, error) {
			return true, errors.New("gateway down")
		}),
		"panic": devices.VerifierFunc(func(context.Context, devices.AttestationRequest) (bool, error) { panic("nil map") }),
	} {
		a := newApp(t, "memory", nil, spjwt.WithDevices(spjwt.WithAttestation(v)))
		_, err := a.Devices(t).Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "good"}})
		if m := refusal(t, err); m != "Device attestation failed." {
			t.Fatalf("%s: message %q", name, m)
		}
	}
}

func TestTheServiceRunsTheVerifierUnderAFiveSecondDeadlineAndOnTheRightSubject(t *testing.T) {
	var mu sync.Mutex
	var seen []devices.AttestationRequest
	var left time.Duration
	v := devices.VerifierFunc(func(ctx context.Context, req devices.AttestationRequest) (bool, error) {
		d, ok := ctx.Deadline()
		mu.Lock()
		defer mu.Unlock()
		if ok {
			left = time.Until(d)
		}
		seen = append(seen, req)
		return true, nil
	})
	a := newApp(t, "memory", map[string]string{"SP_JWT_DEVICES_ATTESTATION_ON_AUTHENTICATE": "true", "SP_JWT_DEVICES_ATTESTATION_REQUIRED": "true"}, spjwt.WithDevices(spjwt.WithAttestation(v)))
	svc := a.Devices(t)
	r, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if left < 4*time.Second || left > 5*time.Second {
		t.Fatalf("verifier deadline in %s", left)
	}
	if len(seen) != 1 || seen[0].Registration == nil || seen[0].Registration.Platform != "ios" || seen[0].Device != nil || seen[0].Data["k"] != "v" {
		t.Fatalf("registration subject: %+v", seen)
	}
	if _, err := svc.Authenticate(a.Context(), r.Credential, map[string]any{"k": "w"}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[1].Device == nil || seen[1].Device.PublicID != r.Device.PublicID || seen[1].Registration != nil {
		t.Fatalf("device subject: %+v", seen)
	}
	// on_authenticate + required: the exchange without attestation data is refused
	if _, err := svc.Authenticate(a.Context(), r.Credential, nil); refusal(t, err) != "Device attestation is required." {
		t.Fatal("exchange without attestation must be refused")
	}
}

func TestAttestationOnExchangeIsNotAskedForUnlessConfigured(t *testing.T) {
	a := newApp(t, "memory", map[string]string{"SP_JWT_DEVICES_ATTESTATION_REQUIRED": "true"}, spjwt.WithDevices(spjwt.WithAttestation(accepts())))
	svc := a.Devices(t)
	r, err := svc.Register(a.Context(), devices.Registration{Platform: "ios", Attestation: map[string]any{"token": "good"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(a.Context(), r.Credential, nil); err != nil {
		t.Fatalf("required applies to registration only (PHP on_authenticate is off): %v", err)
	}
}

// --- revoke, upgrade, users -----------------------------------------------------------------

func TestRevokeKillsTheDeviceItsTokensAndEveryUsersTokensOnIt(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		other := register(t, a, "Pixel")
		onDevice := userLogin(t, a, "42", r.Device)
		onDevice2 := userLogin(t, a, "43", r.Device)
		elsewhere := userLogin(t, a, "42", other.Device)
		bystander := userLogin(t, a, "44", devices.Device{PublicID: "no-device"})
		if _, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, "42", devices.UpgradeOptions{KeepGuestSessions: true}); err != nil {
			t.Fatal(err)
		}

		ok, err := svc.Revoke(a.Context(), r.Device.PublicID)
		if err != nil || !ok {
			t.Fatalf("revoke: %v %v", ok, err)
		}
		for name, p := range map[string]*token.TokenPair{"device": r.Tokens, "user 42 on it": onDevice, "user 43 on it": onDevice2} {
			if alive(t, a, p) || refreshAlive(t, a, p) {
				t.Errorf("%s still has a live token", name)
			}
		}
		for name, p := range map[string]*token.TokenPair{"other device": other.Tokens, "same user elsewhere": elsewhere, "bystander": bystander} {
			if !alive(t, a, p) {
				t.Errorf("%s was revoked", name)
			}
		}
		a.Events.AssertDispatchedTimes[events.DeviceRevoked](1)
		// the device cannot exchange its credential any more, a second revoke is a no-op
		if _, err := svc.Authenticate(a.Context(), r.Credential, nil); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("revoked device exchanged its credential: %v", err)
		}
		if again, err := svc.Revoke(a.Context(), r.Device.PublicID); err != nil || again {
			t.Fatalf("second revoke: %v %v", again, err)
		}
		if unknown, err := svc.Revoke(a.Context(), "00000000-0000-4000-8000-000000000000"); err != nil || unknown {
			t.Fatalf("unknown device: %v %v", unknown, err)
		}
		a.Events.AssertDispatchedTimes[events.DeviceRevoked](1)
	})
}

func proof(t testing.TB, a *testapp.DBApp, r *devices.Registered) *devices.Proof {
	t.Helper()
	p, err := a.Devices(t).Authenticate(a.Context(), r.Credential, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRevokeRacingRotationsLeavesNoLiveRows(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc, tokens := a.Devices(t), a.Service(t)
		for round := 0; round < 5; round++ {
			r := register(t, a, "iPhone")
			users := make([]*token.TokenPair, 6)
			for i := range users {
				users[i] = userLogin(t, a, fmt.Sprint(100+round*10+i), r.Device)
			}
			var wg sync.WaitGroup
			latest := make([]*token.TokenPair, len(users))
			errs := make(chan error, len(users)+1)
			for i, p := range users {
				wg.Add(1)
				go func() {
					defer wg.Done()
					cur := p
					for range 4 {
						next, err := tokens.Rotate(a.Context(), cur.RefreshToken)
						if errors.Is(err, token.ErrUnauthenticated) {
							break
						}
						if err != nil {
							errs <- err
							return
						}
						cur = next
					}
					latest[i] = cur
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := svc.Revoke(a.Context(), r.Device.PublicID); err != nil {
					errs <- err
				}
			}()
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatalf("round %d: %v", round, err)
			}
			for i, p := range latest {
				if p != nil && (alive(t, a, p) || refreshAlive(t, a, p)) {
					t.Fatalf("round %d: user %d kept a live token after the device was revoked", round, i)
				}
			}
		}
	})
}

func TestUpgradeToUserEndsOnlyTheGuestSessionAndEmbedsTheDevice(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		other := register(t, a, "Pixel")
		bystander := userLogin(t, a, "44", devices.Device{})

		pair, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, "42", devices.UpgradeOptions{Scopes: []string{"records:read"}, Meta: devices.Meta{IPAddress: "10.0.0.5"}})
		if err != nil {
			t.Fatal(err)
		}
		if alive(t, a, r.Tokens) || refreshAlive(t, a, r.Tokens) {
			t.Fatal("the guest session must end")
		}
		if !alive(t, a, other.Tokens) || !alive(t, a, bystander) {
			t.Fatal("no other session may be touched")
		}
		v, err := a.Service(t).ValidateAccess(a.Context(), pair.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if v.Record.UserType != userType || v.Record.UserID != "42" || v.Record.DeviceID != r.Device.PublicID || v.Record.DeviceName != "iPhone" || token.IsDeviceToken(v) {
			t.Fatalf("user row: %+v", v.Record)
		}
		if len(v.Claims.Scopes) != 1 || v.Claims.Scopes[0] != "records:read" {
			t.Fatalf("scopes %v", v.Claims.Scopes)
		}
		a.Events.AssertDispatchedTimes[events.DeviceUpgradedToUser](1)
		list, err := svc.DevicesForUser(a.Context(), userType, "42")
		if err != nil || len(list) != 1 || list[0].PublicID != r.Device.PublicID {
			t.Fatalf("devices for user: %v %+v", err, list)
		}
	})
}

func TestUpgradeCanKeepTheGuestSessionAndTwiceKeepsOneLink(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		for range 2 {
			if _, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, "42", devices.UpgradeOptions{KeepGuestSessions: true}); err != nil {
				t.Fatal(err)
			}
		}
		if !alive(t, a, r.Tokens) {
			t.Fatal("the guest session was meant to stay")
		}
		list, err := svc.DevicesForUser(a.Context(), userType, "42")
		if err != nil || len(list) != 1 {
			t.Fatalf("one link row expected: %v %+v", err, list)
		}
		if kind != "memory" {
			if n, err := db.Table("sp_jwt_device_users").Count(a.Context()); err != nil || n != 1 {
				t.Fatalf("link rows: %d %v", n, err)
			}
		}
	})
}

func TestARevokedDeviceCannotBeUpgraded(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		p := proof(t, a, r)
		if _, err := svc.Revoke(a.Context(), r.Device.PublicID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpgradeToUser(a.Context(), p, userType, "42", devices.UpgradeOptions{}); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("err = %v", err)
		}
		if _, err := svc.UpgradeToUser(a.Context(), nil, userType, "42", devices.UpgradeOptions{}); !errors.Is(err, devices.ErrUnauthenticated) {
			t.Fatalf("a nil proof upgrades nothing: %v", err)
		}
	})
}

func TestRevokeForUserSignsOutOneUserAndKeepsTheDevice(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		alice, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, "1", devices.UpgradeOptions{KeepGuestSessions: true})
		if err != nil {
			t.Fatal(err)
		}
		bob, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, "2", devices.UpgradeOptions{KeepGuestSessions: true})
		if err != nil {
			t.Fatal(err)
		}
		if list, _ := svc.DevicesForUser(a.Context(), userType, "1"); len(list) != 1 {
			t.Fatalf("alice's devices: %+v", list)
		}
		ok, err := svc.RevokeForUser(a.Context(), userType, "1", r.Device.PublicID)
		if err != nil || !ok {
			t.Fatalf("%v %v", ok, err)
		}
		if alive(t, a, alice) || refreshAlive(t, a, alice) {
			t.Fatal("alice must be signed out of the device")
		}
		if !alive(t, a, bob) || !alive(t, a, r.Tokens) {
			t.Fatal("bob and the device itself must stay")
		}
		if list, _ := svc.DevicesForUser(a.Context(), userType, "1"); len(list) != 0 {
			t.Fatalf("alice still lists it: %+v", list)
		}
		if list, _ := svc.DevicesForUser(a.Context(), userType, "2"); len(list) != 1 {
			t.Fatalf("bob lost it: %+v", list)
		}
		if again, _ := svc.RevokeForUser(a.Context(), userType, "1", r.Device.PublicID); again {
			t.Fatal("a second sign-out has nothing to revoke")
		}
		if unknown, err := svc.RevokeForUser(a.Context(), userType, "1", "00000000-0000-4000-8000-000000000000"); err != nil || unknown {
			t.Fatalf("unknown device: %v %v", unknown, err)
		}
	})
}

// --- identifiers, prune, migration ------------------------------------------------------

func TestUUIDDeviceKeysWorkWhenIDTypeIsUUID(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		a := newApp(t, kind, map[string]string{"SP_JWT_ID_TYPE": "uuid"})
		svc := a.Devices(t)
		r := register(t, a, "iPhone")
		if !token.IsUUID(r.Device.ID) || r.Device.ID == r.Device.PublicID {
			t.Fatalf("row key %q (public %q)", r.Device.ID, r.Device.PublicID)
		}
		v, err := a.Service(t).ValidateAccess(a.Context(), r.Tokens.AccessToken)
		if err != nil || v.Record.UserID != r.Device.ID {
			t.Fatalf("%v %+v", err, v)
		}
		if _, err := svc.Authenticate(a.Context(), r.Credential, nil); err != nil {
			t.Fatal(err)
		}
		uid := "0194a0f0-1111-7000-8000-00000000000a"
		if _, err := svc.UpgradeToUser(a.Context(), proof(t, a, r), userType, uid, devices.UpgradeOptions{KeepGuestSessions: true}); err != nil {
			t.Fatal(err)
		}
		// MySQL/MariaDB compares text case-insensitively by default: the same uuid in capitals is another user
		if list, err := svc.DevicesForUser(a.Context(), userType, strings.ToUpper(uid)); err != nil || len(list) != 0 {
			t.Fatalf("capitals must not match: %v %+v", err, list)
		}
		if list, err := svc.DevicesForUser(a.Context(), strings.ToLower(userType), uid); err != nil || len(list) != 0 {
			t.Fatalf("a user type in other case must not match: %v %+v", err, list)
		}
		if list, _ := svc.DevicesForUser(a.Context(), userType, uid); len(list) != 1 {
			t.Fatal("the exact user must match")
		}
		// PostgreSQL's uuid type has one value per uuid whatever its case (the sessions' user_id
		// is one), so only the text-column databases can tell the look-alike apart
		if ok, err := svc.RevokeForUser(a.Context(), userType, strings.ToUpper(uid), r.Device.PublicID); kind != "postgres" && (err != nil || ok) {
			t.Fatalf("revoking for a look-alike user must not match: %v %v", ok, err)
		}
	})
}

func ageDevice(t testing.TB, a *testapp.DBApp, publicID string, lastSeen, revoked, created *time.Time) {
	t.Helper()
	vals := db.Values{}
	set := func(col string, v *time.Time) {
		if v != nil {
			vals[col] = v.UTC().Format("2006-01-02 15:04:05")
		}
	}
	set("last_seen_at", lastSeen)
	set("revoked_at", revoked)
	set("created_at", created)
	if lastSeen == nil && created != nil {
		vals["last_seen_at"] = nil
	}
	if _, err := db.Table("sp_jwt_devices").WhereEq("public_id", publicID).Update(a.Context(), vals); err != nil {
		t.Fatal(err)
	}
}

func TestPruneRemovesInactiveNeverSeenAndLongRevokedDevicesWithTheirTokens(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		if kind == "memory" {
			t.Skip("ageing rows needs SQL")
		}
		a := newApp(t, kind, nil)
		svc := a.Devices(t)
		a.TravelTo(t0)
		old, recent := t0.AddDate(0, 0, -200), t0.AddDate(0, 0, -10)
		var stale []*devices.Registered
		for i := 0; i < 5; i++ {
			r := register(t, a, fmt.Sprint("stale-", i))
			ageDevice(t, a, r.Device.PublicID, &old, nil, nil)
			stale = append(stale, r)
		}
		neverSeen := register(t, a, "never")
		ageDevice(t, a, neverSeen.Device.PublicID, nil, nil, &old)
		active := register(t, a, "active")
		ageDevice(t, a, active.Device.PublicID, &recent, nil, nil)
		revokedOld := register(t, a, "revoked-old")
		revokedRecent := register(t, a, "revoked-recent")
		for _, r := range []*devices.Registered{revokedOld, revokedRecent} {
			if _, err := svc.Revoke(a.Context(), r.Device.PublicID); err != nil {
				t.Fatal(err)
			}
			ageDevice(t, a, r.Device.PublicID, &recent, &recent, nil)
		}
		ageDevice(t, a, revokedOld.Device.PublicID, &recent, &old, nil)
		// a link so the cascade is observable
		if _, err := svc.UpgradeToUser(a.Context(), proof(t, a, active), userType, "42", devices.UpgradeOptions{KeepGuestSessions: true}); err != nil {
			t.Fatal(err)
		}
		linked := register(t, a, "linked-stale")
		if _, err := svc.UpgradeToUser(a.Context(), proof(t, a, linked), userType, "43", devices.UpgradeOptions{KeepGuestSessions: true}); err != nil {
			t.Fatal(err)
		}
		ageDevice(t, a, linked.Device.PublicID, &old, nil, nil)

		n, err := svc.Prune(a.Context(), 180, 1000, true)
		if err != nil || n != 8 {
			t.Fatalf("dry run counts %d (%v), want 8", n, err)
		}
		if c, _ := db.Table("sp_jwt_devices").Count(a.Context()); c != 10 {
			t.Fatalf("a dry run deleted rows: %d left", c)
		}
		n, err = svc.Prune(a.Context(), 180, 2, false) // chunks of 2
		if err != nil || n != 8 {
			t.Fatalf("pruned %d (%v), want 8", n, err)
		}
		left, _ := db.Table("sp_jwt_devices").Pluck[string](a.Context(), "public_id")
		if len(left) != 2 {
			t.Fatalf("devices left: %v", left)
		}
		for _, r := range stale {
			if alive(t, a, r.Tokens) {
				t.Fatal("a pruned device's tokens must go with it")
			}
		}
		if c, _ := db.Table("sp_jwt_refresh_tokens").WhereEq("user_type", token.DeviceUserType).Count(a.Context()); c != 2 {
			t.Fatalf("device refresh rows left: %d", c)
		}
		if c, _ := db.Table("sp_jwt_device_users").Count(a.Context()); c != 1 {
			t.Fatalf("links left: %d (the stale device's link must cascade)", c)
		}
		if !alive(t, a, active.Tokens) {
			t.Fatal("an active device was pruned")
		}
	})
}

func TestTheDeviceMigrationHasThePHPTablesAndIndexesAndIsIdempotent(t *testing.T) {
	forEach(t, func(t *testing.T, kind string) {
		if kind == "memory" {
			t.Skip("schema")
		}
		a := newApp(t, kind, nil)
		ctx := a.Context()
		for _, tbl := range []string{"sp_jwt_devices", "sp_jwt_device_users"} {
			if ok, err := schema.HasTable(ctx, tbl); err != nil || !ok {
				t.Fatalf("%s: %v %v", tbl, ok, err)
			}
		}
		for tbl, idx := range map[string]string{
			"sp_jwt_devices": "sp_jwt_devices_public_unique", "sp_jwt_device_users": "sp_jwt_device_users_unique",
		} {
			if ok, err := schema.HasIndex(ctx, tbl, idx); err != nil || !ok {
				t.Fatalf("index %s: %v %v", idx, ok, err)
			}
		}
		r := register(t, a, "keep")
		a.Command("migrate").AssertSuccessful() // already applied
		if c, _ := db.Table("sp_jwt_devices").WhereEq("public_id", r.Device.PublicID).Count(ctx); c != 1 {
			t.Fatal("migrate must keep rows")
		}
		// as on a PHP database: the migration row is gone but the tables exist
		if _, err := db.Exec(ctx, "DELETE FROM migrations WHERE migration = ?", "2026_10_26_000002_create_sp_jwt_devices_tables"); err != nil {
			t.Fatal(err)
		}
		a.Command("migrate").AssertSuccessful()
		if c, _ := db.Table("sp_jwt_devices").Count(ctx); c != 1 {
			t.Fatal("the guarded migration must leave an existing table alone")
		}
	})
}

func TestDevicesAreOffUnlessEnabled(t *testing.T) {
	a := testapp.NewDB(t, testapp.SQLite, nil)
	if _, err := spjwt.From(a.Context()).Devices(); !errors.Is(err, spjwt.ErrDevicesDisabled) {
		t.Fatalf("err = %v", err)
	}
	b := testapp.NewDB(t, testapp.SQLite, nil, spjwt.WithDevices())
	if _, err := spjwt.From(b.Context()).Devices(); err != nil {
		t.Fatalf("WithDevices enables the module: %v", err)
	}
}
