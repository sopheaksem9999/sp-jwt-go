package handlers

import (
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"strconv"

	"go.laravel.com/rate"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Devices serves POST {prefix}/devices and POST {prefix}/devices/token exactly as PHP's
// routes/devices.php does: Laravel's 422 validation, 201 with the credential on register,
// 200 on a credential exchange, a plain 401 {"message"} for every refusal. Both answer
// with the token routes' payload, refresh transport, cookies and envelope.
type Devices struct {
	// Service loads the device service on first use.
	Service func() (*devices.Service, error)
	// Tokens supplies the token payload and the refresh cookie.
	Tokens *Endpoints
	// Platforms are the accepted platform values.
	Platforms []string
	// Mode is SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE (PHP wraps device responses with
	// the token endpoints' envelope); Registry resolves host modes.
	Mode     string
	Registry *envelope.Registry
}

func (d *Devices) errs() Errors { return Errors{Mode: d.Mode} }

// deviceRank puts the device keys before the token keys: device_id, device_credential,
// access_token, refresh_token, token_type, expires_in.
var deviceRank = func() map[string]int {
	m := maps.Clone(rank)
	m["device_id"], m["device_credential"] = 8, 9
	return m
}()

type deviceBody struct {
	Platform      any `json:"platform"`
	Name          any `json:"name"`
	ClientVersion any `json:"client_version"`
	Credential    any `json:"credential"`
	Attestation   any `json:"attestation"`
}

func readDeviceBody(r *web.Request) (deviceBody, error) {
	b, err := r.Bind[deviceBody]()
	if err != nil && web.StatusOf(err) == http.StatusRequestEntityTooLarge {
		return b, err
	}
	return b, nil // an unparsable body is an empty one, as in Laravel
}

// attestationOf validates the attestation field: absent or null, or an array no larger than
// devices.MaxAttestationBytes of JSON.
func attestationOf(v *validation, raw any) map[string]any {
	if _, ok := v.check(rule{field: "attestation", value: raw, array: true}); !ok || raw == nil {
		return nil
	}
	enc, err := json.Marshal(raw)
	if err != nil || len(enc) > devices.MaxAttestationBytes {
		v.add("attestation", "The attestation field must not be greater than "+strconv.Itoa(devices.MaxAttestationBytes)+" bytes.")
		return nil
	}
	switch t := raw.(type) {
	case map[string]any:
		return t
	case []any: // PHP's array rule accepts a list: it reaches the verifier keyed by position
		m := make(map[string]any, len(t))
		for i, x := range t {
			m[strconv.Itoa(i)] = x
		}
		return m
	}
	return nil
}

func (d *Devices) fail(r *web.Request, err error) *web.Response {
	var refused *devices.RefusedError
	var invalid *devices.InvalidError
	switch {
	case errors.As(err, &refused):
		return d.errs().body(http.StatusUnauthorized, refused.Message, nil)
	case errors.As(err, &invalid):
		return d.errs().body(http.StatusUnprocessableEntity, invalid.Message, map[string]any{"errors": map[string]any{invalid.Field: []any{invalid.Message}}})
	}
	return d.errs().Render(r, err)
}

func (d *Devices) answer(r *web.Request, status int, head map[string]any, pair *token.TokenPair) *web.Response {
	payload := d.Tokens.Payload(r.Context(), pair)
	maps.Copy(payload, head)
	wrapped, err := envelope.Wrap(payload, d.Mode, d.Registry)
	if err != nil {
		return d.errs().Render(r, err)
	}
	if !d.Tokens.usesBody() {
		stripRefresh(wrapped, pair.RefreshToken)
	}
	return d.Tokens.Attach(r.Context(), jsonResponseRanked(status, wrapped, deviceRank), pair)
}

// DeviceRateLimit is PHP's sp-jwt-devices limiter: perMinute attempts per client IP (an
// IPv6 address by its /64), shared by both routes, answered with 429 "Too Many Attempts."
// and Retry-After.
func DeviceRateLimit(perMinute int) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		_, err := rate.Attempt(r.Context(), "sp-jwt-devices:ip:"+ffotp.IPKey(r.IP()), rate.PerMinute(max(1, perMinute)))
		var limited *rate.TooManyAttemptsError
		if errors.As(err, &limited) {
			res := Errors{}.body(http.StatusTooManyRequests, limited.Error(), nil)
			for k, vs := range limited.Header() {
				for _, v := range vs {
					res = res.WithHeader(k, v)
				}
			}
			return res
		}
		if err != nil {
			slog.ErrorContext(r.Context(), "sp-jwt: the device rate limiter failed", "error", err)
			return Errors{}.Server()
		}
		return next(r)
	})
}

// Register handles POST {prefix}/devices.
func (d *Devices) Register() web.Handler {
	return func(r *web.Request) *web.Response {
		b, err := readDeviceBody(r)
		if err != nil {
			return d.errs().Render(r, err)
		}
		v := &validation{messages: map[string]string{}}
		platform, _ := v.check(rule{field: "platform", value: b.Platform, required: true, in: d.Platforms})
		name, _ := v.check(rule{field: "name", value: b.Name, max: 255})
		version, _ := v.check(rule{field: "client_version", value: b.ClientVersion, max: 50})
		attestation := attestationOf(v, b.Attestation)
		if v.count > 0 {
			return d.errs().validation(v)
		}
		svc, err := d.Service()
		if err != nil {
			return d.errs().Render(r, err)
		}
		res, err := svc.Register(r.Context(), devices.Registration{
			Platform: platform, Name: name, ClientVersion: version, Attestation: attestation,
			IPAddress: r.IP(), UserAgent: r.Header.Get("User-Agent"),
		})
		if err != nil {
			return d.fail(r, err)
		}
		return d.answer(r, http.StatusCreated, map[string]any{"device_id": res.Device.PublicID, "device_credential": res.Credential}, res.Tokens)
	}
}

// Token handles POST {prefix}/devices/token.
func (d *Devices) Token() web.Handler {
	return func(r *web.Request) *web.Response {
		b, err := readDeviceBody(r)
		if err != nil {
			return d.errs().Render(r, err)
		}
		v := &validation{messages: map[string]string{}}
		credential, _ := v.check(rule{field: "credential", value: b.Credential, required: true})
		attestation := attestationOf(v, b.Attestation)
		if v.count > 0 {
			return d.errs().validation(v)
		}
		svc, err := d.Service()
		if err != nil {
			return d.errs().Render(r, err)
		}
		proof, err := svc.Authenticate(r.Context(), credential, attestation)
		if err != nil {
			return d.fail(r, err)
		}
		dev := proof.Device()
		pair, err := svc.IssueTokens(r.Context(), dev, devices.Meta{IPAddress: r.IP(), UserAgent: r.Header.Get("User-Agent")})
		if err != nil {
			return d.fail(r, err)
		}
		return d.answer(r, http.StatusOK, map[string]any{"device_id": dev.PublicID}, pair)
	}
}
