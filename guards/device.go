package guards

import (
	"context"
	"errors"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/token"
)

// Device is the principal of a request authenticated by a device access token. It
// satisfies auth.Authenticatable: r.User[guards.Device]() and client.ActingAs work.
type Device struct {
	devices.Device
	SessionID string
	Claims    token.AccessClaims
	// Proof is the proof of ownership for DeviceService.UpgradeToUser.
	Proof *devices.Proof
}

// AuthIdentifier implements auth.Authenticatable (the device row key).
func (d Device) AuthIdentifier() string { return d.ID }

// AuthPassword implements auth.Authenticatable.
func (Device) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (Device) AuthRememberToken() string { return "" }

// Principal is the one principal of a route that accepts a user or a device.
type Principal struct {
	User      any // *U of the host user type; nil for a device
	Device    *Device
	SessionID string
	Claims    token.AccessClaims
}

// AuthIdentifier implements auth.Authenticatable.
func (p Principal) AuthIdentifier() string {
	switch {
	case p.Device != nil:
		return p.Device.ID
	case p.User != nil:
		if a, ok := p.User.(auth.Authenticatable); ok {
			return a.AuthIdentifier()
		}
	}
	return ""
}

// AuthPassword implements auth.Authenticatable.
func (Principal) AuthPassword() string { return "" }

// AuthRememberToken implements auth.Authenticatable.
func (Principal) AuthRememberToken() string { return "" }

// IsDevice reports whether the principal is a device.
func (p Principal) IsDevice() bool { return p.Device != nil }

// UserAs returns the host user of a user principal.
func UserAs[U any](p Principal) (*U, bool) {
	u, ok := p.User.(*U)
	return u, ok && u != nil
}

// AuthenticateDevice authenticates a device access token: the JWT, its stored row and the
// device row must all check out. A user token is refused, whatever its scopes. Every
// refusal is a plain 401 {"message":"Unauthenticated."}.
func AuthenticateDevice(tokens func() (*token.Service, error), devs func() (*devices.Service, error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, h := withHolder(r.Context())
		guard := auth.Via[Device](func(r *web.Request) (*Device, error) {
			d, err := deviceOf(r, tokens, devs)
			if d != nil {
				c := d.Claims
				h.claims = &c
			}
			return d, err
		})
		return refusal(guard.Handle(r.WithContext(ctx), next))
	})
}

// AuthenticateUserOrDevice authenticates a user token (as AuthenticateJwt[U]) or a device
// token; r.User[guards.Principal]() holds whichever it was. One request is one principal.
func AuthenticateUserOrDevice[U auth.Authenticatable](tokens func() (*token.Service, error), users func() (Finder[U], error), devs func() (*devices.Service, error)) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, h := withHolder(r.Context())
		guard := auth.Via[Principal](func(r *web.Request) (*Principal, error) {
			bearer := r.BearerToken()
			if bearer == "" {
				return nil, nil
			}
			svc, err := tokens()
			if err != nil {
				return nil, err
			}
			v, err := svc.ValidateAccess(r.Context(), bearer)
			if errors.Is(err, token.ErrUnauthenticated) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			if token.IsDeviceToken(v) {
				d, err := deviceFrom(r.Context(), v, devs)
				if d == nil || err != nil {
					return nil, err
				}
				c := d.Claims
				h.claims = &c
				return &Principal{Device: d, SessionID: d.SessionID, Claims: c}, nil
			}
			finder, err := users()
			if err != nil {
				return nil, err
			}
			user, err := finder.FindByID(r.Context(), v.Claims.Subject)
			if err != nil || user == nil {
				return nil, err
			}
			c := v.Claims
			h.claims = &c
			return &Principal{User: user, SessionID: v.Record.SessionID, Claims: c}, nil
		})
		return refusal(guard.Handle(r.WithContext(ctx), next))
	})
}

func refusal(res *web.Response) *web.Response {
	if cause := res.Cause(); cause != nil && errors.Is(cause, auth.ErrUnauthenticated) {
		return Unauthenticated()
	}
	return res
}

func deviceOf(r *web.Request, tokens func() (*token.Service, error), devs func() (*devices.Service, error)) (*Device, error) {
	bearer := r.BearerToken()
	if bearer == "" {
		return nil, nil
	}
	svc, err := tokens()
	if err != nil {
		return nil, err
	}
	v, err := svc.ValidateAccess(r.Context(), bearer)
	if errors.Is(err, token.ErrUnauthenticated) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return deviceFrom(r.Context(), v, devs)
}

// deviceFrom turns a verified token into the Device principal, or nil when it is not a live
// device's. The claims it carries always name the device subject, even for a token minted
// by the PHP package (which has no subject claim), so the scope guards can tell.
func deviceFrom(ctx context.Context, v *token.Validated, devs func() (*devices.Service, error)) (*Device, error) {
	if !token.IsDeviceToken(v) {
		return nil, nil
	}
	svc, err := devs()
	if err != nil {
		return nil, err
	}
	proof, err := svc.ProofFromToken(ctx, v)
	if errors.Is(err, devices.ErrUnauthenticated) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dev := proof.Device()
	claims := v.Claims
	if claims.SubjectRef == nil || claims.SubjectRef.Type != token.DeviceSubjectType {
		claims.SubjectRef = &token.SubjectRef{Type: token.DeviceSubjectType, ID: dev.PublicID}
	}
	svc.NoteSeen(ctx, dev)
	return &Device{Device: dev, SessionID: v.Record.SessionID, Claims: claims, Proof: proof}, nil
}
