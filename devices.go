package spjwt

import (
	"context"
	"errors"
	"time"

	"go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/handlers"
	"github.com/sopheaksem9999/sp-jwt-go/modules/devices"
	"github.com/sopheaksem9999/sp-jwt-go/store"
)

// ErrDevicesDisabled means the devices module is not enabled.
var ErrDevicesDisabled = errors.New("sp-jwt: the devices module is not enabled (spjwt.WithDevices or SP_JWT_DEVICES_ENABLED=true)")

// DeviceProof is proof of device ownership, see devices.Proof.
type DeviceProof = devices.Proof

// Devices returns the device service, built on first use (Register stays free of
// database I/O). The host owns upgrading a device to a user at login
// (Service.UpgradeToUser with a DeviceProof) and revoking devices.
func (p *Package) Devices() (*devices.Service, error) {
	tokens, err := p.Tokens()
	if err != nil {
		return nil, err
	}
	sess, err := p.Sessions()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.devices != nil {
		return p.devices, nil
	}
	cfg, st := p.cfg, p.state
	if !cfg.DevicesEnabled && !st.devices {
		return nil, ErrDevicesDisabled
	}
	data, err := p.dataStoreLocked()
	if err != nil {
		return nil, err
	}
	hasher, err := buildHasher(cfg)
	if err != nil {
		return nil, err
	}
	ds, ok := any(data).(store.DeviceStore)
	if !ok {
		return nil, errors.New("sp-jwt: the store does not support devices")
	}
	p.devices, err = devices.New(devices.Options{
		Store: ds, Tokens: tokens, Sessions: sess, Hasher: hasher, Verifier: st.attestation,
		AttestationRequired: cfg.DevicesAttestationReq, AttestationOnAuthenticate: cfg.DevicesAttestOnAuth,
		Platforms: cfg.DevicesPlatforms, DefaultScopes: cfg.DevicesDefaultScopes,
		LastSeenInterval: time.Duration(cfg.LastUsedIntervalMin) * time.Minute,
	})
	return p.devices, err
}

// mountDeviceRoutes registers POST {prefix}/devices and POST {prefix}/devices/token on
// app.Bare: no web-group middleware, JSON errors, Cache-Control: no-store, the
// sp-jwt-devices limiter on both (PHP throttles the whole group), a 16 KiB body limit.
func (p *Package) mountDeviceRoutes(app *laravel.Registrar, cfg Config, st settings) {
	ep := &handlers.Devices{
		Service: p.Devices, Tokens: p.endpoints(cfg, st), Platforms: cfg.DevicesPlatforms,
		Mode: cfg.TokenEndpointsEnvelope, Registry: st.envelope,
	}
	prefix := "/" + cfg.DevicesPrefix
	if cfg.DevicesPrefix == "" {
		prefix = ""
	}
	app.Bare(func(route *routing.Router, _ *config.Config) {
		r := route.JSON().Middleware(handlers.NoStore(), handlers.DeviceRateLimit(cfg.DevicesRateLimit)).Limits(web.Limits{Body: handlers.MaxBodyBytes})
		r.Post(prefix+"/devices", ep.Register())
		r.Post(prefix+"/devices/token", ep.Token())
	})
}

// pruneDevices is sp-jwt:prune-devices. Like PHP's command it needs neither the module
// switch nor a verifier: it works on the data store alone.
func (p *Package) pruneDevices(ctx context.Context, inactiveDays, chunk int, dryRun bool) (int, error) {
	p.mu.Lock()
	st, err := p.dataStoreLocked()
	p.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return devices.Prune(ctx, st, date.Now(ctx), inactiveDays, chunk, dryRun)
}
