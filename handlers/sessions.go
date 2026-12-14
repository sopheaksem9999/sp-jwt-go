package handlers

import (
	"log/slog"
	"net/http"
	"time"

	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/modules/sessions"
)

// Sessions serves GET/DELETE {prefix} (default auth/sessions),
// DELETE {prefix}/{sessionId} and DELETE {prefix}/devices/{deviceId}, exactly as
// PHP's routes/sessions.php does. The routes sit behind a guard that refuses
// device tokens.
type Sessions struct {
	// Service loads the session service on first use.
	Service func() (*sessions.Service, error)
	// Subject returns the caller the guard authenticated.
	Subject func(r *web.Request) (sessions.Subject, bool)
	// Mode is SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE; Registry resolves host modes.
	Mode     string
	Registry *envelope.Registry
}

func (s *Sessions) errs() Errors { return Errors{Mode: s.Mode} }

// iso8601 is Carbon's toIso8601String in UTC: whole seconds and +00:00 (never Z).
func iso8601(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format("2006-01-02T15:04:05-07:00")
}

func (s *Sessions) ok(r *web.Request, payload map[string]any) *web.Response {
	wrapped, err := envelope.Wrap(payload, s.Mode, s.Registry)
	if err != nil {
		slog.ErrorContext(r.Context(), "sp-jwt: the response envelope is not usable", "error", err)
		return s.errs().Server()
	}
	return jsonResponse(http.StatusOK, wrapped)
}

// begin resolves the caller and the service; a non-nil response ends the request.
func (s *Sessions) begin(r *web.Request) (*sessions.Service, sessions.Subject, *web.Response) {
	who, ok := s.Subject(r)
	if !ok {
		return nil, who, s.errs().Unauthenticated()
	}
	svc, err := s.Service()
	if err != nil {
		return nil, who, s.errs().Render(r, err)
	}
	return svc, who, nil
}

// List handles GET {prefix}.
func (s *Sessions) List() web.Handler {
	return func(r *web.Request) *web.Response {
		svc, who, res := s.begin(r)
		if res != nil {
			return res
		}
		list, err := svc.List(r.Context(), who)
		if err != nil {
			return s.errs().Render(r, err)
		}
		items := make([]any, len(list))
		for i, e := range list {
			items[i] = map[string]any{
				"id": e.ID, "current": e.Current, "device_id": nullable(e.DeviceID), "device_name": nullable(e.DeviceName),
				"ip_address": nullable(e.IPAddress), "user_agent": nullable(e.UserAgent),
				"last_used_at": iso8601(e.LastUsedAt), "created_at": iso8601(e.CreatedAt),
			}
		}
		return s.ok(r, map[string]any{"sessions": items})
	}
}

func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// RevokeOthers handles DELETE {prefix}: every session but the caller's.
func (s *Sessions) RevokeOthers() web.Handler {
	return func(r *web.Request) *web.Response {
		svc, who, res := s.begin(r)
		if res != nil {
			return res
		}
		if err := svc.RevokeOthers(r.Context(), who); err != nil {
			return s.errs().Render(r, err)
		}
		return s.ok(r, map[string]any{"revoked": true})
	}
}

// Revoke handles DELETE {prefix}/{sessionId}.
func (s *Sessions) Revoke() web.Handler {
	return func(r *web.Request) *web.Response {
		svc, who, res := s.begin(r)
		if res != nil {
			return res
		}
		found, err := svc.Revoke(r.Context(), who, r.PathValue("sessionId"))
		if err != nil {
			return s.errs().Render(r, err)
		}
		if !found {
			return s.errs().NotFound()
		}
		return s.ok(r, map[string]any{"revoked": true})
	}
}

// RevokeDevice handles DELETE {prefix}/devices/{deviceId}.
func (s *Sessions) RevokeDevice() web.Handler {
	return func(r *web.Request) *web.Response {
		svc, who, res := s.begin(r)
		if res != nil {
			return res
		}
		found, err := svc.RevokeDevice(r.Context(), who, r.PathValue("deviceId"))
		if err != nil {
			return s.errs().Render(r, err)
		}
		if !found {
			return s.errs().NotFound()
		}
		return s.ok(r, map[string]any{"revoked": true})
	}
}
