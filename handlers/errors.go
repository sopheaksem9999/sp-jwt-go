package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sort"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
)

// Errors renders the failures of the package routes. Every mode but the opt-in
// sp-laravel-api one answers the plain {"message"} body PHP's Laravel renders
// (envelopes wrap successes only); 422 adds Laravel's "errors" object.
type Errors struct {
	// Mode is the envelope mode (SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE).
	Mode string
}

func (e Errors) body(status int, message string, extra map[string]any) *web.Response {
	m := envelope.ErrorBody(status, message, e.Mode)
	for k, v := range extra {
		if e.Mode != envelope.SpLaravelAPI {
			m[k] = v
		}
	}
	return jsonResponse(status, m)
}

// Unauthenticated is the 401 of every refusal ("Unauthenticated.").
func (e Errors) Unauthenticated() *web.Response {
	return e.body(http.StatusUnauthorized, "Unauthenticated.", nil)
}

// CSRFMismatch is the 403 of a failed double-submit check. It is never a 401:
// clients treat a 401 on refresh as "the session ended".
func (e Errors) CSRFMismatch() *web.Response {
	return e.body(http.StatusForbidden, "CSRF token mismatch.", nil)
}

// Invalid is Laravel's 422 for one field.
func (e Errors) Invalid(field, message string) *web.Response {
	return e.body(http.StatusUnprocessableEntity, message, map[string]any{"errors": map[string]any{field: []any{message}}})
}

// Server is the generic 500: no SQL, path or key.
func (e Errors) Server() *web.Response {
	return e.body(http.StatusInternalServerError, "Server Error", nil)
}

// Render turns an error from the framework (an oversized body, an
// unauthenticated guard) into the package's plain body, and logs 5xx causes.
func (e Errors) Render(r *web.Request, err error) *web.Response {
	status := web.StatusOf(err)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return e.Unauthenticated()
	case status >= http.StatusInternalServerError:
		slog.ErrorContext(r.Context(), "sp-jwt: a package route failed", "error", err)
		return e.Server()
	}
	return e.body(status, http.StatusText(status), nil)
}

// rank orders the JSON keys the way PHP emits them; unknown keys follow, sorted.
var rank = map[string]int{
	"success": 0, "error_code": 1, "message": 2, "errors": 3, "data": 4,
	"access_token": 10, "refresh_token": 11, "token_type": 12, "expires_in": 13,
	// sessions: the entry keys of GET /auth/sessions, then the revoke flag
	"otp_id": 6, "destination_masked": 7, "user": 14,
	"sessions": 20, "revoked": 21,
	"id": 30, "current": 31, "device_id": 32, "device_name": 33, "ip_address": 34, "user_agent": 35,
	"last_used_at": 36, "created_at": 37,
}

func jsonResponse(status int, v any) *web.Response { return jsonResponseRanked(status, v, rank) }

// jsonResponseRanked encodes with another key order (the device payload puts device_id and
// device_credential before the token keys, which the sessions listing orders differently).
func jsonResponseRanked(status int, v any, ranks map[string]int) *web.Response {
	return web.JSON(rawJSON(encode(v, true, ranks))).WithStatus(status)
}

// encode writes v as JSON with PHP's key order. A nested empty map is a PHP
// empty array ([]); the top-level empty map is the empty object ({}).
func encode(v any, top bool, ranks map[string]int) []byte {
	var b bytes.Buffer
	write(&b, v, top, ranks)
	return b.Bytes()
}

func write(b *bytes.Buffer, v any, top bool, rank map[string]int) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			if top {
				b.WriteString("{}")
			} else {
				b.WriteString("[]")
			}
			return
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			ri, oi := rank[keys[i]]
			rj, oj := rank[keys[j]]
			switch {
			case oi && oj:
				return ri < rj
			case oi != oj:
				return oi
			}
			return keys[i] < keys[j]
		})
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			write(b, t[k], false, rank)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			write(b, x, false, rank)
		}
		b.WriteByte(']')
	default:
		raw, err := json.Marshal(t)
		if err != nil {
			raw = []byte("null")
		}
		b.Write(raw)
	}
}

// NotFound is the 404 of a session or device the caller does not own, or that
// does not exist: the two are never told apart.
func (e Errors) NotFound() *web.Response {
	return e.body(http.StatusNotFound, "Not found.", nil)
}
