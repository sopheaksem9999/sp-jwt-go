package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"go.laravel.com/web"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
	"github.com/sopheaksem9999/sp-jwt-go/modules/ffotp"
)

// OTP serves POST {prefix}/{request,resend,resend-by-destination,verify} exactly
// as PHP's routes/otp.php does: Laravel's 422 validation, 202 for every send,
// 200 with the token pair on verify, and a plain 401 for any bad code.
type OTP struct {
	// Broker loads the first-factor broker on first use.
	Broker func() (*ffotp.Broker, error)
	// Tokens supplies the token payload and the refresh cookie of verify (the
	// refresh_transport of the token routes applies to it too).
	Tokens *Endpoints
	// Mode is SP_JWT_FFOTP_RESPONSE_ENVELOPE; Registry resolves host modes.
	Mode     string
	Registry *envelope.Registry
}

func (o *OTP) errs() Errors { return Errors{Mode: o.Mode} }

// otpBody is every field any of the routes reads; the framework's input
// middleware (TrimStrings, empty string -> null) has run on it, like Laravel's.
type otpBody struct {
	Destination   any `json:"destination"`
	Channel       any `json:"channel"`
	Purpose       any `json:"purpose"`
	RequestedType any `json:"requested_type"`
	OTPID         any `json:"otp_id"`
	Code          any `json:"code"`
}

func readBody(r *web.Request) (otpBody, error) {
	b, err := r.Bind[otpBody]()
	if err != nil && web.StatusOf(err) == http.StatusRequestEntityTooLarge {
		return otpBody{}, err
	}
	return b, nil // an unparsable body is an empty one, as in Laravel
}

// rule is the Laravel validation of one field: required, string, in:, max:.
type rule struct {
	field    string
	value    any
	required bool
	max      int
	in       []string
	array    bool // a JSON object or list (Laravel's array rule)
}

type validation struct {
	order    []string
	messages map[string]string
	count    int
}

// add records a failure of a rule the generic checks do not cover.
func (v *validation) add(field, msg string) {
	v.order = append(v.order, field)
	v.messages[field] = msg
	v.count++
}

func (v *validation) check(r rule) (string, bool) {
	attr := ""
	for _, c := range r.field {
		if c == '_' {
			c = ' '
		}
		attr += string(c)
	}
	fail := func(msg string) (string, bool) {
		v.order = append(v.order, r.field)
		v.messages[r.field] = msg
		v.count++
		return "", false
	}
	if r.value == nil {
		if r.required {
			return fail("The " + attr + " field is required.")
		}
		return "", true
	}
	if r.array {
		switch r.value.(type) {
		case map[string]any, []any:
			return "", true
		}
		return fail("The " + attr + " field must be an array.")
	}
	s, ok := r.value.(string)
	if !ok {
		return fail("The " + attr + " field must be a string.")
	}
	if r.in != nil {
		found := false
		for _, a := range r.in {
			found = found || a == s
		}
		if !found {
			return fail("The selected " + attr + " is invalid.")
		}
	}
	if r.max > 0 && utf8.RuneCountInString(s) > r.max {
		return fail("The " + attr + " field must not be greater than " + strconv.Itoa(r.max) + " characters.")
	}
	return s, true
}

// invalid is Laravel's 422: the first message, "(and N more errors)", and the
// errors object.
func (o *OTP) invalid(v *validation) *web.Response { return o.errs().validation(v) }

// validation is Laravel's 422 for the failed rules of v.
func (e Errors) validation(v *validation) *web.Response {
	msg := v.messages[v.order[0]]
	switch more := v.count - 1; {
	case more == 1:
		msg += " (and 1 more error)"
	case more > 1:
		msg += " (and " + strconv.Itoa(more) + " more errors)"
	}
	errors := map[string]any{}
	for _, f := range v.order {
		errors[f] = []any{v.messages[f]}
	}
	return e.body(http.StatusUnprocessableEntity, msg, map[string]any{"errors": errors})
}

func destination(channel, value string) ffotp.Destination {
	if channel == "email" {
		return ffotp.Email(value)
	}
	return ffotp.Phone(value)
}

var channels = []string{"email", "sms"}

// fail turns a broker failure into the response; only the error type is logged,
// never its text (a gateway error can carry credentials or the code).
func (o *OTP) fail(r *web.Request, err error) *web.Response {
	var invalid *ffotp.InvalidError
	var limited *ffotp.RateLimitedError
	var undelivered *ffotp.DeliveryFailedError
	switch {
	case errors.Is(err, ffotp.ErrUnauthenticated):
		return o.errs().Unauthenticated()
	case errors.Is(err, ffotp.ErrNotFound):
		return o.errs().NotFound()
	case errors.As(err, &invalid):
		return o.errs().body(http.StatusUnprocessableEntity, invalid.Message, nil)
	case errors.As(err, &undelivered):
		return o.errs().body(http.StatusBadGateway, undelivered.Error(), nil)
	case errors.As(err, &limited):
		secs := max(1, int((limited.RetryAfter+time.Second-1)/time.Second)) // whole seconds, rounded up
		return o.errs().body(http.StatusTooManyRequests, "Too many requests.", nil).WithHeader("Retry-After", strconv.Itoa(secs))
	}
	slog.ErrorContext(r.Context(), "sp-jwt: a first-factor OTP route failed", "error_type", fmt.Sprintf("%T", err))
	return o.errs().Server()
}

func (o *OTP) wrapOK(r *web.Request, payload map[string]any) (map[string]any, *web.Response) {
	wrapped, err := envelope.Wrap(payload, o.Mode, o.Registry)
	if err != nil {
		slog.ErrorContext(r.Context(), "sp-jwt: the response envelope is not usable", "error", err)
		return nil, o.errs().Server()
	}
	return wrapped, nil
}

func (o *OTP) sent(r *web.Request, d *ffotp.Dispatch, masked string, broker *ffotp.Broker) *web.Response {
	wrapped, res := o.wrapOK(r, map[string]any{
		"otp_id": d.OTPID, "destination_masked": masked, "expires_in": int(broker.TTL() / time.Second),
	})
	if res != nil {
		return res
	}
	return jsonResponse(http.StatusAccepted, wrapped)
}

// begin reads and validates the body with the given rules (built from it).
func (o *OTP) begin(r *web.Request, build func(b otpBody) []rule) (otpBody, *validation, *web.Response) {
	b, err := readBody(r)
	if err != nil {
		return b, nil, o.errs().Render(r, err)
	}
	v := &validation{messages: map[string]string{}}
	for _, ru := range build(b) {
		v.check(ru)
	}
	if v.count > 0 {
		return b, v, o.invalid(v)
	}
	return b, v, nil
}

// Request handles POST {prefix}/request.
func (o *OTP) Request() web.Handler {
	return func(r *web.Request) *web.Response {
		b, _, res := o.begin(r, func(b otpBody) []rule {
			return []rule{
				{field: "destination", value: b.Destination, required: true, max: 255},
				{field: "channel", value: b.Channel, required: true, in: channels},
				{field: "purpose", value: b.Purpose, required: true, max: 50},
				{field: "requested_type", value: b.RequestedType, max: 50},
			}
		})
		if res != nil {
			return res
		}
		broker, err := o.Broker()
		if err != nil {
			return o.fail(r, err)
		}
		d := destination(b.Channel.(string), b.Destination.(string))
		requested, _ := b.RequestedType.(string)
		out, err := broker.Request(r.Context(), d, b.Purpose.(string), requested, r.IP())
		if err != nil {
			return o.fail(r, err)
		}
		return o.sent(r, out, d.Masked, broker)
	}
}

// Resend handles POST {prefix}/resend.
func (o *OTP) Resend() web.Handler {
	return func(r *web.Request) *web.Response {
		b, _, res := o.begin(r, func(b otpBody) []rule {
			return []rule{
				{field: "otp_id", value: b.OTPID, required: true},
				{field: "destination", value: b.Destination, required: true, max: 255},
				{field: "channel", value: b.Channel, required: true, in: channels},
			}
		})
		if res != nil {
			return res
		}
		broker, err := o.Broker()
		if err != nil {
			return o.fail(r, err)
		}
		d := destination(b.Channel.(string), b.Destination.(string))
		out, err := broker.Resend(r.Context(), b.OTPID.(string), d, r.IP())
		if err != nil {
			return o.fail(r, err)
		}
		return o.sent(r, out, d.Masked, broker)
	}
}

// ResendByDestination handles POST {prefix}/resend-by-destination.
func (o *OTP) ResendByDestination() web.Handler {
	return func(r *web.Request) *web.Response {
		b, _, res := o.begin(r, func(b otpBody) []rule {
			return []rule{
				{field: "destination", value: b.Destination, required: true, max: 255},
				{field: "channel", value: b.Channel, required: true, in: channels},
				{field: "purpose", value: b.Purpose, required: true, max: 50},
			}
		})
		if res != nil {
			return res
		}
		broker, err := o.Broker()
		if err != nil {
			return o.fail(r, err)
		}
		d := destination(b.Channel.(string), b.Destination.(string))
		out, err := broker.ResendByDestination(r.Context(), d, b.Purpose.(string), r.IP())
		if err != nil {
			return o.fail(r, err)
		}
		return o.sent(r, out, d.Masked, broker)
	}
}

// Verify handles POST {prefix}/verify.
func (o *OTP) Verify() web.Handler {
	return func(r *web.Request) *web.Response {
		b, _, res := o.begin(r, func(b otpBody) []rule {
			return []rule{
				{field: "otp_id", value: b.OTPID, required: true},
				{field: "code", value: b.Code, required: true, max: 10},
				{field: "destination", value: b.Destination, max: 255},
				{field: "channel", value: b.Channel, in: channels},
			}
		})
		if res != nil {
			return res
		}
		broker, err := o.Broker()
		if err != nil {
			return o.fail(r, err)
		}
		in := ffotp.VerifyInput{OTPID: b.OTPID.(string), Code: b.Code.(string), IP: r.IP(), UserAgent: r.Header.Get("User-Agent")}
		// Destination and channel bind the code to its destination only when both come.
		if dest, ok := b.Destination.(string); ok && b.Channel != nil {
			d := destination(b.Channel.(string), dest)
			in.Destination = &d
		}
		got, err := broker.Verify(r.Context(), in)
		if err != nil {
			return o.fail(r, err)
		}
		payload := o.Tokens.Payload(r.Context(), got.Pair)
		if o.Mode != "" && o.Mode != envelope.Raw {
			attrs := got.User.Attributes
			if attrs == nil {
				attrs = map[string]any{"id": got.User.ID}
			}
			payload["user"] = attrs
		}
		wrapped, res := o.wrapOK(r, payload)
		if res != nil {
			return res
		}
		if !o.Tokens.usesBody() {
			stripRefresh(wrapped, got.Pair.RefreshToken)
		}
		return o.Tokens.Attach(r.Context(), jsonResponse(http.StatusOK, wrapped), got.Pair)
	}
}
