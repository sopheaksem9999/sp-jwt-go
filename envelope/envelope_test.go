package envelope_test

import (
	"reflect"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/envelope"
)

type acme struct{}

func (acme) Wrap(p map[string]any) map[string]any { return map[string]any{"acme": p} }

func TestRawAndLaravelWrapSuccessOnly(t *testing.T) {
	payload := map[string]any{"access_token": "x"}
	for _, mode := range []string{"", "raw"} {
		got, err := envelope.Wrap(payload, mode, nil)
		if err != nil || !reflect.DeepEqual(got, payload) {
			t.Fatalf("mode %q: %v %v", mode, got, err)
		}
	}
	got, err := envelope.Wrap(payload, "laravel", nil)
	if err != nil || !reflect.DeepEqual(got, map[string]any{"data": payload}) {
		t.Fatalf("laravel: %v %v", got, err)
	}
	for _, mode := range []string{"", "raw", "laravel"} {
		if b := envelope.ErrorBody(401, "Unauthenticated.", mode); !reflect.DeepEqual(b, map[string]any{"message": "Unauthenticated."}) {
			t.Fatalf("mode %q failure must stay plain, got %v", mode, b)
		}
	}
}

func TestCustomEnvelopeFromRegistry(t *testing.T) {
	reg := envelope.NewRegistry()
	if err := reg.Register("acme", acme{}); err != nil {
		t.Fatal(err)
	}
	got, err := envelope.Wrap(map[string]any{"a": 1}, "acme", reg)
	if err != nil || !reflect.DeepEqual(got, map[string]any{"acme": map[string]any{"a": 1}}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := envelope.Wrap(map[string]any{}, "nope", reg); err == nil {
		t.Fatal("unknown name must be an error")
	}
	if err := reg.Register("raw", acme{}); err == nil {
		t.Fatal("built-in names cannot be replaced")
	}
}

func TestSpLaravelAPIModeIsOptInAndNeverDefault(t *testing.T) {
	for _, mode := range []string{"", "raw", "laravel"} {
		if b := envelope.ErrorBody(401, "m", mode); b["error_code"] != nil {
			t.Fatalf("mode %q leaked an error_code", mode)
		}
	}
	got, _ := envelope.Wrap(map[string]any{"k": 1}, "sp-laravel-api", nil)
	if got["success"] != true || got["error_code"] != 0 {
		t.Fatalf("success shape: %v", got)
	}
	for status, code := range map[int]int{401: 10002, 403: 10008, 400: 10004, 413: 10004, 422: 10004, 500: 10010, 503: 10010} {
		b := envelope.ErrorBody(status, "m", "sp-laravel-api")
		if b["error_code"] != code || b["success"] != false || b["data"] != nil {
			t.Fatalf("status %d: %v", status, b)
		}
	}
}
