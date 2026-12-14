package totp_test

import (
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/totp"
)

// RFC 4226 appendix D: secret "12345678901234567890", counters 0..9.
func TestHOTPVectorsRFC4226(t *testing.T) {
	secret := totp.Base32Encode([]byte("12345678901234567890"))
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		got, err := totp.Code(secret, int64(i), 6)
		if err != nil || got != w {
			t.Errorf("counter %d = %q, %v; want %q", i, got, err, w)
		}
	}
}

// RFC 6238 appendix B, SHA1, 8 digits, period 30.
func TestTOTPVectorsRFC6238(t *testing.T) {
	secret := totp.Base32Encode([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		got, err := totp.Code(secret, totp.Step(unix, 30), 8)
		if err != nil || got != want {
			t.Errorf("t=%d = %q, %v; want %q", unix, got, err, want)
		}
	}
}

func TestDigitsAreClampedLikePHP(t *testing.T) {
	secret := totp.Base32Encode([]byte("12345678901234567890"))
	for in, want := range map[int]int{-5: 6, 0: 6, 5: 6, 6: 6, 8: 8, 10: 10, 11: 10, 99: 10} {
		if totp.ClampDigits(in) != want {
			t.Errorf("ClampDigits(%d) = %d, want %d", in, totp.ClampDigits(in), want)
		}
		got, err := totp.Code(secret, 1, in)
		if err != nil || len(got) != want {
			t.Errorf("Code digits %d = %q, %v; want length %d", in, got, err, want)
		}
	}
}

func TestStepFloorsAndTreatsBadPeriodAsOne(t *testing.T) {
	if totp.Step(59, 30) != 1 || totp.Step(60, 30) != 2 || totp.Step(90, 0) != 90 || totp.Step(90, -3) != 90 {
		t.Fatal("Step is wrong")
	}
}

func TestBase32RoundTripAndPHPLeniency(t *testing.T) {
	for _, raw := range []string{"", "f", "fo", "foo", "foob", "fooba", "foobar"} {
		enc := totp.Base32Encode([]byte(raw))
		if strings.Contains(enc, "=") {
			t.Errorf("%q: encoded with padding: %s", raw, enc)
		}
		if raw == "" {
			continue
		}
		dec, err := totp.Base32Decode(enc)
		if err != nil || string(dec) != raw {
			t.Errorf("%q round trip = %q, %v", raw, dec, err)
		}
	}
	if enc := totp.Base32Encode([]byte("foobar")); enc != "MZXW6YTBOI" {
		t.Errorf("RFC 4648 vector: %s", enc)
	}
	dec, err := totp.Base32Decode("mzxw 6ytb-oi==")
	if err != nil || string(dec) != "foobar" {
		t.Errorf("lenient decode = %q, %v", dec, err)
	}
	for _, bad := range []string{"", "   ", "====", "MZXW1", "MZ$W"} {
		if _, err := totp.Base32Decode(bad); err == nil {
			t.Errorf("%q should not decode", bad)
		}
	}
}

func TestRandomSecretIs32Base32Chars(t *testing.T) {
	a, err := totp.RandomSecret()
	b, _ := totp.RandomSecret()
	if err != nil || len(a) != 32 || a == b {
		t.Fatalf("RandomSecret = %q, %q, %v", a, b, err)
	}
	if raw, err := totp.Base32Decode(a); err != nil || len(raw) != 20 {
		t.Fatalf("decodes to %d bytes, %v", len(raw), err)
	}
}

func TestURIMatchesPHP(t *testing.T) {
	got := totp.URI("JBSWY3DPEHPK3PXP", "a b@x.test", "My App", 6, 30)
	want := "otpauth://totp/My%20App:a%20b%40x.test?secret=JBSWY3DPEHPK3PXP&issuer=My%20App&algorithm=SHA1&digits=6&period=30"
	if got != want {
		t.Fatalf("URI = %s\nwant  %s", got, want)
	}
}

func TestMatchWindowAndReplayRule(t *testing.T) {
	secret := totp.Base32Encode([]byte("12345678901234567890"))
	now := int64(1_000_000_000)
	cur := totp.Step(now, 30)
	code := func(step int64) string { c, _ := totp.Code(secret, step, 6); return c }
	last := func(v int64) *int64 { return &v }

	for _, tc := range []struct {
		name string
		step int64
		last *int64
		ok   bool
	}{
		{"current", cur, nil, true},
		{"one behind", cur - 1, nil, true},
		{"one ahead", cur + 1, nil, true},
		{"two behind is outside", cur - 2, nil, false},
		{"two ahead is outside", cur + 2, nil, false},
		{"equal to last used is a replay", cur, last(cur), false},
		{"older than last used is a replay", cur - 1, last(cur), false},
		{"newer than last used passes", cur + 1, last(cur), true},
	} {
		step, ok, err := totp.Match(secret, code(tc.step), now, 30, 6, 1, tc.last)
		if err != nil || ok != tc.ok || (ok && step != tc.step) {
			t.Errorf("%s: step=%d ok=%v err=%v", tc.name, step, ok, err)
		}
	}
	// spaces inside the code are ignored; a wider window reaches further
	if _, ok, _ := totp.Match(secret, code(cur)[:3]+" "+code(cur)[3:], now, 30, 6, 1, nil); !ok {
		t.Error("a code with a space was refused")
	}
	if _, ok, _ := totp.Match(secret, code(cur-3), now, 30, 6, 3, nil); !ok {
		t.Error("window 3 should accept 3 steps back")
	}
	if _, ok, _ := totp.Match(secret, code(cur), now, 30, 6, -4, nil); !ok {
		t.Error("a negative window means 0: the current step must still pass")
	}
	if _, ok, _ := totp.Match(secret, "12345", now, 30, 6, 1, nil); ok {
		t.Error("a short code matched")
	}
	if _, _, err := totp.Match("not base32!", "123456", now, 30, 6, 1, nil); err == nil {
		t.Error("a bad secret must be an error")
	}
}

func TestMatchPicksTheNewestCollidingStep(t *testing.T) {
	// two steps of one window can produce the same code; the newest wins like PHP's loop
	secret := totp.Base32Encode([]byte("12345678901234567890"))
	cur := int64(5000)
	var a, b int64 = -1, -1
	for s := int64(0); s < 200000 && a < 0; s++ {
		ca, _ := totp.Code(secret, s, 6)
		cb, _ := totp.Code(secret, s+1, 6)
		if ca == cb {
			a, b = s, s+1
		}
	}
	if a < 0 {
		t.Skip("no adjacent collision found")
	}
	code, _ := totp.Code(secret, a, 6)
	step, ok, _ := totp.Match(secret, code, b*30, 30, 6, 1, nil)
	if !ok || step != b {
		t.Fatalf("step=%d ok=%v, want newest %d (cur %d, hex %s)", step, ok, b, cur, hex.EncodeToString([]byte(fmt.Sprint(a))))
	}
}

func TestPackageImportsNothingOutsideTheStandardLibrary(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep != "github.com/sopheaksem9999/sp-jwt-go/totp" && strings.Contains(dep, ".") && strings.Contains(strings.SplitN(dep, "/", 2)[0], ".") {
			t.Errorf("totp depends on %s; it must be pure stdlib", dep)
		}
	}
}
