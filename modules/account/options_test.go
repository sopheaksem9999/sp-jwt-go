package account_test

import (
	"testing"

	"github.com/sopheaksem9999/sp-jwt-go/modules/account"
	"github.com/sopheaksem9999/sp-jwt-go/store/memory"
)

func TestNewValidatesItsOptions(t *testing.T) {
	m, _ := memory.New("testing")
	if _, err := account.New(account.Options{}); err == nil {
		t.Fatal("no store and no hasher must be refused")
	}
	if _, err := account.New(account.Options{Store: m}); err == nil {
		t.Fatal("no hasher must be refused")
	}
	e := newEnv(t, "memory", "integer", func(o *account.Options) { o.ResetMaxAttempts = 1000 })
	d, _ := e.svc.Reset.CreateResetToken(e.ctx, e.subject(1), "a@example.test", nil)
	if rec, _ := e.st.FindPasswordReset(e.ctx, d.TokenID); rec.MaxAttempts != 255 {
		t.Fatalf("max_attempts must be capped at the PHP tinyint (255), got %d", rec.MaxAttempts)
	}
}
