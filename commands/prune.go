package commands

import (
	"context"
	"flag"
	"fmt"

	"go.laravel.com/console"
)

// Prune deletes stale access and refresh token rows (PHP: sp-jwt-auth:prune).
type Prune struct {
	Prune func(ctx context.Context, expiredDays, revokedDays, chunk int, dryRun bool) (int, error)

	expired, revoked, chunk int
	dryRun                  bool
}

func (*Prune) Name() string      { return "sp-jwt:prune" }
func (*Prune) Aliases() []string { return []string{"sp-jwt-auth:prune"} }
func (*Prune) Description() string {
	return "Delete expired and revoked JWT token records outside the retention window."
}

// The numeric options are read like PHP's (int): text that is no number is 0.
func (p *Prune) Flags(f *flag.FlagSet) {
	p.expired, p.revoked, p.chunk = 30, 30, 1000
	f.Func("expired-days", "Delete tokens that expired more than this many days ago (default 30)", func(v string) error {
		p.expired = lenientInt(v)
		return nil
	})
	f.Func("revoked-days", "Delete tokens that were revoked more than this many days ago (default 30)", func(v string) error {
		p.revoked = lenientInt(v)
		return nil
	})
	f.Func("chunk", "Rows deleted per batch (default 1000)", func(v string) error {
		p.chunk = lenientInt(v)
		return nil
	})
	f.BoolVar(&p.dryRun, "dry-run", false, "Report how many token records would be deleted without deleting")
}

func (p *Prune) Run(ctx context.Context, c *console.Console) error {
	n, err := p.Prune(ctx, p.expired, p.revoked, max(1, p.chunk), p.dryRun)
	if err != nil {
		return err
	}
	verb := "Pruned"
	if p.dryRun {
		verb = "Would prune"
	}
	c.Line(fmt.Sprintf("%s %d token records.", verb, n))
	return nil
}
