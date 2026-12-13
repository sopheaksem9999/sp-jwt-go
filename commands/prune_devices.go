package commands

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"

	"go.laravel.com/console"
)

// PruneDevices removes inactive devices (PHP: sp-jwt-auth:prune-devices).
type PruneDevices struct {
	Prune func(ctx context.Context, inactiveDays, chunk int, dryRun bool) (int, error)
	// DefaultDays is SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS.
	DefaultDays int

	days, chunk       int
	daysSet, chunkSet bool
	dryRun            bool
}

func (*PruneDevices) Name() string      { return "sp-jwt:prune-devices" }
func (*PruneDevices) Aliases() []string { return []string{"sp-jwt-auth:prune-devices"} }
func (*PruneDevices) Description() string {
	return "Delete devices (and their own tokens) that are inactive or were revoked outside the retention window."
}

// The numeric options are read like PHP's (int): text that is no number is 0, then raised to 1.
func (p *PruneDevices) Flags(f *flag.FlagSet) {
	f.Func("inactive-days", "Delete devices not seen for this many days (default: SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS)", func(v string) error {
		p.days, p.daysSet = lenientInt(v), true
		return nil
	})
	f.Func("chunk", "Rows deleted per batch (default 1000)", func(v string) error {
		p.chunk, p.chunkSet = lenientInt(v), true
		return nil
	})
	f.BoolVar(&p.dryRun, "dry-run", false, "Report how many devices would be deleted without deleting")
}

func (p *PruneDevices) Run(ctx context.Context, c *console.Console) error {
	days := p.DefaultDays
	if p.daysSet {
		days = p.days
	}
	chunk := 1000
	if p.chunkSet {
		chunk = p.chunk
	}
	n, err := p.Prune(ctx, max(1, days), max(1, chunk), p.dryRun)
	if err != nil {
		return err
	}
	if p.dryRun {
		c.Line(fmt.Sprintf("Would prune %d devices.", n))
	} else {
		c.Line(fmt.Sprintf("Pruned %d devices.", n))
	}
	return nil
}

// lenientInt is PHP's (int) on a string: the leading integer, else 0.
func lenientInt(v string) int {
	v = strings.TrimSpace(v)
	end := 0
	for i, r := range v {
		if r >= '0' && r <= '9' || (i == 0 && (r == '-' || r == '+')) {
			end = i + 1
			continue
		}
		break
	}
	n, _ := strconv.Atoi(v[:end])
	return n
}
