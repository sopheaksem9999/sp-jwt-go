package commands

import (
	"context"
	"encoding/json"
	"errors"
	"flag"

	"go.laravel.com/console"
)

// Report is the outcome of the setup checks. Messages name configuration keys
// and never a configured value.
type Report struct {
	Errors   []string
	Warnings []string
}

// Validate checks the package setup (PHP: sp-jwt-auth:validate). It runs without
// the strict startup checks, so it works on a half-configured app and reports
// every problem instead of stopping at the first. Exit 1 on errors, 0 when
// there are only warnings.
type Validate struct {
	Report func(ctx context.Context) Report

	asJSON, fix bool
}

func (*Validate) Name() string      { return "sp-jwt:validate" }
func (*Validate) Aliases() []string { return []string{"sp-jwt-auth:validate"} }
func (*Validate) Description() string {
	return "Validate the sp-jwt setup (settings, keys, hash key, envelopes)."
}

func (v *Validate) Flags(f *flag.FlagSet) {
	f.BoolVar(&v.asJSON, "json", false, "Print a machine-readable JSON report")
	f.BoolVar(&v.fix, "fix", false, "Accepted for PHP compatibility; there is nothing to publish (run migrate for the tables)")
}

func (v *Validate) Run(ctx context.Context, c *console.Console) error {
	rep := v.Report(ctx)
	failed := len(rep.Errors) > 0

	if v.asJSON {
		doc := struct {
			Status   string   `json:"status"`
			Errors   []string `json:"errors"`
			Warnings []string `json:"warnings"`
		}{Status: "ok", Errors: nonNil(rep.Errors), Warnings: nonNil(rep.Warnings)}
		if failed {
			doc.Status = "error"
		}
		out, err := json.MarshalIndent(doc, "", "    ")
		if err != nil {
			return err
		}
		c.Line(string(out))
	} else {
		for _, w := range rep.Warnings {
			c.Warn(w)
		}
		for _, e := range rep.Errors {
			c.Error(e)
		}
		if !failed {
			c.Line("sp-jwt-go setup looks valid.")
		}
	}
	if failed {
		return errors.New("the sp-jwt setup has errors")
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
