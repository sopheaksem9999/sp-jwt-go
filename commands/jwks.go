package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"

	"go.laravel.com/console"

	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// JWKS prints or writes the public JWKS document (PHP: sp-jwt-auth:jwks).
type JWKS struct {
	Repository func() (*signing.Repository, error)

	output     string
	pretty     bool
	activeOnly bool
}

func (*JWKS) Name() string        { return "sp-jwt:jwks" }
func (*JWKS) Aliases() []string   { return []string{"sp-jwt-auth:jwks"} }
func (*JWKS) Description() string { return "Print or write the sp-jwt public JWKS document." }

func (j *JWKS) Flags(f *flag.FlagSet) {
	f.StringVar(&j.output, "output", "", "Write the document to this file instead of printing it")
	f.BoolVar(&j.pretty, "pretty", false, "Pretty-print the JSON")
	f.BoolVar(&j.activeOnly, "active-only", false, "Publish only the active key")
}

func (j *JWKS) Run(_ context.Context, c *console.Console) error {
	repo, err := j.Repository()
	if err != nil {
		return err
	}
	doc, err := signing.FormatJWKS(repo.PublicKeys(j.activeOnly))
	if err != nil {
		return err
	}
	if j.pretty {
		var buf bytes.Buffer
		if err := json.Indent(&buf, doc, "", "    "); err != nil {
			return err
		}
		doc = buf.Bytes()
	}
	if j.output != "" {
		if err := os.WriteFile(j.output, doc, 0o644); err != nil { // public data
			return errors.New("unable to write the JWKS file")
		}
		return nil
	}
	c.Line(string(doc))
	return nil
}
