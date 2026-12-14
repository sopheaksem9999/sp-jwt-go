// Package commands holds the sp-jwt console commands. It imports no root
// package; the root wires its settings in through Current.
package commands

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.laravel.com/console"

	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// Current describes the configured key setup, read lazily because Register
// does not run before the command and these values are only needed for hints.
type Current struct {
	Algorithm     string
	ActiveKID     string
	PublicKeyPath string
	Previous      []string
	PreviousPaths []string // "kid=path"
}

var kidPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Keys generates, rotates, retires or revokes signing keys (PHP: sp-jwt-auth:keys).
// It writes key files only; it never touches .env, it prints the lines to set.
type Keys struct {
	Current func() Current

	generate, rotate, retire, revoke, force bool
	kid, algorithm, path                    string
	compromised, pem, writeEnv, noWriteEnv  bool
}

func (*Keys) Name() string      { return "sp-jwt:keys" }
func (*Keys) Aliases() []string { return []string{"sp-jwt-auth:keys"} }
func (*Keys) Description() string {
	return "Generate or describe JWT signing key lifecycle changes."
}

func (k *Keys) Flags(f *flag.FlagSet) {
	f.BoolVar(&k.generate, "generate", false, "Generate a new signing key pair")
	f.BoolVar(&k.rotate, "rotate", false, "Generate a new key pair and print the env changes that retire the active key")
	f.BoolVar(&k.retire, "retire", false, "Print how to retire --kid (its tokens stay valid until they expire)")
	f.BoolVar(&k.revoke, "revoke", false, "Print how to revoke --kid (tokens signed with it are rejected)")
	f.BoolVar(&k.force, "force", false, "Replace existing key files instead of refusing")
	f.StringVar(&k.kid, "kid", "", "Key identifier (default: YYYY-MM-<random>); required for --retire and --revoke")
	f.BoolVar(&k.compromised, "compromised", false, "Accepted for PHP compatibility; --revoke always means compromised")
	f.StringVar(&k.algorithm, "algorithm", "", "Signing algorithm (default: the configured one, else RS256)")
	f.StringVar(&k.path, "path", "storage", "Directory for the key files, relative to the working directory")
	f.BoolVar(&k.pem, "pem", false, "Use the .pem extension instead of .key")
	f.BoolVar(&k.writeEnv, "write-env", false, "Accepted for PHP compatibility; .env is never modified, the lines are printed")
	f.BoolVar(&k.noWriteEnv, "no-write-env", false, "Accepted for PHP compatibility; .env is never modified")
}

func (k *Keys) Run(_ context.Context, c *console.Console) error {
	cur := Current{}
	if k.Current != nil {
		cur = k.Current()
	}
	switch {
	case k.generate || k.rotate:
		return k.write(c, cur)
	case k.retire:
		if err := k.needKID(); err != nil {
			return err
		}
		c.Linef("Remove [%s] from the active key and add it to SP_JWT_PREVIOUS_KIDS (with its public key in SP_JWT_PREVIOUS_KEY_PATHS).", k.kid)
		c.Line("Tokens signed with a retired key remain valid until they expire.")
		return nil
	case k.revoke:
		if err := k.needKID(); err != nil {
			return err
		}
		c.Linef("Add [%s] to SP_JWT_COMPROMISED_KIDS immediately.", k.kid)
		c.Line("Tokens signed with it are rejected and the key is removed from the JWKS.")
		return nil
	}
	return errors.New("choose --generate, --rotate, --retire, or --revoke")
}

func (k *Keys) needKID() error {
	if k.kid == "" {
		return errors.New("--kid is required")
	}
	if !kidPattern.MatchString(k.kid) {
		return errors.New("--kid may only contain letters, digits, '.', '_' and '-'")
	}
	return nil
}

func (k *Keys) write(c *console.Console, cur Current) error {
	kid := k.kid
	if kid == "" {
		var err error
		if kid, err = newKID(); err != nil {
			return err
		}
	}
	if !kidPattern.MatchString(kid) {
		return errors.New("--kid may only contain letters, digits, '.', '_' and '-'")
	}
	algName := k.algorithm
	if algName == "" {
		algName = cur.Algorithm
	}
	if algName == "" {
		algName = string(signing.RS256)
	}
	alg, err := signing.ParseAlgorithm(algName)
	if err != nil {
		return errors.New("unsupported --algorithm (use RS256, RS384, RS512, ES256, ES384 or EdDSA)")
	}
	rel, err := safeRelative(k.path)
	if err != nil {
		return err
	}
	ext := "key"
	if k.pem {
		ext = "pem"
	}
	privRel := filepath.Join(rel, fmt.Sprintf("jwt-private-%s.%s", kid, ext))
	pubRel := filepath.Join(rel, fmt.Sprintf("jwt-public-%s.%s", kid, ext))

	if !k.force {
		for _, p := range []string{privRel, pubRel} {
			if _, err := os.Lstat(p); err == nil {
				return errors.New("key files already exist for this key id; use --force to replace them or choose another --kid")
			}
		}
	}
	if err := os.MkdirAll(rel, 0o700); err != nil {
		return errors.New("unable to create the key directory")
	}
	privPEM, pubPEM, err := signing.GenerateKeyPair(alg)
	if err != nil {
		return errors.New("unable to generate the key pair")
	}
	if err := k.put(privRel, privPEM); err != nil {
		return err
	}
	if err := k.put(pubRel, pubPEM); err != nil {
		if !k.force {
			_ = os.Remove(privRel)
		}
		return err
	}

	c.Infof("Generated key pair for kid [%s].", kid)
	c.Linef("  Private: %s", privRel)
	c.Linef("  Public:  %s", pubRel)
	c.Line("")
	c.Line("Set these in your .env (.env is never modified by this command):")
	c.Linef("SP_JWT_ALGORITHM=%s", alg)
	c.Linef("SP_JWT_ACTIVE_KID=%s", kid)
	c.Linef("SP_JWT_PRIVATE_KEY_PATH=%s", filepath.ToSlash(privRel))
	c.Linef("SP_JWT_PUBLIC_KEY_PATH=%s", filepath.ToSlash(pubRel))
	if k.rotate {
		prev := append([]string{}, cur.Previous...)
		paths := append([]string{}, cur.PreviousPaths...)
		if cur.ActiveKID != "" {
			prev = append(prev, cur.ActiveKID)
			if cur.PublicKeyPath != "" {
				paths = append(paths, cur.ActiveKID+"="+cur.PublicKeyPath)
			}
		}
		c.Linef("SP_JWT_PREVIOUS_KIDS=%s", strings.Join(prev, ","))
		if len(paths) > 0 {
			c.Linef("SP_JWT_PREVIOUS_KEY_PATHS=%s", strings.Join(paths, ","))
		}
		c.Line("Tokens signed with the previous key stay valid until they expire.")
	} else {
		c.Line("Ensure SP_JWT_REFRESH_HASH_KEY is set to a long random secret.")
	}
	return nil
}

// put writes data to a new 0600 file (O_CREATE|O_EXCL, so it never follows or
// overwrites an existing file). With --force it replaces atomically via a
// temporary file created the same way.
func (k *Keys) put(path string, data []byte) error {
	target := path
	if k.force {
		suffix, err := randomHex(6)
		if err != nil {
			return err
		}
		target = path + ".tmp-" + suffix
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("unable to write the key files")
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(target)
		return errors.New("unable to write the key files")
	}
	if k.force {
		if err := os.Rename(target, path); err != nil {
			_ = os.Remove(target)
			return errors.New("unable to write the key files")
		}
	}
	return nil
}

// safeRelative cleans p and refuses anything absolute or leaving the working directory.
func safeRelative(p string) (string, error) {
	clean := filepath.Clean(p)
	if p == "" || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("--path must be a relative directory inside the working directory")
	}
	return clean, nil
}

func newKID() (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		b[i] = chars[n.Int64()]
	}
	return time.Now().UTC().Format("2006-01") + "-" + string(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}
