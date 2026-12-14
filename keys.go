package spjwt

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/sopheaksem9999/sp-jwt-go/commands"
	"github.com/sopheaksem9999/sp-jwt-go/signing"
)

// Keys returns the key repository, loading the configured key files on first
// use (Register stays free of file and database I/O). A load failure is cached
// until the next Register and never contains a key or a file path.
func (p *Package) Keys() (*signing.Repository, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded {
		p.repo, p.repoErr = loadRepository(p.cfg)
		p.loaded = true
	}
	return p.repo, p.repoErr
}

func (p *Package) currentKeys() commands.Current {
	p.mu.Lock()
	defer p.mu.Unlock()
	return commands.Current{
		Algorithm: p.cfg.Algorithm, ActiveKID: p.cfg.ActiveKID, PublicKeyPath: p.cfg.PublicKeyPath,
		Previous: p.cfg.PreviousKIDs, PreviousPaths: p.cfg.PreviousKeyPaths,
	}
}

func jwksPath(route string) string {
	return "/" + strings.TrimLeft(route, "/")
}

func loadRepository(cfg Config) (*signing.Repository, error) {
	active := signing.Entry{KID: cfg.ActiveKID}
	var err error
	if active.PrivatePEM, err = pemSource(cfg.PrivateKey, cfg.PrivateKeyPath, "SP_JWT_PRIVATE_KEY_PATH"); err != nil {
		return nil, err
	}
	if active.PublicPEM, err = pemSource(cfg.PublicKey, cfg.PublicKeyPath, "SP_JWT_PUBLIC_KEY_PATH"); err != nil {
		return nil, err
	}
	entries := []signing.Entry{active}
	for _, item := range cfg.PreviousKeyPaths {
		kid, path, ok := strings.Cut(item, "=")
		if !ok || kid == "" || path == "" {
			return nil, errors.New("sp-jwt: SP_JWT_PREVIOUS_KEY_PATHS entries must look like kid=path")
		}
		pub, err := pemSource("", path, "SP_JWT_PREVIOUS_KEY_PATHS")
		if err != nil {
			return nil, err
		}
		entries = append(entries, signing.Entry{KID: kid, PublicPEM: pub})
	}
	repo, err := signing.NewRepository(signing.Options{
		Algorithm: cfg.Algorithm, ActiveKID: cfg.ActiveKID,
		Previous: cfg.PreviousKIDs, Compromised: cfg.CompromisedKIDs, Entries: entries,
	})
	if err != nil {
		return nil, fmt.Errorf("sp-jwt: the signing keys are invalid: %w", err)
	}
	return repo, nil
}

// pemSource returns the inline PEM (with literal "\n" expanded) or the file
// contents. The error names the config key only, never the path.
func pemSource(inline, path, key string) ([]byte, error) {
	if inline != "" {
		return []byte(strings.ReplaceAll(inline, `\n`, "\n")), nil
	}
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sp-jwt: %s could not be read", key)
	}
	return b, nil
}
