package spjwt

import "github.com/sopheaksem9999/sp-jwt-go/internal/args"

// SetArgs replaces the process arguments seen by Register; returns a restore.
func SetArgs(a ...string) func() { return args.Set(a...) }
