// Package args holds the process arguments Register inspects to decide which
// commands run without the strict startup checks. Tests replace Func.
package args

import "os"

// Func returns the process arguments after the program name.
var Func = func() []string { return os.Args[1:] }

// Set replaces Func and returns a restore.
func Set(a ...string) func() {
	old := Func
	Func = func() []string { return a }
	return func() { Func = old }
}
