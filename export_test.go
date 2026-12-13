package spjwt

// SetArgs replaces the process arguments seen by Register; returns a restore.
func SetArgs(args ...string) func() {
	old := argsFunc
	argsFunc = func() []string { return args }
	return func() { argsFunc = old }
}
