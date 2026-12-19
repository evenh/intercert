//go:build !windows

package output

// platformFactories returns no types. windows-store needs Windows.
func platformFactories() map[string]factory {
	return nil
}
