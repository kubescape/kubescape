//go:build !windows

package termcolor

// supportsVirtualTerminal returns true on non-Windows platforms where ANSI
// sequences are handled natively by terminal emulators.
func supportsVirtualTerminal() bool {
	return true
}
