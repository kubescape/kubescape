//go:build !windows

package termcolor

import "io"

// supportsVirtualTerminal returns true on non-Windows platforms where ANSI
// sequences are handled natively by terminal emulators.
func supportsVirtualTerminal() bool {
	return true
}

func supportsVirtualTerminalWriter(io.Writer) bool {
	return virtualTerminal()
}
