//go:build windows

package termcolor

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

var (
	getConsoleMode = windows.GetConsoleMode
	setConsoleMode = windows.SetConsoleMode
	getFileType    = windows.GetFileType
)

// supportsVirtualTerminal reports whether ANSI escape sequences can be emitted
// to standard output on Windows.
func supportsVirtualTerminal() bool {
	if os.Stdout == nil {
		return false
	}
	return supportsVirtualTerminalHandle(windows.Handle(os.Stdout.Fd()))
}

func supportsVirtualTerminalWriter(w io.Writer) bool {
	if f := unwrapFile(w); f != nil {
		return supportsVirtualTerminalHandle(windows.Handle(f.Fd()))
	}
	return virtualTerminal()
}

func unwrapFile(w io.Writer) *os.File {
	for i := 0; i < maxUnwrap && w != nil; i++ {
		if f, ok := w.(*os.File); ok {
			return f
		}
		u, ok := w.(interface{ Unwrap() io.Writer })
		if !ok {
			break
		}
		w = u.Unwrap()
	}
	return nil
}

// supportsVirtualTerminalHandle distinguishes consoles (requiring virtual
// terminal processing to be already enabled or enableable via SetConsoleMode)
// from redirected pipe/disk handles (where GetConsoleMode returns
// ERROR_INVALID_HANDLE and forced ANSI escapes are preserved). Legacy consoles
// where SetConsoleMode fails and non-console character devices return false so
// raw escape sequences are never emitted.
func supportsVirtualTerminalHandle(handle windows.Handle) bool {
	var mode uint32
	if err := getConsoleMode(handle, &mode); err != nil {
		if errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			fileType, ftErr := getFileType(handle)
			return ftErr == nil && (fileType == windows.FILE_TYPE_PIPE || fileType == windows.FILE_TYPE_DISK)
		}
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	return setConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
