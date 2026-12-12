// Package termcolor decides whether human-readable output gets ANSI colors, so
// every command reads NO_COLOR, FORCE_COLOR and TERM the same way.
package termcolor

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/jwalton/gchalk"
	"github.com/mattn/go-isatty"
)

// isTerminal, isCygwinTerminal and virtualTerminal are vars so tests can stand
// in for a terminal.
var (
	isTerminal            = isatty.IsTerminal
	isCygwinTerminal      = isatty.IsCygwinTerminal
	virtualTerminal       = supportsVirtualTerminal
	virtualTerminalWriter = supportsVirtualTerminalWriter
)

// maxUnwrap bounds how many writer wrappers Enabled looks through.
const maxUnwrap = 10

// EnvLevel returns the color level that NO_COLOR or FORCE_COLOR sets, and false
// when neither of them decides.
//
// A non-empty NO_COLOR turns color off (https://no-color.org/). FORCE_COLOR
// turns color off for "0" and "false", turns it on for "true" and for other
// integers (2 selects 256 colors, 3 or more true color), and turns it off for
// any other value. Both variables count as unset when they are empty.
func EnvLevel() (gchalk.ColorLevel, bool) {
	if val, set := os.LookupEnv("NO_COLOR"); set && val != "" {
		return gchalk.LevelNone, true
	}

	val, set := os.LookupEnv("FORCE_COLOR")
	if !set || val == "" {
		return gchalk.LevelNone, false
	}
	if strings.EqualFold(val, "true") {
		return gchalk.LevelBasic, true
	}
	if strings.EqualFold(val, "false") {
		return gchalk.LevelNone, true
	}
	n, err := strconv.Atoi(val)
	if err != nil && (!errors.Is(err, strconv.ErrRange) || !isInteger(val)) {
		return gchalk.LevelNone, true
	}
	switch {
	case n == 0:
		return gchalk.LevelNone, true
	case n >= 3:
		return gchalk.LevelAnsi16m, true
	case n == 2:
		return gchalk.LevelAnsi256, true
	default:
		return gchalk.LevelBasic, true
	}
}

// isInteger reports whether s is a decimal integer with an optional sign, of
// any length. strconv.Atoi reports ErrRange for a long value before it reads
// a trailing non-digit, so an overflowing value is checked here.
func isInteger(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "+"), "-")
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Builder returns a gchalk.Builder for output that Enabled decided on.
//
// gchalk sets its global level once at startup and turns color off for any
// NO_COLOR, including an empty one, so styling through the package-level
// gchalk functions can disagree with Enabled. When colored is false the
// builder emits plain text. When colored is true and the terminal handles ANSI
// sequences (or output is redirected to a pipe/disk file on Windows; on Windows
// consoles this turns ANSI processing on if supported), it starts from gchalk's
// level (or basic color if gchalk left color off), and then raises it to the
// level FORCE_COLOR sets if that is higher (gchalk ignores values it cannot
// parse, such as 200). An unsupported console or non-console character device
// gets plain text even if gchalk's global level is already positive.
func Builder(colored bool) *gchalk.Builder {
	return BuilderFor(nil, colored)
}

// BuilderFor behaves like Builder while inspecting w directly when w unwraps to
// an *os.File (falling back to standard output otherwise).
func BuilderFor(w io.Writer, colored bool) *gchalk.Builder {
	if !colored {
		return gchalk.New(gchalk.ForceLevel(gchalk.LevelNone))
	}
	// Check w's capability unconditionally—even when gchalk's global level is
	// already positive from startup stdout—so an unsupported device or console
	// handle (such as NUL or a legacy console) never receives raw ANSI escapes.
	if !virtualTerminalWriter(w) {
		return gchalk.New(gchalk.ForceLevel(gchalk.LevelNone))
	}
	level := gchalk.GetLevel()
	if level <= gchalk.LevelNone {
		level = gchalk.LevelBasic
	}
	if envLevel, ok := EnvLevel(); ok && envLevel > level {
		level = envLevel
	}
	return gchalk.New(gchalk.ForceLevel(level))
}

// Enabled reports whether output written to w should be colored.
//
// A writer in the chain that reports DisableColor() == true gets no color.
// Otherwise NO_COLOR and FORCE_COLOR decide (see EnvLevel), then TERM=dumb
// turns color off, and otherwise only a terminal gets color. Enabled looks
// through writers that implement Unwrap() io.Writer.
func Enabled(w io.Writer) bool {
	for i := 0; i < maxUnwrap && w != nil; i++ {
		if d, ok := w.(interface{ DisableColor() bool }); ok && d.DisableColor() {
			return false
		}
		u, ok := w.(interface{ Unwrap() io.Writer })
		if !ok {
			break
		}
		w = u.Unwrap()
	}

	if level, ok := EnvLevel(); ok {
		return level != gchalk.LevelNone
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	return ok && IsTerminal(f)
}

// IsTerminal reports whether f is a terminal, including a Cygwin or MSYS2
// terminal.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	return isTerminal(f.Fd()) || isCygwinTerminal(f.Fd())
}
