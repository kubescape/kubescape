package version

import (
	"github.com/jwalton/gchalk"
)

// colorBuilder returns a *gchalk.Builder configured for the requested color state.
// When colored is true, it ensures the builder has an active color level even if
// gchalk's global detection disabled colors at startup due to an empty NO_COLOR="",
// provided the terminal supports virtual-terminal/ANSI sequences.
func colorBuilder(colored bool) *gchalk.Builder {
	if !colored {
		return gchalk.New(gchalk.ForceLevel(gchalk.LevelNone))
	}
	level := gchalk.GetLevel()
	if level <= gchalk.LevelNone && supportsVirtualTerminal() {
		level = gchalk.LevelBasic
	}
	return gchalk.New(gchalk.ForceLevel(level))
}
