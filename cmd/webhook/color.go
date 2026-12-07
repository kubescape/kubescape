package webhook

import (
	"io"
	"os"
	"strings"

	"github.com/jwalton/gchalk"
	"github.com/mattn/go-isatty"
)

var (
	isTerminal       = isatty.IsTerminal
	isCygwinTerminal = isatty.IsCygwinTerminal
)

func shouldColor(w io.Writer) bool {
	if val, set := os.LookupEnv("NO_COLOR"); set && val != "" {
		return false
	}
	if val, set := os.LookupEnv("FORCE_COLOR"); set {
		return val != "0" && val != ""
	}
	if gchalk.GetLevel() == gchalk.LevelNone {
		return false
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	if f, ok := w.(*os.File); ok {
		return isTerminal(f.Fd()) || isCygwinTerminal(f.Fd())
	}
	return false
}

