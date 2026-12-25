package telemetry

import (
	"errors"
	"strings"
)

// traceTexter is an error with a text for traces that differs from the one for
// the command line, because that one names things that must not be exported.
type traceTexter interface {
	error
	TraceText() string
}

// TraceError returns the error to record on a span for err: err itself, or, when
// it includes an error with a TraceText method, one with that text in its place.
func TraceError(err error) error {
	var private traceTexter
	if !errors.As(err, &private) {
		return err
	}
	return errors.New(traceErrorText(err))
}

func traceErrorText(err error) string {
	if private, ok := err.(traceTexter); ok {
		return private.TraceText()
	}
	var private traceTexter
	if !errors.As(err, &private) {
		return err.Error()
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var parts []string
		for _, part := range joined.Unwrap() {
			if part != nil {
				parts = append(parts, traceErrorText(part))
			}
		}
		return strings.Join(parts, "\n")
	}
	// Text wrapped around such an error repeats it, so it is left out.
	if inner := errors.Unwrap(err); inner != nil {
		return traceErrorText(inner)
	}
	return private.TraceText()
}
