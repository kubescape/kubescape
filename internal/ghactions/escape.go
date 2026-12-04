// Package ghactions provides helpers for safely formatting GitHub Actions workflow commands.
package ghactions

import "strings"

// StripControlChars removes non-printable ASCII control characters (except tab,
// CR, and LF) and DEL to prevent workflow command truncation or terminal escape
// injection (CWE-150).
func StripControlChars(s string) string {
	hasControl := false
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			hasControl = true
			break
		}
	}
	if !hasControl {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// EscapeWorkflowData removes unsafe control characters and escapes %, CR, and LF
// for the message body of a GitHub Actions workflow command.
func EscapeWorkflowData(s string) string {
	s = StripControlChars(s)
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

// EscapeWorkflowProperty sanitizes and escapes a GitHub Actions workflow-command
// property value, additionally masking ',' and ':' delimiters.
func EscapeWorkflowProperty(s string) string {
	s = EscapeWorkflowData(s)
	s = strings.ReplaceAll(s, ",", "%2C")
	s = strings.ReplaceAll(s, ":", "%3A")
	return s
}
