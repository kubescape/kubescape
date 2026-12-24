// Package xmlsafe removes characters that XML 1.0 documents may not contain.
package xmlsafe

import "strings"

// IsIllegalChar reports whether XML 1.0 forbids r. XML 1.0 permits U+007F (DEL)
// within the [#x20-#xD7FF] range, but forbids non-whitespace C0 controls (< 0x20)
// and noncharacters U+FFFE / U+FFFF.
func IsIllegalChar(r rune) bool {
	return (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0xfffe || r == 0xffff
}

// Sanitize strips the characters IsIllegalChar reports from s. This prevents
// malformed XML output that breaks downstream CI/CD parsers (CWE-150).
func Sanitize(s string) string {
	if s == "" {
		return s
	}
	hasIllegal := false
	for _, r := range s {
		if IsIllegalChar(r) {
			hasIllegal = true
			break
		}
	}
	if !hasIllegal {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if IsIllegalChar(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
