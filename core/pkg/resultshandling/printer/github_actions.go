package printer

import "strings"

var (
	workflowDataReplacer = strings.NewReplacer(
		"%", "%25",
		"\r", "%0D",
		"\n", "%0A",
	)
	workflowPropertyReplacer = strings.NewReplacer(
		"%", "%25",
		"\r", "%0D",
		"\n", "%0A",
		",", "%2C",
		":", "%3A",
	)
)

// StripWorkflowControls removes non-printable ASCII control characters (except
// tab, CR, and LF) and DEL to prevent GitHub Actions workflow command
// truncation or terminal escape injection (CWE-150).
func StripWorkflowControls(s string) string {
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

// EscapeWorkflowData sanitizes and escapes the message portion of a GitHub
// Actions workflow command, stripping disallowed control bytes and escaping
// %, CR, and LF.
func EscapeWorkflowData(s string) string {
	return workflowDataReplacer.Replace(StripWorkflowControls(s))
}

// EscapeWorkflowProperty sanitizes and escapes a GitHub Actions
// workflow-command property value, additionally escaping ',' and ':' property
// delimiters.
func EscapeWorkflowProperty(s string) string {
	return workflowPropertyReplacer.Replace(StripWorkflowControls(s))
}
