package fixhandler

import "strings"

// NormalizeControlID returns the canonical form used to compare control IDs
// across fix selection and MCP remediation accounting.
//
// Whitespace is trimmed and letters are uppercased. Numeric "C-<digits>"
// identifiers are canonicalized to at least four zero-padded digits so
// differently padded forms (for example "c-13", "C-13", "C-013", "C-0013", and
// "C-00013") match identically ("C-0013"), while numbers of 5+ digits keep
// their significant digits (for example "C-10000"). Non-numeric or differently
// prefixed identifiers (for example "CIS-3.1.1" or "CUSTOM-01") are compared
// case-insensitively after trimming without altering their digits.
func NormalizeControlID(id string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !strings.HasPrefix(id, "C-") {
		return id
	}
	digits := id[2:]
	if digits == "" {
		return id
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return id
		}
	}
	trimmed := strings.TrimLeft(digits, "0")
	if trimmed == "" {
		trimmed = "0"
	}
	if len(trimmed) < 4 {
		return "C-" + strings.Repeat("0", 4-len(trimmed)) + trimmed
	}
	return "C-" + trimmed
}

// controlSelector decides which failed controls a fix run remediates. A nil
// include set selects every control; skip always wins over include, matching
// the scan-side --include-controls/--skip-controls precedence.
type controlSelector struct {
	include map[string]struct{}
	skip    map[string]struct{}
}

func newControlSelector(include, skip []string) controlSelector {
	return controlSelector{
		include: normalizeControlIDs(include),
		skip:    normalizeControlIDs(skip),
	}
}

func normalizeControlIDs(ids []string) map[string]struct{} {
	if len(ids) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if token := NormalizeControlID(id); token != "" {
			set[token] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func (cs controlSelector) selects(controlID string) bool {
	token := NormalizeControlID(controlID)
	if _, skipped := cs.skip[token]; skipped {
		return false
	}
	if cs.include == nil {
		return true
	}
	_, included := cs.include[token]
	return included
}

// skipped reports whether the control was named in the skip list. A skipped
// control must stay out of the plan entirely, even as the fix of another one.
func (cs controlSelector) skipped(controlID string) bool {
	_, skipped := cs.skip[NormalizeControlID(controlID)]
	return skipped
}

func (cs controlSelector) active() bool {
	return cs.include != nil || cs.skip != nil
}

func (cs controlSelector) describe() string {
	switch {
	case cs.include != nil && cs.skip != nil:
		return "--include-controls/--skip-controls"
	case cs.include != nil:
		return "--include-controls"
	default:
		return "--skip-controls"
	}
}
