package getter

import (
	"strings"

	"github.com/kubescape/opa-utils/reporthandling"
)

// controlMatcher resolves a user-supplied control identifier against candidate
// controls. It accepts the two identifiers of cautils.ControlIdentifiers (which
// getter cannot import): the Kubescape control ID (ControlID, e.g. "C-0286")
// and, where the control carries one, its framework section number (Control_ID,
// e.g. "CIS-3.1.1"). It also accepts the control name (e.g. "Privileged
// container"), which the scan control help advertises. Matching is
// case-insensitive and ignores surrounding whitespace.
//
// A control ID is unique, so it always wins. A section number or a name is only
// accepted when every control that carries it is the same control; two
// different controls sharing one is reported as ErrControlAmbiguous rather than
// resolved to whichever was seen first.
type controlMatcher struct {
	id       string
	sections []reporthandling.Control // distinct by ControlID; matched by section number or name
}

func newControlMatcher(id string) *controlMatcher {
	return &controlMatcher{id: normalizeControlIdentifier(id)}
}

func normalizeControlIdentifier(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// canonicalControlIDToken returns the zero-padding-collapsed form of a
// Kubescape control ID token (e.g. "c-0013" -> "c-13"). ok is false when the
// normalized token is not a C-<digits> control ID.
func canonicalControlIDToken(id string) (string, bool) {
	if len(id) < 3 || id[0] != 'c' || id[1] != '-' {
		return "", false
	}
	n := id[2:]
	for i := 0; i < len(n); i++ {
		if n[i] < '0' || n[i] > '9' {
			return "", false
		}
	}
	n = strings.TrimLeft(n, "0")
	if n == "" {
		n = "0"
	}
	return "c-" + n, true
}

// offer considers one candidate. It reports true when the candidate's control
// ID is the identifier, in which case the caller can stop searching.
func (m *controlMatcher) offer(control *reporthandling.Control) bool {
	controlIDNorm := normalizeControlIdentifier(control.ControlID)
	if controlIDNorm == m.id {
		return true
	}
	if matchesPaddedControlIDAlias(controlIDNorm, m.id) {
		m.recordSectionCandidate(control)
		return false
	}
	if normalizeControlIdentifier(control.Control_ID) != m.id && normalizeControlIdentifier(control.Name) != m.id {
		return false
	}
	m.recordSectionCandidate(control)
	return false
}

func matchesPaddedControlIDAlias(controlIDNorm, identifier string) bool {
	controlCanonical, ok := canonicalControlIDToken(controlIDNorm)
	if !ok {
		return false
	}
	identifierCanonical, ok := canonicalControlIDToken(identifier)
	if !ok {
		return false
	}
	return controlCanonical == identifierCanonical
}

func (m *controlMatcher) recordSectionCandidate(control *reporthandling.Control) {
	for i := range m.sections {
		if strings.EqualFold(m.sections[i].ControlID, control.ControlID) {
			return
		}
	}
	m.sections = append(m.sections, *control)
}

// bySection returns the control the identifier names by section number or
// name. It returns (nil, nil) when no candidate carried it.
func (m *controlMatcher) bySection() (*reporthandling.Control, error) {
	switch len(m.sections) {
	case 0:
		return nil, nil
	case 1:
		control := m.sections[0]
		return &control, nil
	}
	ids := make([]string, len(m.sections))
	for i := range m.sections {
		ids[i] = m.sections[i].ControlID
	}
	return nil, &AmbiguousControlError{Identifier: strings.TrimSpace(m.id), Matches: ids}
}
