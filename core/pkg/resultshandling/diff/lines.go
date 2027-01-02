package diff

import "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/findinglocations"

// headLines gives a finding the line its head report's findingLocations field
// gives it. The scan resolved that line from the manifest bytes it read, so an
// edit to the file since doesn't move it, and the diff opens no file. A
// finding the field has no line for, as in a report written before it
// existed, gets line 0, "no line".
type headLines struct {
	locations *findinglocations.Table
}

func newHeadLines(cs *ChangeSet) *headLines {
	h := &headLines{locations: &findinglocations.Table{}}
	if cs != nil && cs.headLocations != nil {
		h.locations = cs.headLocations
	}
	return h
}

// line returns the line of change in its head manifest, or 0. A field path
// has the line of its own evidence entry only; a finding without one has the
// line of its resource's document.
func (h *headLines) line(change ControlChange) int {
	if isFieldPath(change.EvidenceType) && change.Path != "" {
		return h.locations.EvidenceLine(change.ResourceID, findinglocations.Key{
			ControlID:          change.ControlID,
			Path:               change.Path,
			EvidenceResourceID: change.EvidenceResourceID,
		})
	}
	return h.locations.Line(change.ResourceID)
}

// lineOrFirst is line, with line 1 for a finding without one, as the SARIF
// and GitLab formats need a line.
func (h *headLines) lineOrFirst(change ControlChange) int {
	if line := h.line(change); line > 0 {
		return line
	}
	return 1
}

func isFieldPath(evidenceType string) bool {
	switch evidenceType {
	case evidenceTypeFailedPath, evidenceTypeReviewPath, evidenceTypeDeletePath, evidenceTypeFixPath:
		return true
	}
	return false
}
