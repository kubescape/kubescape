// Package findinglocations is the findingLocations field of a JSON posture
// report: the line of each finding, resolved when the report is written from
// the manifest bytes the scan read. kubescape diff reads lines from it rather
// than from manifests, which may have changed since the scan.
package findinglocations

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
)

// FieldName is the field's name in the JSON report.
const FieldName = "findingLocations"

// MaxLine is the largest line a report may give, so that every output format
// can hold it.
const MaxLine = math.MaxInt32

// Resource is the locations of one resource's findings, under its resource ID.
type Resource struct {
	// Line is the line of the resource's own document, its kind key, for a
	// finding with no field path. It is left out when unknown.
	Line int `json:"line,omitempty"`
	// Evidence is the line of each field path of the resource's controls.
	Evidence []Evidence `json:"evidence,omitempty"`
}

// Evidence is the line of one evidence path.
type Evidence struct {
	ControlID string `json:"controlID"`
	Path      string `json:"path"`
	// EvidenceResourceID is the resource the path belongs to, when it is not
	// the resource the finding is about.
	EvidenceResourceID string `json:"evidenceResourceID,omitempty"`
	Line               int    `json:"line"`
}

// Key is what an evidence line is found by. A path's line doesn't depend on
// the rule or the kind of path that named it, so neither is part of it.
type Key struct {
	ControlID          string
	Path               string
	EvidenceResourceID string
}

// key is the evidence's key in resourceID's entry. Evidence a rule attributes
// to the resource itself is the resource's own, so it has no evidence resource.
func (e Evidence) key(resourceID string) Key {
	key := Key{ControlID: strings.TrimSpace(e.ControlID), Path: NormalizePath(e.Path), EvidenceResourceID: strings.TrimSpace(e.EvidenceResourceID)}
	if key.EvidenceResourceID == resourceID {
		key.EvidenceResourceID = ""
	}
	return key
}

// NormalizePath spells an evidence path as kubescape diff compares it: without
// surrounding whitespace or a JSONPath root. It changes nothing else, as that
// could merge distinct evidence.
func NormalizePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "$" {
		return ""
	}
	value = strings.TrimPrefix(value, "$")
	value = strings.TrimPrefix(value, ".")
	return strings.TrimSpace(value)
}

func validLine(line int64) bool { return line >= 1 && line <= MaxLine }

// Table collects lines. A key given two different lines has none: either may
// be the wrong one.
type Table struct {
	resources map[string]*entry
}

type entry struct {
	line     int
	conflict bool
	evidence map[Key]int // 0 marks a conflict
}

func (t *Table) get(resourceID string) *entry {
	if t.resources == nil {
		t.resources = map[string]*entry{}
	}
	e := t.resources[resourceID]
	if e == nil {
		e = &entry{evidence: map[Key]int{}}
		t.resources[resourceID] = e
	}
	return e
}

// SetLine records the line of a resource's own document.
func (t *Table) SetLine(resourceID string, line int) {
	resourceID = strings.TrimSpace(resourceID)
	if resourceID == "" || !validLine(int64(line)) {
		return
	}
	e := t.get(resourceID)
	if e.line != 0 && e.line != line {
		e.conflict = true
	}
	e.line = line
}

// AddEvidence records the line of one evidence path of a resource.
func (t *Table) AddEvidence(resourceID string, evidence Evidence) {
	resourceID = strings.TrimSpace(resourceID)
	key := evidence.key(resourceID)
	if resourceID == "" || key.ControlID == "" || key.Path == "" || !validLine(int64(evidence.Line)) {
		return
	}
	e := t.get(resourceID)
	if line, ok := e.evidence[key]; ok && line != evidence.Line {
		e.evidence[key] = 0
		return
	}
	e.evidence[key] = evidence.Line
}

// Line returns the line of a resource's own document, or 0.
func (t *Table) Line(resourceID string) int {
	e := t.resources[strings.TrimSpace(resourceID)]
	if e == nil || e.conflict {
		return 0
	}
	return e.line
}

// EvidenceLine returns the line of one evidence path of a resource, or 0.
func (t *Table) EvidenceLine(resourceID string, key Key) int {
	resourceID = strings.TrimSpace(resourceID)
	e := t.resources[resourceID]
	if e == nil {
		return 0
	}
	return e.evidence[Evidence{ControlID: key.ControlID, Path: key.Path, EvidenceResourceID: key.EvidenceResourceID}.key(resourceID)]
}

// Field returns the table as the report writes it, in a stable order, or nil
// when it holds no line.
func (t *Table) Field() map[string]Resource {
	var field map[string]Resource
	for id, e := range t.resources {
		resource := Resource{Line: t.Line(id)}
		for key, line := range e.evidence {
			if line != 0 {
				resource.Evidence = append(resource.Evidence, Evidence{ControlID: key.ControlID, Path: key.Path, EvidenceResourceID: key.EvidenceResourceID, Line: line})
			}
		}
		if resource.Line == 0 && len(resource.Evidence) == 0 {
			continue
		}
		sort.Slice(resource.Evidence, func(i, j int) bool {
			a, b := resource.Evidence[i], resource.Evidence[j]
			if a.ControlID != b.ControlID {
				return a.ControlID < b.ControlID
			}
			if a.Path != b.Path {
				return a.Path < b.Path
			}
			return a.EvidenceResourceID < b.EvidenceResourceID
		})
		if field == nil {
			field = map[string]Resource{}
		}
		field[id] = resource
	}
	return field
}

// Parse reads the field from a report. It never fails: the field is optional,
// so a malformed one, or a malformed part of it, is left out, and its findings
// keep the location they had before the field existed.
func Parse(raw json.RawMessage) *Table {
	table := &Table{}
	var resources map[string]json.RawMessage
	if json.Unmarshal(raw, &resources) != nil {
		return table
	}
	for id, rawResource := range resources {
		var resource struct {
			Line     json.RawMessage   `json:"line"`
			Evidence []json.RawMessage `json:"evidence"`
		}
		if json.Unmarshal(rawResource, &resource) != nil {
			continue
		}
		var line int64
		if json.Unmarshal(resource.Line, &line) == nil && validLine(line) {
			table.SetLine(id, int(line))
		}
		for _, rawEvidence := range resource.Evidence {
			var evidence struct {
				ControlID          string `json:"controlID"`
				Path               string `json:"path"`
				EvidenceResourceID string `json:"evidenceResourceID"`
				Line               int64  `json:"line"`
			}
			if json.Unmarshal(rawEvidence, &evidence) != nil || !validLine(evidence.Line) {
				continue
			}
			table.AddEvidence(id, Evidence{ControlID: evidence.ControlID, Path: evidence.Path, EvidenceResourceID: evidence.EvidenceResourceID, Line: int(evidence.Line)})
		}
	}
	return table
}
