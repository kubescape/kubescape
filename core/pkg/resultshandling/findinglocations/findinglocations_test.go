package findinglocations

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pod      = "path=2282957127/api=/v1//Pod/web"
	other    = "path=2282957127/api=/v1//ServiceAccount/web"
	hostPath = "spec.hostNetwork"
	privPath = "spec.containers[0].securityContext.privileged"
)

func TestFieldRoundTripsThroughParse(t *testing.T) {
	var table Table
	table.SetLine(pod, 4)
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: privPath, Line: 14})
	table.AddEvidence(pod, Evidence{ControlID: "C-0041", Path: hostPath, Line: 9})
	table.AddEvidence(pod, Evidence{ControlID: "C-0041", Path: hostPath, EvidenceResourceID: other, Line: 20})

	data, err := json.Marshal(table.Field())
	require.NoError(t, err)
	assert.JSONEq(t, `{"`+pod+`": {"line": 4, "evidence": [
		{"controlID": "C-0041", "path": "spec.hostNetwork", "line": 9},
		{"controlID": "C-0041", "path": "spec.hostNetwork", "evidenceResourceID": "`+other+`", "line": 20},
		{"controlID": "C-0057", "path": "spec.containers[0].securityContext.privileged", "line": 14}]}}`, string(data))

	parsed := Parse(data)
	assert.Equal(t, 4, parsed.Line(pod))
	assert.Equal(t, 14, parsed.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
	assert.Equal(t, 9, parsed.EvidenceLine(pod, Key{ControlID: "C-0041", Path: hostPath}))
	assert.Equal(t, 20, parsed.EvidenceLine(pod, Key{ControlID: "C-0041", Path: hostPath, EvidenceResourceID: other}), "the evidence's own resource is part of the key")
	assert.Zero(t, parsed.EvidenceLine(pod, Key{ControlID: "C-0057", Path: hostPath}), "the control is part of the key")
	assert.Zero(t, parsed.EvidenceLine(other, Key{ControlID: "C-0041", Path: hostPath}), "the resource is part of the key")
}

// A scan attributes most evidence to the resource itself. That is the
// resource's own evidence: it is stored without the ID, and found with or
// without it.
func TestEvidenceOfTheResourceItselfIsItsOwn(t *testing.T) {
	var table Table
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: privPath, EvidenceResourceID: pod, Line: 14})
	assert.Equal(t, map[string]Resource{pod: {Evidence: []Evidence{{ControlID: "C-0057", Path: privPath, Line: 14}}}}, table.Field())
	assert.Equal(t, 14, table.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
	assert.Equal(t, 14, table.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath, EvidenceResourceID: " " + pod}))
	assert.Equal(t, 14, Parse(json.RawMessage(`{"`+pod+`": {"evidence": [{"controlID": "C-0057", "path": "`+privPath+`", "evidenceResourceID": "`+pod+`", "line": 14}]}}`)).EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
}

func TestAnEmptyTableIsLeftOut(t *testing.T) {
	var table Table
	table.SetLine(pod, 0)
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: privPath})
	assert.Nil(t, table.Field())
}

// Two different lines for one key may each be the wrong one, so the key has
// none, whether the scan or a report gave them.
func TestAKeyWithTwoLinesHasNone(t *testing.T) {
	var table Table
	table.SetLine(pod, 4)
	table.SetLine(pod, 5)
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: privPath, Line: 14})
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: "$." + privPath + " ", Line: 15})
	table.AddEvidence(pod, Evidence{ControlID: "C-0057", Path: privPath, Line: 14})
	table.AddEvidence(pod, Evidence{ControlID: "C-0041", Path: hostPath, Line: 9})
	table.AddEvidence(pod, Evidence{ControlID: "C-0041", Path: hostPath, Line: 9})
	assert.Zero(t, table.Line(pod))
	assert.Zero(t, table.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
	assert.Equal(t, 9, table.EvidenceLine(pod, Key{ControlID: "C-0041", Path: hostPath}), "the same line twice is no clash")
	assert.Equal(t, map[string]Resource{pod: {Evidence: []Evidence{{ControlID: "C-0041", Path: hostPath, Line: 9}}}}, table.Field())

	parsed := Parse(json.RawMessage(`{"` + pod + `": {"evidence": [
		{"controlID": "C-0057", "path": "` + privPath + `", "line": 14},
		{"controlID": "C-0057", "path": "$.` + privPath + `", "line": 16}]}}`))
	assert.Zero(t, parsed.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
}

// The field is optional: a malformed field, or a malformed part of it, is left
// out without failing the report, and only that part.
func TestParseLeavesOutWhatIsMalformed(t *testing.T) {
	good := `{"controlID": "C-0057", "path": "` + privPath + `", "line": 14}`
	for name, field := range map[string]string{
		"absent":             ``,
		"null":               `null`,
		"a string":           `"14"`,
		"an array":           `[` + good + `]`,
		"truncated":          `{"` + pod + `": {"line": 4`,
		"resource not obj":   `{"` + pod + `": 4}`,
		"evidence not array": `{"` + pod + `": {"evidence": {"line": 14}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			parsed := Parse(json.RawMessage(field))
			assert.Zero(t, parsed.Line(pod))
			assert.Zero(t, parsed.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
		})
	}

	for name, line := range map[string]string{
		"zero":         `0`,
		"negative":     `-3`,
		"huge":         `1000000000000`,
		"past int64":   `99999999999999999999`,
		"just too big": `2147483648`,
		"fractional":   `14.5`,
		"a string":     `"14"`,
		"null":         `null`,
		"missing":      ``,
	} {
		t.Run("line "+name, func(t *testing.T) {
			entry := `{"controlID": "C-0057", "path": "` + privPath + `"` + map[bool]string{true: "", false: `, "line": ` + line}[line == ""] + `}`
			resourceLine := map[bool]string{true: `"line": 4`, false: `"line": ` + line}[line == ""]
			parsed := Parse(json.RawMessage(`{"` + pod + `": {` + resourceLine + `, "evidence": [` + entry + `, {"controlID": "C-0041", "path": "spec.hostNetwork", "line": 9}]},
				"` + other + `": {"line": 7}}`))
			assert.Zero(t, parsed.EvidenceLine(pod, Key{ControlID: "C-0057", Path: privPath}))
			assert.Equal(t, 9, parsed.EvidenceLine(pod, Key{ControlID: "C-0041", Path: hostPath}), "its valid neighbour is kept")
			assert.Equal(t, 7, parsed.Line(other), "other resources are kept")
		})
	}

	parsed := Parse(json.RawMessage(`{"` + pod + `": {"evidence": [{"path": "` + privPath + `", "line": 14}, {"controlID": "C-0057", "line": 14}]}, "": {"line": 3}}`))
	assert.Nil(t, parsed.Field(), "an entry needs a resource, a control and a path")
	assert.Equal(t, 2147483647, Parse(json.RawMessage(`{"`+pod+`": {"line": 2147483647}}`)).Line(pod), "MaxLine itself is valid")
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		privPath:                privPath,
		"$." + privPath:         privPath,
		" " + privPath + "\t":   privPath,
		"$":                     "",
		"":                      "",
		"spec.Containers[0]":    "spec.Containers[0]",
		"spec.containers[*].x":  "spec.containers[*].x",
		"$.spec.containers[00]": "spec.containers[00]",
	} {
		assert.Equal(t, want, NormalizePath(in), in)
	}
}
