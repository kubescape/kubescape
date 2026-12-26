package fixhandler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// changedLines returns the lines of fixed that are not lines of original.
func changedLines(original, fixed string) []string {
	kept := make(map[string]int)
	for _, line := range strings.Split(original, "\n") {
		kept[line]++
	}
	var changed []string
	for _, line := range strings.Split(fixed, "\n") {
		if kept[line] > 0 {
			kept[line]--
			continue
		}
		changed = append(changed, line)
	}
	return changed
}

// A JSON manifest the in-place edit can't fix is re-encoded. The file must keep the
// line breaks and the tab indentation it was written with, as it keeps a space
// indentation, so that only the lines the fix writes differ: otherwise every
// line of a Windows (CRLF) or tab-indented manifest changes.
func TestApplyFixToJSONContentKeepsTheLayout(t *testing.T) {
	const addField = `select(di==0) | .spec.template.spec.automountServiceAccountToken |= false`
	reference, err := applyFixToJSONContent(context.Background(), jsonDeployment, addField, nil)
	require.NoError(t, err)
	referenceChanges := changedLines(jsonDeployment, reference)
	require.NotEmpty(t, referenceChanges)

	toTabs := func(s string) string {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			trimmed := strings.TrimLeft(line, " ")
			lines[i] = strings.Repeat("\t", (len(line)-len(trimmed))/2) + trimmed
		}
		return strings.Join(lines, "\n")
	}
	toCRLF := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

	for name, convert := range map[string]func(string) string{
		"CRLF line breaks":          toCRLF,
		"tab indentation":           toTabs,
		"tabs and CRLF line breaks": func(s string) string { return toCRLF(toTabs(s)) },
	} {
		t.Run(name, func(t *testing.T) {
			source := convert(jsonDeployment)

			fixed, err := applyFixToJSONContent(context.Background(), source, addField, nil)
			require.NoError(t, err)

			var decoded map[string]any
			require.NoError(t, json.Unmarshal([]byte(fixed), &decoded), "the fixed file must still parse as JSON:\n%s", fixed)
			assert.Equal(t, convert(reference), fixed)
			assert.Len(t, changedLines(source, fixed), len(referenceChanges), "only the lines the fix writes may change:\n%s", fixed)
		})
	}
}
