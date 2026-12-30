package fixhandler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A JSON manifest the in-place edit can't fix is re-encoded. What follows the
// document must stay as it was written: json.dump in Python and
// JSON.stringify in JavaScript write no final line break, and adding one
// changes the file's last line though no fix touched it.
func TestApplyFixToJSONContentKeepsWhatFollowsTheDocument(t *testing.T) {
	const addField = `select(di==0) | .spec.automountServiceAccountToken |= false`
	ctx := context.Background()

	// The fix on the manifest as the encoder writes it: two spaces, LF, one
	// final line break.
	reference, err := applyFixToJSONContent(ctx, jsonDeployment, addField, nil)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(reference, "}\n"))
	body := strings.TrimSuffix(reference, "\n")
	source := strings.TrimRight(jsonDeployment, "\n")

	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	tests := []struct {
		name   string
		source string
		want   string
	}{
		{name: "no final line break", source: source, want: body},
		{name: "one final line break", source: source + "\n", want: body + "\n"},
		{name: "blank lines after the document", source: source + "\n\n", want: body + "\n\n"},
		{name: "CRLF without a final line break", source: crlf(source), want: crlf(body)},
		{name: "CRLF with a final line break", source: crlf(source) + "\r\n", want: crlf(body) + "\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixed, err := applyFixToJSONContent(ctx, tt.source, addField, nil)
			require.NoError(t, err)

			assert.True(t, json.Valid([]byte(fixed)), "the fixed file must still parse as JSON:\n%s", fixed)
			assert.Equal(t, tt.want, fixed)
			assert.Len(t, changedLines(tt.source, fixed), len(changedLines(jsonDeployment, reference)),
				"only the lines the fix writes may change")
		})
	}
}
