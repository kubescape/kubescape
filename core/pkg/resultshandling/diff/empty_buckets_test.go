package diff

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// An empty bucket must be written as an empty list, as the image vulnerability
// diff already does, so a consumer can iterate over "new" without first
// checking it for null.
func TestCompute_EmptyBucketsAreWrittenAsEmptyLists(t *testing.T) {
	sum := summaryDetails{Controls: map[string]controlSummary{"C-001": {ScoreFactor: 7.0}}}
	failing := scanReport{
		Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "failed"))},
		SummaryDetails: sum,
	}
	passing := scanReport{
		Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "passed"))},
		SummaryDetails: sum,
	}

	tests := []struct {
		name          string
		base, head    scanReport
		wantUnchanged int
	}{
		{name: "the same failure in both reports", base: failing, head: failing, wantUnchanged: 1},
		{name: "no failure in either report", base: passing, head: passing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, err := Compute(writeTempReport(t, tt.base), writeTempReport(t, tt.head))
			require.NoError(t, err)

			var jsonOutput bytes.Buffer
			require.NoError(t, PrintJSON(&jsonOutput, cs))
			var fromJSON map[string]any
			require.NoError(t, json.Unmarshal(jsonOutput.Bytes(), &fromJSON))
			assertEmptyListBuckets(t, fromJSON, tt.wantUnchanged)

			var yamlOutput bytes.Buffer
			require.NoError(t, PrintYAML(&yamlOutput, cs))
			var fromYAML map[string]any
			require.NoError(t, yaml.Unmarshal(yamlOutput.Bytes(), &fromYAML))
			assertEmptyListBuckets(t, fromYAML, tt.wantUnchanged)
		})
	}
}

func assertEmptyListBuckets(t *testing.T, decoded map[string]any, wantUnchanged int) {
	t.Helper()
	for bucket, wantLen := range map[string]int{"new": 0, "resolved": 0, "unchanged": wantUnchanged} {
		items, ok := decoded[bucket].([]any)
		if assert.Truef(t, ok, "%q is %#v, want a list", bucket, decoded[bucket]) {
			assert.Lenf(t, items, wantLen, "%q", bucket)
		}
	}
}
