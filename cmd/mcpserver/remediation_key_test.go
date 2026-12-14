package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestToolRemediationKeyWithSkip_UnambiguousLists(t *testing.T) {
	assert.NotEqual(t,
		toolRemediationKeyWithSkip("apply_remediation", "", "report.json", "/ws", []string{"C-0013", "C-0017"}, []string{"C-0013,C-0017"}),
		toolRemediationKeyWithSkip("apply_remediation", "", "report.json", "/ws", []string{"C-0013", "C-0017"}, []string{"C-0013", "C-0017"}),
	)
}

func TestParseControlIDsNamed_PreservesCommaInArrayForExistingCallers(t *testing.T) {
	const nameWithComma = "Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster"
	ids, toolErr := parseControlIDsNamed("exclude_controls", []any{nameWithComma}, true)
	assert.Nil(t, toolErr)
	assert.Equal(t, []string{nameWithComma}, ids)

	skipIDs, skipErr := parseSkipControlIDs([]any{"c-13, c-17"}, true)
	assert.Nil(t, skipErr)
	assert.Equal(t, []string{"c-13", "c-17"}, skipIDs)
}
