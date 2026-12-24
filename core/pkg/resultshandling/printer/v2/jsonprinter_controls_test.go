package printer

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithControlsFieldKeepsEmptyControls(t *testing.T) {
	data, err := json.Marshal(withControlsField(reportsummary.SummaryDetails{}))
	require.NoError(t, err)
	assert.Contains(t, string(data), `"controls":{}`)
}
