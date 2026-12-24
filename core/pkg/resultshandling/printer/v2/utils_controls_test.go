package printer

import (
	"encoding/json"
	"testing"

	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// diff and --baseline refuse a report without "controls", which a severity
// filter can leave empty.
func TestReportKeepsEmptyControls(t *testing.T) {
	data, err := json.Marshal(ConvertToPostureReportWithSeverityLabelsAndCoverage(&reporthandlingv2.PostureReport{}, nil, nil, nil))
	require.NoError(t, err)
	assert.Contains(t, string(data), `"controls":{}`)
}
