package v1alpha1

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadRejectsInvalidMetadataAndContractSelection(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		options LoadOptions
		want    string
	}{
		{
			name:    "missing metadata name",
			input:   strings.Replace(validContract, "  name: payments-service\n", "", 1),
			options: testOptions(),
			want:    "metadata.name is required",
		},
		{
			name:    "invalid metadata name",
			input:   strings.Replace(validContract, "name: payments-service", "name: Payments_Service", 1),
			options: testOptions(),
			want:    `metadata.name "Payments_Service" is invalid`,
		},
		{
			name: "no named contracts",
			input: "apiVersion: config.kubescape.io/v1alpha1\n" +
				"kind: ScanContract\n" +
				"metadata:\n  name: payments-service\n" +
				"spec:\n  minimumKubescapeVersion: v4.0.0\n  contracts: {}\n",
			options: testOptions(),
			want:    "spec.contracts must contain at least one named contract",
		},
		{
			name:    "default contract is not defined",
			input:   strings.Replace(validContract, "defaultContract: developer", "defaultContract: missing", 1),
			options: testOptions(),
			want:    `spec.defaultContract "missing" does not name an entry in spec.contracts`,
		},
		{
			name: "invalid contract name",
			input: func() string {
				input := strings.Replace(validContract, "defaultContract: developer", "defaultContract: Developer", 1)
				return strings.Replace(input, "    developer:", "    Developer:", 1)
			}(),
			options: testOptions(),
			want:    `spec.contracts key "Developer" is invalid`,
		},
		{
			name:    "unknown selected contract",
			input:   validContract,
			options: func() LoadOptions { opts := testOptions(); opts.ContractName = "missing"; return opts }(),
			want:    `contract "missing" does not exist`,
		},
		{
			name:    "no contract selected",
			input:   strings.Replace(validContract, "  defaultContract: developer\n", "", 1),
			options: testOptions(),
			want:    "no contract selected: pass --contract or set spec.defaultContract",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			selected, err := Load([]byte(tt.input), tt.options)
			require.Error(t, err)
			assert.Nil(t, selected)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestLoadRejectsInvalidSettingShapesAndValues(t *testing.T) {
	tests := []struct {
		name        string
		old         string
		replacement string
		want        string
	}{
		{
			name:        "policy framework entry is blank",
			old:         "frameworks: [nsa]",
			replacement: `frameworks: [nsa, "   "]`,
			want:        "contains an empty value",
		},
		{
			name:        "policy control duplicate ignores case and padding",
			old:         "frameworks: [nsa]",
			replacement: "frameworks: [nsa]\n        controls: [C-001, \" c-001 \"]",
			want:        "contains duplicate value",
		},
		{
			name:        "scope entry is blank",
			old:         "excludeNamespaces: [kube-system]",
			replacement: `excludeNamespaces: ["   "]`,
			want:        "contains an empty value",
		},
		{
			name:        "output formats is not a list",
			old:         "formats: [pretty-printer]",
			replacement: "formats: pretty-printer",
			want:        "expected a list of strings",
		},
		{
			name:        "output format duplicate ignores case",
			old:         "formats: [pretty-printer]",
			replacement: `formats: [pretty-printer, "Pretty-Printer"]`,
			want:        "contains duplicate value",
		},
		{
			name:        "invalid duration literal",
			old:         "controlTimeout: 30s",
			replacement: "controlTimeout: forever",
			want:        "invalid duration",
		},
		{
			name:        "negative scan timeout",
			old:         "scanTimeout: 10m",
			replacement: "scanTimeout: -1s",
			want:        "spec.contracts.ci.evaluation.scanTimeout must be zero or positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := strings.Replace(validContract, tt.old, tt.replacement, 1)
			selected, err := Load([]byte(input), testOptions())
			require.Error(t, err)
			assert.Nil(t, selected)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestLoadAcceptsZeroTimeoutsAndPaddedSeverity(t *testing.T) {
	input := strings.Replace(validContract, "scanTimeout: 10m\n        controlTimeout: 30s", "scanTimeout: 0s\n        controlTimeout: 0s", 1)
	input = strings.Replace(input, `severityAtLeast: high`, `severityAtLeast: " high "`, 1)

	options := testOptions()
	options.ContractName = "ci"
	selected, err := Load([]byte(input), options)
	require.NoError(t, err)
	require.NotNil(t, selected.Contract.Evaluation)
	assert.Equal(t, int64(0), int64(selected.Contract.Evaluation.ScanTimeout.Duration))
	assert.Equal(t, int64(0), int64(selected.Contract.Evaluation.ControlTimeout.Duration))
}
