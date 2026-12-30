package anonymizer

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scan contract also records the contract file, the runner input files
// (the --controls-config and --exceptions files that controlsInputs and
// useExceptions name) and the namespaces given as CLI overrides. A hidden
// report must not keep any of them in cleartext, and each must get the
// pseudonym of its own value even though the report's metadata shares the
// contract with the session's.
func TestTransformSession_ScanContractPathsAndOverridesRedacted(t *testing.T) {
	include := []string{"payments-prod"}
	contract := &reporthandlingv2.ScanContractMetadata{
		Name:   "repo-scan",
		Source: "ci/scan-contract.yaml",
		RunnerInputs: []reporthandlingv2.ScanContractRunnerInput{
			{Role: "controlsConfig", Source: "config/payments-prod/controls-inputs.json", Digest: "sha256:aa"},
			{Role: "exceptions", Source: "external", Digest: "sha256:bb"},
		},
		Effective: &reporthandlingv2.ScanContractEffectiveSettings{
			Scope: &reporthandlingv2.ScanContractScope{IncludeNamespaces: []string{"payments-prod"}},
		},
		OrdinaryCLIOverrides: &reporthandlingv2.ScanContractCLIOverrides{
			Scope: &reporthandlingv2.ScanContractScopeOverrides{IncludeNamespaces: &include},
		},
	}
	originalInputs := contract.RunnerInputs

	metadata := &reporthandlingv2.Metadata{ScanMetadata: reporthandlingv2.ScanMetadata{
		ControlsInputs:    "config/payments-prod/controls-inputs.json",
		IncludeNamespaces: []string{"payments-prod"},
		ScanContract:      contract,
	}}
	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
		Metadata:             metadata,
		Report:               &reporthandlingv2.PostureReport{Metadata: *metadata},
	}

	mapping := NewMapping()
	require.NoError(t, transformSession(session, mapping, NewMappingTransformer()))

	ns := mapping.GetOrCreate("ns", "payments-prod")
	for _, scan := range []*reporthandlingv2.ScanMetadata{&session.Metadata.ScanMetadata, &session.Report.Metadata.ScanMetadata} {
		got := scan.ScanContract
		require.NotNil(t, got)
		assert.Equal(t, []string{ns}, scan.IncludeNamespaces)
		assert.Equal(t, scan.ControlsInputs, got.RunnerInputs[0].Source, "the runner input and controlsInputs name the same file")
		assert.Contains(t, got.RunnerInputs[0].Source, "file-")
		assert.Equal(t, "external", got.RunnerInputs[1].Source)
		assert.Equal(t, "sha256:aa", got.RunnerInputs[0].Digest)
		assert.Contains(t, got.Source, "file-")
		assert.Equal(t, []string{ns}, got.Effective.Scope.IncludeNamespaces)
		require.NotNil(t, got.OrdinaryCLIOverrides.Scope.IncludeNamespaces)
		assert.Equal(t, []string{ns}, *got.OrdinaryCLIOverrides.Scope.IncludeNamespaces)
		assert.Nil(t, got.OrdinaryCLIOverrides.Scope.ExcludeNamespaces, "an unset override stays unset")
		assert.Equal(t, "repo-scan", got.Name)
	}
	assert.Equal(t, "config/payments-prod/controls-inputs.json", originalInputs[0].Source, "the session's runner inputs are copied, not rewritten")
	assert.Equal(t, []string{"payments-prod"}, include, "the override slice is copied, not rewritten")
}
