package mcpserver

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

func TestFindingsFromManifestsBuildsSharedFullReportIndexOnce(t *testing.T) {
	items, filtered := sharedFullReportItems()

	builds := 0
	got, notes := findingsFromManifestsWithFullIndex(items, nil, "", vulnexposure.SeverityUnknown, func(matches []storagev1.Match) fullReportIndex {
		builds++
		return newFullReportIndex(matches)
	})

	require.Empty(t, notes)
	require.Len(t, got, len(filtered))
	require.Equal(t, 1, builds, "the shared full-image report should be indexed once, not once per workload")
}
