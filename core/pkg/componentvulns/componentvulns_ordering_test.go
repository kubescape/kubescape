package componentvulns

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/clustercomponents"
	"github.com/stretchr/testify/require"
)

// The evidence leads with what to patch first: an equal severity is broken by
// the EPSS score, highest first, with a CVE that has no score after any that
// has one, and the ID breaks a remaining tie.
func TestBuildOrdersEqualSeverityByEPSS(t *testing.T) {
	inv := clustercomponents.Inventory{
		Nodes: []clustercomponents.Node{
			{Name: "a", OperatingSystem: "linux", Runtime: version(clustercomponents.Containerd, "1.7.11", clustercomponents.Verified)},
		},
	}
	m := &fakeMatcher{advisories: map[string][]advisory{
		"github.com/containerd/containerd@v1.7.11": {
			{id: "CVE-2024-1000", severity: "High", epss: epssPtr(0.04)},
			{id: "CVE-2024-2000", severity: "High", epss: epssPtr(0.97)},
			{id: "CVE-2024-3000", severity: "High"},
			{id: "CVE-2024-4000", severity: "High", epss: epssPtr(0.04)},
			{id: "CVE-2024-5000", severity: "High", epss: epssPtr(0)},
		},
	}}

	res, err := Build(inv, m, testOptions(t, ContainerRuntimeVulnerabilities))
	require.NoError(t, err)
	require.Equal(t, []string{
		"CVE-2024-2000", // EPSS 0.97
		"CVE-2024-1000", // EPSS 0.04, the lower ID of the tie
		"CVE-2024-4000", // EPSS 0.04
		"CVE-2024-5000", // a present score of 0 outranks a missing one, even with a higher ID
		"CVE-2024-3000", // no EPSS
	}, vulnIDs(t, res, ContainerRuntimeVulnerabilities, "a"))
}
