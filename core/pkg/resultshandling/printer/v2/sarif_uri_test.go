package printer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/require"
)

// SARIF locations are URIs, so a "#" in a path would start a fragment and a
// space is not allowed at all. The manifest is still read from its real path.
func TestSARIFPrinter_FileURIIsEncoded(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 8.0)
	rawPath := filepath.Join("k8s", "my app", "deploy#prod.yaml")
	for id, src := range session.ResourceSource {
		require.NoError(t, os.MkdirAll(filepath.Join(src.Path, "k8s", "my app"), 0o750))
		require.NoError(t, os.Rename(filepath.Join(src.Path, src.RelativePath), filepath.Join(src.Path, rawPath)))
		src.RelativePath = rawPath
		session.ResourceSource[id] = src
	}
	// A review path gets its own related location in the same file.
	for _, res := range session.ResourcesResult {
		rule := &res.AssociatedControls[0].ResourceAssociatedRules[0]
		rule.Paths = append(rule.Paths, armotypes.PosturePaths{ReviewPath: "spec.template.spec.containers[0].image"})
	}

	raw := renderSARIF(t, NewSARIFPrinter(false), session)
	requireValidSARIF(t, raw)
	results := parseSARIFResults(t, raw)
	require.Len(t, results, 1)
	result := results[0]

	const want = "k8s/my%20app/deploy%23prod.yaml"
	primary := result.Locations[0].PhysicalLocation
	require.Equal(t, want, *primary.ArtifactLocation.URI)
	require.Equal(t, nestedManifestPrivilegedLine, *primary.Region.StartLine)

	require.Len(t, result.RelatedLocations, 1)
	require.Equal(t, want, *result.RelatedLocations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, nestedManifestPrivilegedLine-1, *result.RelatedLocations[0].PhysicalLocation.Region.StartLine)

	require.NotEmpty(t, result.Fixes, "the fix is computed from the manifest on disk")
	for _, fix := range result.Fixes {
		for _, change := range fix.ArtifactChanges {
			require.Equal(t, want, *change.ArtifactLocation.URI)
		}
	}

	// The fingerprint keeps the plain path, so existing alerts are not reopened.
	var resourceID string
	for id := range session.ResourceSource {
		resourceID = id
	}
	ac := session.ResourcesResult[resourceID].AssociatedControls[0]
	location := locationresolver.Location{Line: *primary.Region.StartLine, Column: *primary.Region.StartColumn}
	require.Equal(t, sarifFindingFingerprint("C-0057", resourceID, filepath.ToSlash(rawPath), location, &ac), fingerprintOf(t, result))
}

// Same for an RBAC subject: the binding it is reported on and the Role's file.
func TestSARIFPrinter_RBACRelatedLocationURIIsEncoded(t *testing.T) {
	session := rbacSplitFilesSession(t)
	for id, src := range session.ResourceSource {
		if src.RelativePath != "role.yaml" && src.RelativePath != "binding.yaml" {
			continue
		}
		renamed := "my " + src.RelativePath
		require.NoError(t, os.Rename(filepath.Join(src.Path, src.RelativePath), filepath.Join(src.Path, renamed)))
		session.ResourceSource[id] = reporthandling.Source{Path: src.Path, RelativePath: renamed, FileType: src.FileType}
	}

	raw := renderSARIF(t, NewSARIFPrinter(false), session)
	requireValidSARIF(t, raw)
	results := parseSARIFResults(t, raw)
	require.Len(t, results, 1)

	require.Equal(t, "my%20binding.yaml", *results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	var related []string
	for _, location := range results[0].RelatedLocations {
		related = append(related, *location.PhysicalLocation.ArtifactLocation.URI)
	}
	require.Equal(t, []string{"my%20binding.yaml", "my%20binding.yaml", "my%20role.yaml"}, related)
}
