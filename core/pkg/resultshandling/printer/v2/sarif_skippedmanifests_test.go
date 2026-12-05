package printer

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// skippedManifestSARIFSession is a degraded directory scan of root that skipped
// a manifest that doesn't parse, an overlay outside the Kustomize build and a
// file outside the scan root.
func skippedManifestSARIFSession(t *testing.T, root string) *cautils.OPASessionObj {
	t.Helper()
	s := configurationOutputFixture(t, 1)
	s.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: root},
		},
	}
	s.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 1,
		TotalControls:     1,
		Degraded:          true,
		SkippedManifests: []cautils.SkippedManifest{
			{Path: filepath.Join(root, "overlays", "prod"), Reason: "not part of the scanned Kustomize build; scan this path on its own to include it"},
			{Path: filepath.Join(root, "deploy", "broken.yaml"), Reason: "parse error: yaml: line 3: password: hunter2"},
			{Path: filepath.Join(filepath.Dir(root), "elsewhere.yaml"), Reason: "file or symlink target escapes workspace root"},
			// A multi-input scan records an input that failed to load as typed.
			{Path: "other-input", Reason: "failed to load input: no such file"},
		},
	}
	return s
}

func skippedManifestNotifications(t *testing.T, raw []byte) []*sarif.Notification {
	t.Helper()
	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Invocations, 1)
	var found []*sarif.Notification
	for _, n := range report.Runs[0].Invocations[0].ToolExecutionNotifications {
		if n.Message != nil && n.Message.Text != nil && strings.HasPrefix(*n.Message.Text, "Manifest ") {
			found = append(found, n)
		}
	}
	return found
}

func notificationURI(n *sarif.Notification) string {
	if len(n.Locations) != 1 || n.Locations[0].PhysicalLocation == nil ||
		n.Locations[0].PhysicalLocation.ArtifactLocation == nil || n.Locations[0].PhysicalLocation.ArtifactLocation.URI == nil {
		return ""
	}
	return *n.Locations[0].PhysicalLocation.ArtifactLocation.URI
}

// A scan that skipped manifest files says which ones in SARIF, one warning per
// file, as the GitLab SAST report does.
func TestPrintConfigurationScan_SkippedManifestsInNotifications(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	raw := renderSARIF(t, NewSARIFPrinter(false), skippedManifestSARIFSession(t, root))
	requireValidSARIF(t, raw)

	notifications := skippedManifestNotifications(t, raw)
	require.Len(t, notifications, 4, "one notification per skipped manifest:\n%s", raw)

	outside := filepath.ToSlash(filepath.Join(filepath.Dir(root), "elsewhere.yaml"))
	// Sorted by the skipped path: absolute paths first, the file outside the
	// scan root before the ones in it, then the input kept as typed.
	want := []struct{ textPrefix, uri string }{
		{"Manifest " + outside + " was skipped: ", ""},
		{"Manifest deploy/broken.yaml was skipped: it could not be parsed", "deploy/broken.yaml"},
		{"Manifest overlays/prod was skipped: ", "overlays/prod"},
		{"Manifest other-input was skipped: ", ""},
	}
	for i, w := range want {
		n := notifications[i]
		assert.Equal(t, "warning", n.Level)
		assert.True(t, strings.HasPrefix(*n.Message.Text, w.textPrefix), "got %q, want prefix %q", *n.Message.Text, w.textPrefix)
		assert.Equal(t, w.uri, notificationURI(n), "only a path under the scan root gets a location")
	}
	assert.NotContains(t, string(raw), "hunter2", "a parse error can quote the file, so only its label is kept")
}

// The location is a URI, so a "#" in the file name must be encoded or it reads
// as a fragment. The message keeps the path as it is.
func TestPrintConfigurationScan_SkippedManifestURIIsEncoded(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	s := skippedManifestSARIFSession(t, root)
	s.ScanCoverage.SkippedManifests = []cautils.SkippedManifest{
		{Path: filepath.Join(root, "deploy", "broken#prod.yaml"), Reason: "parse error"},
	}
	raw := renderSARIF(t, NewSARIFPrinter(false), s)
	requireValidSARIF(t, raw)

	notifications := skippedManifestNotifications(t, raw)
	require.Len(t, notifications, 1)
	assert.Equal(t, "Manifest deploy/broken#prod.yaml was skipped: it could not be parsed", *notifications[0].Message.Text)
	assert.Equal(t, "deploy/broken%23prod.yaml", notificationURI(notifications[0]))
}

func TestPrintConfigurationScan_SkippedManifestsShowSecretsKeepsReason(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	raw := renderSARIF(t, NewSARIFPrinter(true), skippedManifestSARIFSession(t, root))

	var texts []string
	for _, n := range skippedManifestNotifications(t, raw) {
		texts = append(texts, *n.Message.Text)
	}
	assert.Contains(t, texts, "Manifest deploy/broken.yaml was skipped: parse error: yaml: line 3: password: hunter2")
}
