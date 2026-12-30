package printer

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The loader's own fixed reasons never quote a file, so the GitLab SAST and
// SARIF reports show them as they are instead of "it could not be loaded".
func TestSkippedManifestReason_FixedReasonsShownAsIs(t *testing.T) {
	for _, reason := range []string{
		"not part of the scanned Kustomize build; scan this path on its own to include it",
		"failed to render Kustomize configuration; see scan logs for details",
		"Kustomize configuration references files outside workspace root; see scan logs for details",
		"file or symlink target escapes workspace root",
		"failed to render Terraform configuration; see scan logs for details",
		"some Terraform override blocks could not be applied; see scan logs for details",
		"failed to render Terraform module call; see scan logs for details",
		"Terraform module call limit reached; see scan logs for details",
		"Terraform module source is outside the scan input; scan a folder that contains it to include it",
		"3 Terraform resource(s) not scanned because they use values that can't be resolved, such as other resources, data sources or variables without a value; see scan logs for details",
		"1 Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object; see scan logs for details",
	} {
		assert.Equal(t, reason, skippedManifestReason(reason, false), reason)
	}

	// A folder that can't be read keeps only its label: the error after it
	// names the folder's path.
	unreadable := fmt.Sprintf("%s: open /repo/secret-dir: permission denied", cautils.ErrUnreadableDirectory)
	assert.Equal(t, "it is a folder that could not be read", skippedManifestReason(unreadable, false))

	// Free text is still never copied.
	assert.Equal(t, "it could not be loaded", skippedManifestReason("failed to load input: open dirB: no such file", false))
	assert.Equal(t, "it could not be loaded", skippedManifestReason("x Terraform resource(s) not scanned because they use values that can't be resolved, such as other resources, data sources or variables without a value; see scan logs for details", false))
}

// Not every skipped path is a file that failed to load: some are fine and only
// outside the build that was scanned, so the heading must not say they are
// broken or tell the user to fix them.
func TestPrintScanCoverage_SkippedManifestsHeading(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)
	pp.printScanCoverage(cautils.ScanCoverage{
		SkippedManifests: []cautils.SkippedManifest{
			{Path: "overlays/prod", Reason: "not part of the scanned Kustomize build; scan this path on its own to include it"},
			{Path: "broken.yaml", Reason: "parse error: yaml: line 2"},
		},
	})

	out := read()
	assert.Contains(t, out, "The following paths were not scanned:")
	assert.Contains(t, out, "overlays/prod: not part of the scanned Kustomize build")
	assert.Contains(t, out, "broken.yaml: parse error: yaml: line 2")
	assert.NotContains(t, out, "could not be loaded")
	assert.NotContains(t, out, "Fix or exclude these files")
}

// A Terraform module whose source is outside the scan input keeps the loader's
// explanation in the default SARIF and GitLab SAST reports.
func TestSkippedTerraformModuleOutsideInput_DefaultReports(t *testing.T) {
	const reason = "Terraform module source is outside the scan input; scan a folder that contains it to include it"
	root := filepath.Join(t.TempDir(), "repo")
	skipped := []cautils.SkippedManifest{{Path: filepath.Join(filepath.Dir(root), "modules", "app"), Reason: reason}}

	s := skippedManifestSARIFSession(t, root)
	s.ScanCoverage.SkippedManifests = skipped
	raw := renderSARIF(t, NewSARIFPrinter(false), s)
	requireValidSARIF(t, raw)
	notifications := skippedManifestNotifications(t, raw)
	require.Len(t, notifications, 1)
	assert.True(t, strings.HasSuffix(*notifications[0].Message.Text, " was skipped: "+reason), *notifications[0].Message.Text)

	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{}
	degradeGitLabSession(session, cautils.ScanCoverage{SkippedManifests: skipped}, 20)
	var found bool
	for _, v := range messageValues(buildGitLabScanMessages(session, gitLabOmittedResources{}, root, false)) {
		found = found || strings.HasSuffix(v, " was skipped: "+reason)
	}
	assert.True(t, found, "the GitLab SAST report keeps the loader's reason")
}
