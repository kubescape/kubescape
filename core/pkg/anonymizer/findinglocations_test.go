package anonymizer

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const locationsManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payroll-api
  namespace: acme-finance
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
          securityContext:
            privileged: true
`

// locationsSession is a scan of a manifest the scan's digest verifies, so its
// JSON report carries findingLocations, unless the session is anonymized.
func locationsSession(t *testing.T) (*cautils.OPASessionObj, []string) {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "acme-payroll-repo")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "deploy"), 0o700))
	manifest := filepath.Join(repo, "deploy", "payroll.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(locationsManifest), 0o600))

	workload := localDeployment("payroll-api", manifest)
	workload.SetPath("deploy/payroll.yaml:0")
	session := identitySession(workload)
	id := workload.GetID()
	session.ResourceSource[id] = reporthandling.Source{Path: repo, RelativePath: "deploy/payroll.yaml", FileType: reporthandling.SourceTypeYaml}
	session.ManifestDigests = cautils.ManifestDigests{manifest: sha256.Sum256([]byte(locationsManifest))}
	result := session.ResourcesResult[id]
	result.AssociatedControls[0].ResourceAssociatedRules = []resourcesresults.ResourceAssociatedRule{{
		Name: "rule-privilege-escalation", Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{{DeletePath: "spec.template.spec.containers[0].securityContext.privileged"}},
	}}
	session.ResourcesResult[id] = result
	// Every original value: the names, the namespace, the folders, the file
	// and its full path, and the resource ID that hashes it.
	return session, []string{"payroll-api", "acme-finance", "acme-payroll-repo", "payroll.yaml", repo, manifest, id}
}

func TestFindingLocationsAreLeftOutOfAnonymizedReports(t *testing.T) {
	session, originals := locationsSession(t)
	report := printIdentityReports(t, session)["json"]
	require.Contains(t, report, `"findingLocations":`, "a plain report has the field")
	assert.Contains(t, report, `"line":13`)
	_, ok := session.ResourcesResult[originals[len(originals)-1]]
	require.True(t, ok)

	for _, mode := range anonymizationModes {
		t.Run(mode.name, func(t *testing.T) {
			session, originals := locationsSession(t)
			mode.apply(t, session)
			for format, report := range printIdentityReports(t, session) {
				assert.NotContains(t, report, "findingLocations", format)
				for _, original := range originals {
					assert.NotContains(t, report, original, "%s report names %q", format, original)
				}
			}
		})
	}
}
