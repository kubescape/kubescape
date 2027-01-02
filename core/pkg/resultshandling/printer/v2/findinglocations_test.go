package printer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/findinglocations"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// locationsApp is a Pod and a ServiceAccount in one file. In the Pod,
// hostNetwork is on line 9 and privileged on line 14.
const locationsApp = `# a comment block
# pushes the Pod down
# by three lines
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:1.27
      securityContext:
        privileged: true
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: sa
`

const locationsOther = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: far
`

type locationsFixture struct {
	session         *cautils.OPASessionObj
	app             string // the path of app.yaml
	pod, sa, farSA  string // resource IDs
	privileged, net string
}

// newLocationsFixture is a scan of app.yaml and other.yaml in which the Pod
// fails C-0057 with several paths, one of them the ServiceAccount's in the
// same file and one the other file's, and C-0013 with none.
func newLocationsFixture(t *testing.T) *locationsFixture {
	t.Helper()
	dir := t.TempDir()
	f := &locationsFixture{session: cautils.NewOPASessionObjMock(), app: filepath.Join(dir, "app.yaml"),
		privileged: "spec.containers[0].securityContext.privileged", net: "spec.hostNetwork"}
	require.NoError(t, os.WriteFile(f.app, []byte(locationsApp), 0o600))
	other := filepath.Join(dir, "other.yaml")
	require.NoError(t, os.WriteFile(other, []byte(locationsOther), 0o600))
	f.session.ManifestDigests = cautils.ManifestDigests{f.app: sha256.Sum256([]byte(locationsApp)), other: sha256.Sum256([]byte(locationsOther))}
	f.session.ResourceSource = map[string]reporthandling.Source{}

	add := func(kind, name, rel string, index int) string {
		lw := localworkload.NewLocalWorkload(map[string]any{"apiVersion": "v1", "kind": kind, "metadata": map[string]any{"name": name}})
		lw.SetPath(rel + ":" + strconv.Itoa(index))
		id := lw.GetID()
		f.session.AllResources[id] = lw
		f.session.ResourceSource[id] = reporthandling.Source{Path: dir, RelativePath: rel, FileType: reporthandling.SourceTypeYaml}
		return id
	}
	f.pod = add("Pod", "web", "app.yaml", 0)
	f.sa = add("ServiceAccount", "sa", "app.yaml", 1)
	f.farSA = add("ServiceAccount", "far", "other.yaml", 0)

	f.session.ResourcesResult[f.pod] = resourcesresults.Result{ResourceID: f.pod, AssociatedControls: []resourcesresults.ResourceAssociatedControl{
		{ControlID: "C-0057", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}, ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Name: "rule-privilege-escalation", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{
				{DeletePath: f.privileged},
				{ReviewPath: "$." + f.net},
				{FixPath: armotypes.FixPath{Path: "spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
				{ResourceID: f.sa, ReviewPath: "metadata.name"},
				{ResourceID: f.farSA, ReviewPath: "metadata.name"},
			}}}},
		{ControlID: "C-0013", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}, ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Name: "non-root-containers", Status: apis.StatusFailed}}},
	}}
	f.session.Report = &reporthandlingv2.PostureReport{SummaryDetails: reportsummary.SummaryDetails{Controls: reportsummary.ControlSummaries{
		"C-0057": reportsummary.ControlSummary{ControlID: "C-0057", Name: "Privileged container", ScoreFactor: 8},
		"C-0013": reportsummary.ControlSummary{ControlID: "C-0013", Name: "Non-root containers", ScoreFactor: 6},
	}}}
	return f
}

func TestFindingLocationsAreResolvedFromTheScannedBytes(t *testing.T) {
	f := newLocationsFixture(t)
	assert.Equal(t, map[string]findinglocations.Resource{f.pod: {Line: 5, Evidence: []findinglocations.Evidence{
		{ControlID: "C-0057", Path: "metadata.name", EvidenceResourceID: f.sa, Line: 19},
		{ControlID: "C-0057", Path: f.privileged, Line: 14},
		// The fix path is absent from the manifest: it has the line of the
		// part of it that is there, as the scan's own SARIF gives it.
		{ControlID: "C-0057", Path: "spec.containers[0].securityContext.runAsNonRoot", Line: 14},
		{ControlID: "C-0057", Path: f.net, Line: 9},
	}}}, findingLocations(f.session), "the other file's evidence has no line, and C-0013 only its resource's")
}

// A line is stored only for bytes the scan's digest verifies: not for a file
// changed since the scan, read in part, or without a digest, and not once the
// source paths are pseudonyms.
func TestFindingLocationsNeedVerifiedBytes(t *testing.T) {
	for name, change := range map[string]func(f *locationsFixture){
		"changed since the scan": func(f *locationsFixture) {
			require.NoError(t, os.WriteFile(f.app, []byte("# edited\n"+locationsApp), 0o600))
		},
		"read in part":     func(f *locationsFixture) { f.session.ManifestDigests[f.app] = [sha256.Size]byte{} },
		"without a digest": func(f *locationsFixture) { delete(f.session.ManifestDigests, f.app) },
		"rendered": func(f *locationsFixture) {
			source := f.session.ResourceSource[f.pod]
			source.FileType = reporthandling.SourceTypeHelmChart
			f.session.ResourceSource[f.pod] = source
		},
		"anonymized": func(f *locationsFixture) { f.session.SourcePathsAnonymized = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLocationsFixture(t)
			change(f)
			assert.Nil(t, findingLocations(f.session))
			var report bytes.Buffer
			require.NoError(t, writeConfigurationJSON(&report, f.session, nil))
			assert.NotContains(t, report.String(), findinglocations.FieldName)
		})
	}
}

// Once a write has failed, the report is lost, so the manifests are not read
// for its lines. A manifest changed since the scan logs that it has none, which
// tells whether it was read.
func TestFindingLocationsAreNotResolvedAfterAFailedWrite(t *testing.T) {
	f := newLocationsFixture(t)
	require.NoError(t, os.WriteFile(f.app, []byte("# edited\n"+locationsApp), 0o600))
	var output bytes.Buffer
	require.NoError(t, writeConfigurationJSON(&output, f.session, nil))
	require.True(t, strings.HasSuffix(output.String(), "]}\n"), "the resources come last")
	log, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = log.Close() })
	writer, level := logger.L().GetWriter(), logger.L().GetLevel()
	t.Cleanup(func() {
		logger.L().SetWriter(writer)
		_ = logger.L().SetLevel(level)
	})
	logger.L().SetWriter(log)
	require.NoError(t, logger.L().SetLevel(helpers.DebugLevel.String()))
	logged := func() string {
		data, err := os.ReadFile(log.Name())
		require.NoError(t, err)
		return string(data)
	}

	// The write of the "]" that ends the resources fails, the last one before
	// the field.
	require.ErrorIs(t, writeConfigurationJSON(&failAfterWriter{remaining: output.Len() - len("]}\n")}, f.session, nil), errOutputTest)
	assert.NotContains(t, logged(), "no finding locations")

	require.NoError(t, writeConfigurationJSON(io.Discard, f.session, nil))
	assert.Contains(t, logged(), "no finding locations")
}

// The regression in the review of #7538: the same Pod, edited after the scan
// so that its name and index stay but its lines move. The diff of the reports
// keeps the lines the scan read.
func TestDiffKeepsTheScanTimeLineOfAPodEditedAfterTheScan(t *testing.T) {
	f := newLocationsFixture(t)
	var head bytes.Buffer
	require.NoError(t, writeConfigurationJSON(&head, f.session, nil))
	assert.Contains(t, head.String(), `"`+findinglocations.FieldName+`":`)

	result := f.session.ResourcesResult[f.pod]
	passed := resourcesresults.Result{ResourceID: f.pod}
	for _, control := range result.AssociatedControls {
		passed.AssociatedControls = append(passed.AssociatedControls, resourcesresults.ResourceAssociatedControl{
			ControlID: control.ControlID, Status: apis.StatusInfo{InnerStatus: apis.StatusPassed}})
	}
	f.session.ResourcesResult[f.pod] = passed
	var base bytes.Buffer
	require.NoError(t, writeConfigurationJSON(&base, f.session, nil))

	edited := "# two lines added\n# after the scan\n" + regexp.MustCompile(`(?m)^  hostNetwork: true\n`).ReplaceAllString(locationsApp, "")
	require.NoError(t, os.WriteFile(f.app, []byte(edited), 0o600))

	cs, err := diff.ComputeFromJSON(base.Bytes(), head.Bytes(), diff.Options{})
	require.NoError(t, err)
	var sarif, actions bytes.Buffer
	require.NoError(t, diff.PrintSARIF(&sarif, cs, ""))
	require.NoError(t, diff.PrintGitHubActions(&actions, cs, ""))
	var report struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						Region struct{ StartLine int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(sarif.Bytes(), &report))
	lines := map[int]int{}
	for _, result := range report.Runs[0].Results {
		lines[result.Locations[0].PhysicalLocation.Region.StartLine]++
	}
	// privileged and the fix path 14, hostNetwork 9, C-0013 at the kind on 5,
	// the same file's ServiceAccount 19, and the other file's on line 1.
	assert.Equal(t, map[int]int{14: 2, 9: 1, 5: 1, 19: 1, 1: 1}, lines)
	assert.Contains(t, actions.String(), ",line=14,")
	assert.Contains(t, actions.String(), ",line=9,")

	// A head report without the field, as one written before it, keeps line 1.
	var stripped map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(head.Bytes(), &stripped))
	delete(stripped, findinglocations.FieldName)
	oldHead, err := json.Marshal(stripped)
	require.NoError(t, err)
	cs, err = diff.ComputeFromJSON(base.Bytes(), oldHead, diff.Options{})
	require.NoError(t, err)
	sarif.Reset()
	require.NoError(t, diff.PrintSARIF(&sarif, cs, ""))
	require.NoError(t, json.Unmarshal(sarif.Bytes(), &report))
	for _, result := range report.Runs[0].Results {
		assert.Equal(t, 1, result.Locations[0].PhysicalLocation.Region.StartLine, result.RuleID)
	}
}
