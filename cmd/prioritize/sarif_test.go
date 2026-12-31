package prioritize

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
)

// requireValidSARIF checks a report against the SARIF 2.1.0 schema published
// by OASIS, the copy the scan's SARIF tests use.
func requireValidSARIF(t *testing.T, raw string) {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "core", "pkg", "resultshandling", "printer", "v2", "testdata", "sarif-schema-2.1.0.json"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("sarif-schema-2.1.0.json", doc))
	schema, err := c.Compile("sarif-schema-2.1.0.json")
	require.NoError(t, err)
	instance, err := jsonschema.UnmarshalJSON(strings.NewReader(raw))
	require.NoError(t, err)
	require.NoError(t, schema.Validate(instance), "not valid SARIF 2.1.0:\n%s", raw)
}

func sarifRun(t *testing.T, answer string, args ...string) (*sarif.Run, string, string) {
	t.Helper()
	stdout, stderr, _, err := runCommand(t, answer, nil, append([]string{"--format", "sarif"}, args...)...)
	require.NoError(t, err)
	requireValidSARIF(t, stdout)
	var report sarif.Report
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	require.Len(t, report.Runs, 1)
	return report.Runs[0], stdout, stderr
}

func TestSARIFListsEachTopFindingWithItsWorkload(t *testing.T) {
	run, _, stderr := sarifRun(t, sampleAnswer)
	require.Equal(t, "kubescape", run.Tool.Driver.Name)
	require.Equal(t, "kubescape-prioritize/", *run.AutomationDetails.ID)
	require.Len(t, run.Results, 1)
	r := run.Results[0]
	require.Equal(t, "CVE-2024-1", *r.RuleID)
	require.Equal(t, "error", *r.Level)
	require.Equal(t, "CVE-2024-1 in openssl 3.0.1 of shop/Deployment/web: score 105, workload rank 1. Severity Critical, loaded yes, exposure external, blast radius unknown, fixed in 3.0.2.", *r.Message.Text)
	require.Equal(t, "cluster/shop/deployment/web.yaml", *r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, "shop/Deployment/web", *r.Locations[0].LogicalLocations[0].FullyQualifiedName)
	require.EqualValues(t, 105, r.Properties["score"])
	require.EqualValues(t, 1, r.Properties["workload_rank"])
	require.Equal(t, "3.0.2", r.Properties["fixed_in"])
	require.NotEmpty(t, r.PartialFingerprints[sarifFingerprintKey])

	require.Len(t, run.Tool.Driver.Rules, 1)
	require.Equal(t, "9.0", run.Tool.Driver.Rules[0].Properties["security-severity"])

	// The answer's warnings and the cut by --limit are in the report, and
	// the warnings also go to standard error, as for the other formats.
	var notes []string
	for _, n := range run.Invocations[0].ToolExecutionNotifications {
		notes = append(notes, *n.Message.Text)
	}
	require.Equal(t, []string{"Services could not all be listed", "showing 1 of 2 workloads; narrow the question with --namespace, --min-severity, --exposure, --loaded-only or --fixable-only, or raise --limit"}, notes)
	require.Contains(t, stderr, "Services could not all be listed")
	require.EqualValues(t, 2, run.Properties["total"])
	require.Equal(t, true, run.Properties["truncated"])
}

const twoWorkloadsAnswer = `{
  "total": 2, "returned": 2, "truncated": false,
  "items": [
    {"rank": 1, "score": 120, "workload": {"namespace": "shop", "kind": "Deployment", "name": "web"},
     "exposure": {"value": "external"}, "blast_radius": {"value": "namespace"},
     "top_findings": [
       {"id": "CVE-1", "package": "openssl", "version": "3.0.1", "package_type": "deb", "purl": "pkg:deb/debian/openssl@3.0.1", "container": "app", "severity": "Critical", "fixable": true, "fixed_in": "3.0.2", "loaded": "yes", "score": 120},
       {"id": "CVE-1", "package": "openssl", "version": "3.0.1", "package_type": "deb", "purl": "pkg:deb/debian/openssl@3.0.1", "container": "sidecar", "severity": "Critical", "fixable": true, "fixed_in": "3.0.2", "loaded": "no", "score": 90},
       {"kind": "control", "id": "C-0016", "severity": "Medium", "score": 60}
     ]},
    {"rank": 2, "score": 40, "workload": {"namespace": "", "kind": "ClusterRole", "name": "a b/c"},
     "exposure": {"value": "unknown"}, "blast_radius": {"value": "cluster"},
     "top_findings": [
       {"id": "CVE-1", "package": "openssl", "version": "3.0.1", "severity": "High", "fixable": false, "loaded": "unknown", "loaded_reason": "no profile", "score": 40}
     ]}
  ]
}`

// One CVE is one rule, at its highest severity; each finding is one result,
// in rank order.
func TestSARIFOneRulePerIDAtItsHighestSeverity(t *testing.T) {
	run, _, _ := sarifRun(t, twoWorkloadsAnswer)
	require.Len(t, run.Results, 4)
	ids := map[string]string{}
	for _, rule := range run.Tool.Driver.Rules {
		ids[rule.ID] = rule.Properties["security-severity"].(string)
	}
	require.Equal(t, map[string]string{"CVE-1": "9.0", "C-0016": "4.0"}, ids)
	require.Equal(t, "error", *run.Results[3].Level, "High is an error, as grype writes it")
	require.Equal(t, "warning", *run.Results[2].Level)
}

func TestSARIFControlAndUnfixedFindings(t *testing.T) {
	run, _, _ := sarifRun(t, twoWorkloadsAnswer)
	control := run.Results[2]
	require.Equal(t, "Control C-0016 fails on shop/Deployment/web: score 60, workload rank 1. Severity Medium, exposure external, blast radius namespace.", *control.Message.Text)
	require.NotContains(t, control.Properties, "loaded")
	require.NotContains(t, control.Properties, "package")

	unfixed := run.Results[3]
	require.Equal(t, "CVE-1 in openssl 3.0.1 of /ClusterRole/a b/c: score 40, workload rank 2. Severity High, loaded unknown, exposure unknown, blast radius cluster, no fix yet.", *unfixed.Message.Text)
	require.Equal(t, "no profile", unfixed.Properties["loaded_reason"])
	require.Equal(t, false, unfixed.Properties["fixable"])
}

// A workload outside a namespace and a name with characters a path does not
// allow get the location a cluster scan's SARIF gives them.
func TestSARIFWorkloadLocationIsEscaped(t *testing.T) {
	run, _, _ := sarifRun(t, twoWorkloadsAnswer)
	require.Equal(t, "cluster/_cluster/clusterrole/a%20b%2Fc.yaml", *run.Results[3].Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, "cluster/x/resource/unnamed.yaml", workloadURI("x", "", ""))
}

// The fingerprint names the finding, not its score or rank, so an alert
// stays one alert when the ranking moves; every field that tells two
// findings apart changes it.
func TestSARIFFingerprint(t *testing.T) {
	item := rankItem{Rank: 1, Score: 100}
	item.Workload.Namespace, item.Workload.Kind, item.Workload.Name = "shop", "Deployment", "web"
	f := rankFinding{ID: "CVE-1", Package: "openssl", Version: "3.0.1", PackageType: "deb", PURL: "pkg:deb/x", Container: "app", Score: 100}
	base := findingFingerprint(item, f)

	moved := item
	moved.Rank, moved.Score = 7, 10
	g := f
	g.Score, g.Loaded, g.Severity = 10, "no", "Low"
	require.Equal(t, base, findingFingerprint(moved, g))

	for name, change := range map[string]func(*rankItem, *rankFinding){
		"namespace": func(i *rankItem, _ *rankFinding) { i.Workload.Namespace = "other" },
		"kind":      func(i *rankItem, _ *rankFinding) { i.Workload.Kind = "StatefulSet" },
		"name":      func(i *rankItem, _ *rankFinding) { i.Workload.Name = "web2" },
		"container": func(_ *rankItem, f *rankFinding) { f.Container = "sidecar" },
		"package":   func(_ *rankItem, f *rankFinding) { f.Package = "libssl3" },
		"version":   func(_ *rankItem, f *rankFinding) { f.Version = "3.0.2" },
		"type":      func(_ *rankItem, f *rankFinding) { f.PackageType = "rpm" },
		"purl":      func(_ *rankItem, f *rankFinding) { f.PURL = "pkg:deb/y" },
		"id":        func(_ *rankItem, f *rankFinding) { f.ID = "CVE-2" },
		"control":   func(_ *rankItem, f *rankFinding) { f.Kind = "control" },
		// Moving text between two fields is another finding.
		"boundary": func(i *rankItem, _ *rankFinding) { i.Workload.Namespace, i.Workload.Kind = "shopD", "eployment" },
	} {
		i, g := item, f
		change(&i, &g)
		require.NotEqual(t, base, findingFingerprint(i, g), name)
	}
}

func TestSARIFEmptyRankingIsValid(t *testing.T) {
	run, _, _ := sarifRun(t, `{"total": 0, "returned": 0, "truncated": false, "items": []}`)
	require.Empty(t, run.Results)
	require.Empty(t, run.Invocations[0].ToolExecutionNotifications)
}

func TestSARIFOutputFileMatchesStdout(t *testing.T) {
	want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "sarif")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "prioritize.sarif")
	stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "SARIF", "-o", path)
	require.NoError(t, err)
	require.Empty(t, stdout)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

func TestSARIFInvalidRankingIsAnError(t *testing.T) {
	_, _, _, err := runCommand(t, "invalid JSON", nil, "--format", "sarif")
	require.ErrorContains(t, err, "could not read the ranking")
}

// Without listed findings the report has no results, and says why rather than
// reading as a clean report.
func TestSARIFZeroTopFindingsIsNotACleanReport(t *testing.T) {
	var answer map[string]any
	require.NoError(t, json.Unmarshal([]byte(sampleAnswer), &answer))
	answer["items"].([]any)[0].(map[string]any)["top_findings"] = []any{}
	raw, err := json.Marshal(answer)
	require.NoError(t, err)
	run, _, _ := sarifRun(t, string(raw), "--top-findings", "0")
	require.Empty(t, run.Results)
	require.Equal(t, "1 workload(s) are ranked, but no finding is listed (--top-findings 0), so the report has no results", *run.Invocations[0].ToolExecutionNotifications[1].Message.Text)
}
