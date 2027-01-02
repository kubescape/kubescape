package prioritize

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	require.True(t, lastRankedEvery, "the report asks for every finding in scope")
	require.Equal(t, "kubescape", run.Tool.Driver.Name)
	require.Equal(t, "kubescape-prioritize/namespace=*/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=false/", *run.AutomationDetails.ID)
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
	fp := r.PartialFingerprints[sarifFingerprintKey].(string)
	require.Len(t, fp, 64)
	require.Equal(t, fp+":1", r.PartialFingerprints[sarifLineHashKey], "GitHub matches alerts on primaryLocationLineHash")

	require.Len(t, run.Tool.Driver.Rules, 1)
	require.Equal(t, "9.0", run.Tool.Driver.Rules[0].Properties["security-severity"])
	require.Equal(t, "error", run.Tool.Driver.Rules[0].DefaultConfiguration.Level)

	// The answer's warnings are in the report, and also go to standard
	// error, as for the other formats.
	var notes []string
	for _, n := range run.Invocations[0].ToolExecutionNotifications {
		notes = append(notes, *n.Message.Text)
	}
	require.Equal(t, []string{"Services could not all be listed"}, notes)
	require.Contains(t, stderr, "Services could not all be listed")
	require.EqualValues(t, 2, run.Properties["workloads"])
	require.EqualValues(t, 1, run.Properties["results"])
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

// The report always holds the whole scope: GitHub Code Scanning closes an
// alert that is missing from the next upload, so a cut ranking would close
// alerts of findings that are still there.
func TestSARIFRefusesLimitAndTopFindings(t *testing.T) {
	for _, args := range [][]string{{"--limit", "5"}, {"--top-findings", "0"}, {"--top-findings", "20", "--limit", "50"}} {
		stdout, _, got, err := runCommand(t, sampleAnswer, nil, append([]string{"--format", "sarif"}, args...)...)
		require.ErrorContains(t, err, "--format sarif reports every finding in scope, so --limit and --top-findings do not apply", args)
		require.Contains(t, stdout, "Usage:")
		require.Nil(t, got, "the cluster is not read for a bad flag")
	}
	// The other formats still take them, from the ranking they always used.
	_, _, got, err := runCommand(t, sampleAnswer, nil, "--format", "json", "--limit", "5")
	require.NoError(t, err)
	require.False(t, lastRankedEvery)
	require.Equal(t, 5, got["limit"])
}

// The filters are part of the category, so reports of two scopes keep their
// own alerts; the flags are passed to the ranking as for the other formats.
func TestSARIFCategoryNamesTheScope(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {"namespace": "all namespaces", "min_severity": "High"}`,
		`"scope": {"namespace": "shop", "min_severity": "Critical", "exposure": ["open", "external"], "loaded_only": true, "fixable_only": true}`, 1)
	stdout, _, got, err := runCommand(t, answer, nil, "--format", "sarif", "-n", "shop", "--min-severity", "Critical", "--exposure", "open,external", "--loaded-only", "--fixable-only")
	require.NoError(t, err)
	require.Equal(t, map[string]any{"namespace": "shop", "min_severity": "Critical", "exposure": "open,external", "loaded_only": true, "fixable_only": true}, got)
	var report sarif.Report
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	require.Equal(t, "kubescape-prioritize/namespace=shop/min-severity=Critical/exposure=external,open/loaded-only=true/fixable-only=true/include-controls=false/", *report.Runs[0].AutomationDetails.ID)
}

// Two successive uploads of the same findings, ranked differently (scores
// and ranks moved, and the order of the workloads and findings changed), give
// the same alerts: the same rule, location and primaryLocationLineHash for
// each finding. The same CVE in two containers of one workload is two alerts.
func TestSARIFSuccessiveRunsKeepEveryAlert(t *testing.T) {
	type alert struct{ rule, uri, hash string }
	alerts := func(answer string) map[alert]bool {
		run, _, _ := sarifRun(t, answer)
		out := map[alert]bool{}
		for _, r := range run.Results {
			hash, _ := r.PartialFingerprints[sarifLineHashKey].(string)
			require.NotEmpty(t, hash, "every result gives the primaryLocationLineHash GitHub matches alerts on")
			a := alert{*r.RuleID, *r.Locations[0].PhysicalLocation.ArtifactLocation.URI, hash}
			require.False(t, out[a], "two results share an alert: %v", a)
			out[a] = true
		}
		return out
	}
	first := alerts(twoWorkloadsAnswer)
	require.Len(t, first, 4)

	// The next run: the ClusterRole is now first, web's findings scored and
	// ordered differently.
	var answer map[string]any
	require.NoError(t, json.Unmarshal([]byte(twoWorkloadsAnswer), &answer))
	items := answer["items"].([]any)
	items[0], items[1] = items[1], items[0]
	items[0].(map[string]any)["rank"], items[1].(map[string]any)["rank"] = 1, 2
	findings := items[1].(map[string]any)["top_findings"].([]any)
	slices.Reverse(findings)
	for i, f := range findings {
		f.(map[string]any)["score"] = 10 + i
	}
	raw, err := json.Marshal(answer)
	require.NoError(t, err)
	require.Equal(t, first, alerts(string(raw)))

	webCVE := 0
	for a := range first {
		if a.rule == "CVE-1" && a.uri == "cluster/shop/deployment/web.yaml" {
			webCVE++
		}
	}
	require.Equal(t, 2, webCVE, "CVE-1 in the app and sidecar containers of web is two alerts")
}

// GitHub Code Scanning keeps only the top 5,000 results of a run, so such a
// report is an error, not a file that fails to upload.
func TestSARIFTooManyResultsIsAnError(t *testing.T) {
	findings := make([]string, 0, sarifMaxResults+1)
	for i := range sarifMaxResults + 1 {
		findings = append(findings, fmt.Sprintf(`{"id":"CVE-%d","package":"p","version":"1","severity":"High","score":70}`, i))
	}
	answer := `{"total":1,"items":[{"rank":1,"score":70,"workload":{"namespace":"shop","kind":"Deployment","name":"web"},"exposure":{"value":"open"},"blast_radius":{"value":"none"},"top_findings":[` + strings.Join(findings, ",") + `]}]}`
	stdout, _, _, err := runCommand(t, answer, nil, "--format", "sarif")
	require.ErrorContains(t, err, "the SARIF report would have 5001 results, more than the 5000 GitHub Code Scanning keeps from one run (it drops the rest); narrow it with --namespace")
	require.Empty(t, stdout)

	// At the limit it is written.
	answer = strings.Replace(answer, ","+findings[sarifMaxResults], "", 1)
	stdout, _, _, err = runCommand(t, answer, nil, "--format", "sarif")
	require.NoError(t, err)
	require.Contains(t, stdout, `"results": 5000`)
}

// A run with --include-controls ranks more findings than one without, so it
// is another category: a run without it would close every control alert.
func TestSARIFCategoryNamesIncludeControls(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {"namespace": "all namespaces", "min_severity": "High"}`,
		`"scope": {"namespace": "all namespaces", "min_severity": "High", "include_controls": true}`, 1)
	stdout, _, got, err := runCommand(t, answer, nil, "--format", "sarif", "--include-controls")
	require.NoError(t, err)
	require.Equal(t, true, got["include_controls"])
	var report sarif.Report
	require.NoError(t, json.Unmarshal([]byte(stdout), &report))
	require.Equal(t, "kubescape-prioritize/namespace=*/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=true/", *report.Runs[0].AutomationDetails.ID)
}

// An incomplete ranking leaves findings out, and an upload without them
// would close their alerts: no report is written, and the error says how to
// get one.
func TestSARIFRefusesAnIncompleteRanking(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {`, `"incomplete": true, "scope": {`, 1)
	stdout, stderr, _, err := runCommand(t, answer, nil, "--format", "sarif")
	require.ErrorContains(t, err, "--format sarif needs a complete ranking")
	require.ErrorContains(t, err, "narrow it with --namespace")
	require.Empty(t, stdout)
	// The warnings that say what is missing are still written.
	require.Contains(t, stderr, "Services could not all be listed")

	// The JSON format still shows the incomplete answer.
	stdout, _, _, err = runCommand(t, answer, nil, "--format", "json")
	require.NoError(t, err)
	require.Contains(t, stdout, `"incomplete": true`)
}

// -o writes nothing either: a file left from the refused run would be
// uploaded by the next step of a pipeline.
func TestSARIFIncompleteRankingWritesNoFile(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {`, `"incomplete": true, "scope": {`, 1)
	path := filepath.Join(t.TempDir(), "report.sarif")
	_, _, _, err := runCommand(t, answer, nil, "--format", "sarif", "-o", path)
	require.ErrorContains(t, err, "--format sarif needs a complete ranking")
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "no report file is left: %v", statErr)
}

// A cluster-wide report and a report of a namespace named "all" cover
// different findings, so they do not share a category: uploading one would
// close the other's alerts.
func TestSARIFClusterWideCategoryIsNotANamespace(t *testing.T) {
	category := func(namespace string, args ...string) string {
		answer := strings.Replace(sampleAnswer, `"scope": {"namespace": "all namespaces"`, `"scope": {"namespace": "`+namespace+`"`, 1)
		run, _, _ := sarifRun(t, answer, args...)
		return *run.AutomationDetails.ID
	}
	require.Equal(t, "kubescape-prioritize/namespace=*/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=false/", category("all namespaces"))
	require.Equal(t, "kubescape-prioritize/namespace=all/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=false/", category("all", "-n", "all"))
}

// --sarif-category adds a name, such as the cluster's, so that the reports
// of two clusters uploaded to one repository keep their own alerts.
func TestSARIFCategoryAddsTheGivenName(t *testing.T) {
	run, _, _ := sarifRun(t, sampleAnswer, "--sarif-category", " prod-eu ")
	require.Equal(t, "kubescape-prioritize/prod-eu/namespace=*/min-severity=High/exposure=any/loaded-only=false/fixable-only=false/include-controls=false/", *run.AutomationDetails.ID)

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--format", "json", "--sarif-category", "prod"}, "--sarif-category only applies to --format sarif"},
		{[]string{"--sarif-category", "prod"}, "--sarif-category only applies to --format sarif"},
		{[]string{"--format", "sarif", "--sarif-category", ""}, `--sarif-category must be a name without a slash, such as the cluster's (got "")`},
		{[]string{"--format", "sarif", "--sarif-category", "  "}, `--sarif-category must be a name without a slash, such as the cluster's (got "")`},
		{[]string{"--format", "sarif", "--sarif-category", "eu/prod"}, `--sarif-category must be a name without a slash, such as the cluster's (got "eu/prod")`},
	} {
		stdout, _, got, err := runCommand(t, sampleAnswer, nil, tc.args...)
		require.ErrorContains(t, err, tc.want, tc.args)
		require.Contains(t, stdout, "Usage:", tc.args)
		require.Nil(t, got, "the cluster is not read for a bad flag")
	}
}

// With --exposure, a failed Service, Ingress or Gateway API list can keep a
// workload out of the ranking whose exposure was not seen; an upload would
// close its alerts. Without --exposure every workload is kept, with its
// exposure unknown, so the report is written.
func TestSARIFRefusesAnExposureFilterWithoutExternalExposure(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {"namespace": "all namespaces", "min_severity": "High"}`,
		`"external_exposure_incomplete": true, "scope": {"namespace": "all namespaces", "min_severity": "High", "exposure": ["external"]}`, 1)
	path := filepath.Join(t.TempDir(), "report.sarif")
	stdout, _, _, err := runCommand(t, answer, nil, "--format", "sarif", "--exposure", "external", "-o", path)
	require.ErrorContains(t, err, "--format sarif with --exposure needs the external exposure of every workload")
	require.Empty(t, stdout)
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "no report file is left: %v", statErr)

	unfiltered := strings.Replace(sampleAnswer, `"scope": {`, `"external_exposure_incomplete": true, "scope": {`, 1)
	run, _, _ := sarifRun(t, unfiltered)
	require.NotEmpty(t, run.Results)
}

// With --include-controls, the controls of a workload created after its last
// configuration scan are left out until the next scan; an upload would close
// their alerts, so no report is written.
func TestSARIFRefusesControlsPendingAScan(t *testing.T) {
	answer := strings.Replace(sampleAnswer, `"scope": {"namespace": "all namespaces", "min_severity": "High"}`,
		`"controls_pending_scan": 2, "scope": {"namespace": "all namespaces", "min_severity": "High", "include_controls": true}`, 1)
	path := filepath.Join(t.TempDir(), "report.sarif")
	stdout, _, _, err := runCommand(t, answer, nil, "--format", "sarif", "--include-controls", "-o", path)
	require.ErrorContains(t, err, "--format sarif with --include-controls needs a configuration scan of every workload, and 2 workload(s) were created after their last one")
	require.Empty(t, stdout)
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "no report file is left: %v", statErr)
}
