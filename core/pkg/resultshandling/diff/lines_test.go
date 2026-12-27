package diff

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// twoPods has privileged: true on lines 11 and 23.
const twoPods = `apiVersion: v1
kind: Pod
metadata:
  name: a
  namespace: dev
spec:
  containers:
    - name: c
      image: busybox
      securityContext:
        privileged: true
---
apiVersion: v1
kind: Pod
metadata:
  name: b
  namespace: dev
spec:
  containers:
    - name: c
      image: busybox
      securityContext:
        privileged: true
`

const (
	podAID         = "path=2019171079/api=/v1/dev/Pod/a" // app.yaml:0
	podBID         = "path=2002393460/api=/v1/dev/Pod/b" // app.yaml:1
	serviceAccount = "path=2019171079/api=/v1/dev/ServiceAccount/sa"
	privilegedPath = "spec.containers[0].securityContext.privileged"
	hostPath       = "spec.hostNetwork"
)

type headResource struct {
	id       string
	evidence []evidencePath
}

func deletePath(path string) evidencePath { return evidencePath{DeletePath: path} }

// lineDiff diffs a base report where the resources pass C-0057 with a head
// report where they fail it as evidence says, read from app.yaml in repo,
// with locations as the head's findingLocations field ("" leaves it out). It
// returns the lines the CI formats report, sorted, and their output. GitHub
// Actions reports 0 for an annotation without a line.
func lineDiff(t *testing.T, repo, locations string, resources ...headResource) (map[string][]int, map[string]string) {
	t.Helper()
	summary := summaryDetails{Controls: map[string]controlSummary{"C-0057": {ScoreFactor: 7}}}
	base := scanReport{SummaryDetails: summary}
	head := scanReport{SummaryDetails: summary}
	if locations != "" {
		head.FindingLocations = json.RawMessage(locations)
	}
	for _, r := range resources {
		source := &resourceSourceInfo{Path: repo, RelativePath: "app.yaml", FileType: "YAML"}
		base.Resources = append(base.Resources, resourceEntry{ResourceID: r.id, Source: source})
		head.Resources = append(head.Resources, resourceEntry{ResourceID: r.id, Source: source})
		base.Results = append(base.Results, makeResult(r.id, makeControl("C-0057", "Privileged container", "passed")))
		failed := makeControl("C-0057", "Privileged container", "failed")
		failed.Rules = []ruleEntry{{Name: "rule-privilege-escalation", Status: "failed", Paths: r.evidence}}
		head.Results = append(head.Results, makeResult(r.id, failed))
	}
	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)

	var sarif, sast, codeQuality, actions bytes.Buffer
	require.NoError(t, PrintSARIF(&sarif, cs, ""))
	require.NoError(t, PrintGitLabSAST(&sast, cs, ""))
	require.NoError(t, PrintGitLabCodeQuality(&codeQuality, cs, ""))
	require.NoError(t, PrintGitHubActions(&actions, cs, ""))
	outputs := map[string]string{"sarif": sarif.String(), "gitlab-sast": sast.String(), "gitlab-codequality": codeQuality.String(), "github-actions": actions.String()}

	lines := map[string][]int{}
	var sarifReport struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						Region struct{ StartLine int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(sarif.Bytes(), &sarifReport))
	for _, result := range sarifReport.Runs[0].Results {
		lines["sarif"] = append(lines["sarif"], result.Locations[0].PhysicalLocation.Region.StartLine)
	}
	var sastReport struct {
		Vulnerabilities []struct {
			Location struct {
				StartLine int `json:"start_line"`
			} `json:"location"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(sast.Bytes(), &sastReport))
	for _, v := range sastReport.Vulnerabilities {
		lines["gitlab-sast"] = append(lines["gitlab-sast"], v.Location.StartLine)
	}
	var codeQualityReport []struct {
		Location struct {
			Lines struct{ Begin int } `json:"lines"`
		} `json:"location"`
	}
	require.NoError(t, json.Unmarshal(codeQuality.Bytes(), &codeQualityReport))
	for _, issue := range codeQualityReport {
		lines["gitlab-codequality"] = append(lines["gitlab-codequality"], issue.Location.Lines.Begin)
	}
	annotationLine := regexp.MustCompile(`,line=(\d+),`)
	for _, annotation := range strings.Split(actions.String(), "\n") {
		if !strings.HasPrefix(annotation, "::error ") {
			continue
		}
		line := 0
		if m := annotationLine.FindStringSubmatch(annotation); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
		lines["github-actions"] = append(lines["github-actions"], line)
	}
	for format := range lines {
		sort.Ints(lines[format])
	}
	return lines, outputs
}

// inEveryFormat is the lines of want in every CI format. GitHub Actions has no
// line for an annotation the others put on line 1.
func inEveryFormat(want ...int) map[string][]int {
	sort.Ints(want)
	actions := make([]int, len(want))
	for i, line := range want {
		if line != 1 {
			actions[i] = line
		}
	}
	sort.Ints(actions)
	return map[string][]int{"sarif": want, "gitlab-sast": want, "gitlab-codequality": want, "github-actions": actions}
}

func writeApp(t *testing.T, content string) string {
	t.Helper()
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.yaml"), []byte(content), 0o600))
	return repo
}

var bothPods = []headResource{
	{id: podAID, evidence: []evidencePath{deletePath(privilegedPath)}},
	{id: podBID, evidence: []evidencePath{deletePath(privilegedPath)}},
}

// twoPodsLocations is the field a scan of twoPods writes for C-0057.
const twoPodsLocations = `{
	"` + podAID + `": {"line": 2, "evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 11}]},
	"` + podBID + `": {"line": 14, "evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 23}]}}`

// A new finding is reported on the line the head scan resolved for its
// evidence, each resource of a file on its own line.
func TestCIFormatsReportTheLineTheHeadScanResolved(t *testing.T) {
	lines, _ := lineDiff(t, writeApp(t, twoPods), twoPodsLocations, bothPods...)
	assert.Equal(t, inEveryFormat(11, 23), lines)
}

// The line is the one the scan resolved, from the bytes it read. An edit to
// the manifest after the scan, even one that keeps the Pod's name and index,
// doesn't move it: the diff doesn't read the file. Nor does it need one.
func TestCIFormatsKeepTheScanTimeLineAfterAnEdit(t *testing.T) {
	edited := "# two lines added\n# after the head scan\n" + strings.Replace(twoPods, "        privileged: true\n", "", 1)
	for name, repo := range map[string]string{
		"edited":  writeApp(t, edited),
		"deleted": t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			lines, _ := lineDiff(t, repo, twoPodsLocations, bothPods...)
			assert.Equal(t, inEveryFormat(11, 23), lines)
		})
	}
}

// A report written before the field existed, or by a scan that could not
// verify its manifests, has no line for its findings: they keep line 1, and
// their GitHub Actions annotations no line, as before the field existed. So
// does a malformed field, or one without the finding's key, byte for byte.
func TestCIFormatsWithoutALocationKeepLineOne(t *testing.T) {
	repo := writeApp(t, twoPods)
	lines, want := lineDiff(t, repo, "", bothPods...)
	assert.Equal(t, inEveryFormat(1, 1), lines)
	for name, field := range map[string]string{
		"null":           `null`,
		"a string":       `"11"`,
		"an array":       `[{"line": 11}]`,
		"empty":          `{}`,
		"zero line":      `{"` + podAID + `": {"line": 0, "evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 0}]}}`,
		"negative line":  `{"` + podAID + `": {"line": -2, "evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": -11}]}}`,
		"huge line":      `{"` + podAID + `": {"line": 1e12, "evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 1000000000000}]}}`,
		"fraction":       `{"` + podAID + `": {"evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 11.5}]}}`,
		"text line":      `{"` + podAID + `": {"evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": "11"}]}}`,
		"two lines":      `{"` + podAID + `": {"evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 11}, {"controlID": "C-0057", "path": "$.` + privilegedPath + `", "line": 12}]}}`,
		"other control":  `{"` + podAID + `": {"evidence": [{"controlID": "C-0041", "path": "` + privilegedPath + `", "line": 11}]}}`,
		"other path":     `{"` + podAID + `": {"evidence": [{"controlID": "C-0057", "path": "spec.containers[1].securityContext.privileged", "line": 11}]}}`,
		"other resource": `{"` + podAID + `": {"evidence": [{"controlID": "C-0057", "path": "` + privilegedPath + `", "evidenceResourceID": "` + serviceAccount + `", "line": 11}]}}`,
		"only own line":  `{"` + podAID + `": {"line": 2}, "` + podBID + `": {"line": 14}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, got := lineDiff(t, repo, field, bothPods...)
			assert.Equal(t, want, got)
		})
	}
}

// A report names its files, and may come from another job: its source.path
// can point anywhere. The diff opens no file there. A manifest in that folder,
// with the resource where the report says, gives no line, and a line from the
// field is not checked against it.
func TestDiffOpensNoFileTheReportNames(t *testing.T) {
	elsewhere := writeApp(t, twoPods)
	lines, _ := lineDiff(t, elsewhere, "", bothPods...)
	assert.Equal(t, inEveryFormat(1, 1), lines)

	lines, _ = lineDiff(t, elsewhere, `{"`+podAID+`": {"evidence": [{"controlID": "C-0057", "path": "`+privilegedPath+`", "line": 5}]}}`, bothPods...)
	assert.Equal(t, inEveryFormat(1, 5), lines)

	// Nor can a later change: the package doesn't import the manifest reader.
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, spec := range file.Imports {
			assert.NotContains(t, spec.Path.Value, "locationresolver", "%s reads manifests", name)
		}
	}
}

// Each failed path of a control has the line of its own entry, keyed by the
// control, the resource, the path and, for evidence of another resource, that
// resource. A path without an entry keeps line 1, not the resource's line,
// and a finding without a field path has the line of the resource's document.
func TestEachEvidenceHasTheLineOfItsOwnEntry(t *testing.T) {
	locations := `{"` + podAID + `": {"line": 2, "evidence": [
		{"controlID": "C-0057", "path": "` + privilegedPath + `", "line": 11},
		{"controlID": "C-0057", "path": "` + hostPath + `", "line": 6},
		{"controlID": "C-0057", "path": "` + privilegedPath + `", "evidenceResourceID": "` + serviceAccount + `", "line": 30}]}}`
	pod := func(evidence ...evidencePath) headResource { return headResource{id: podAID, evidence: evidence} }
	for name, tc := range map[string]struct {
		resource headResource
		want     []int
	}{
		"several paths":               {pod(deletePath(privilegedPath), evidencePath{ReviewPath: "$." + hostPath}, evidencePath{FixPath: fixPath{Path: privilegedPath}}), []int{6, 11, 11}},
		"another resource's evidence": {pod(evidencePath{ResourceID: serviceAccount, DeletePath: privilegedPath}), []int{30}},
		"a path without an entry":     {pod(deletePath("spec.containers[1].securityContext.privileged")), []int{1}},
		"another resource unlisted":   {pod(evidencePath{ResourceID: podBID, DeletePath: privilegedPath}), []int{1}},
		"a fix command":               {pod(evidencePath{FixCommand: "kubectl label pod a x=y"}), []int{2}},
		"a rule without paths":        {pod(), []int{2}},
	} {
		t.Run(name, func(t *testing.T) {
			lines, _ := lineDiff(t, t.TempDir(), locations, tc.resource)
			assert.Equal(t, inEveryFormat(tc.want...), lines)
		})
	}
}
