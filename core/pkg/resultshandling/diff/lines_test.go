package diff

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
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

// The IDs a scan gives these resources: the path hash is the FNV hash of
// "<relative path>:<workload index>". They were taken from real scans.
const (
	podAID        = "path=2019171079/api=/v1/dev/Pod/a"  // app.yaml:0
	podBID        = "path=2002393460/api=/v1/dev/Pod/b"  // app.yaml:1
	podAfterGapID = "path=2527896830/api=/v1/dev/Pod/g"  // gap.yaml:0
	listItemID    = "path=694256396/api=/v1/dev/Pod/one" // list.yaml:0
	jsonPodID     = "path=99612442/api=/v1/dev/Pod/j"    // pod.json:0
)

// podAfterGap is a Pod after a document with no workload. privileged: true is
// on line 13.
const podAfterGap = `# only a comment
---
apiVersion: v1
kind: Pod
metadata:
  name: g
  namespace: dev
spec:
  containers:
    - name: c
      image: busybox
      securityContext:
        privileged: true
`

// listOfOne is a Pod in a List. privileged: true is on line 14.
const listOfOne = `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: one
      namespace: dev
    spec:
      containers:
        - name: c
          image: busybox
          securityContext:
            privileged: true
`

// jsonPod has "privileged": true on line 8.
const jsonPod = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "j", "namespace": "dev"},
  "spec": {
    "containers": [
      {"name": "c", "image": "busybox",
       "securityContext": {"privileged": true}}
    ]
  }
}
`

const privilegedPath = "spec.containers[0].securityContext.privileged"

type headResource struct {
	id       string
	evidence []evidencePath
}

func deletePath(path string) evidencePath { return evidencePath{DeletePath: path} }

// lineDiff writes file into a repository, diffs a base report where the
// resources pass with a head report where they fail as evidence says, and
// returns the lines the CI formats report, sorted. GitHub Actions reports 0
// for an annotation without a line.
func lineDiff(t *testing.T, name, file, fileType string, resources ...headResource) map[string][]int {
	t.Helper()
	repo := t.TempDir()
	if file != "" {
		require.NoError(t, os.WriteFile(filepath.Join(repo, name), []byte(file), 0o600))
	}
	summary := summaryDetails{Controls: map[string]controlSummary{"C-0057": {ScoreFactor: 7}}}
	base := scanReport{SummaryDetails: summary}
	head := scanReport{SummaryDetails: summary}
	for _, r := range resources {
		source := &resourceSourceInfo{Path: repo, RelativePath: name, FileType: fileType}
		base.Resources = append(base.Resources, resourceEntry{ResourceID: r.id, Source: source})
		head.Resources = append(head.Resources, resourceEntry{ResourceID: r.id, Source: source})
		base.Results = append(base.Results, makeResult(r.id, makeControl("C-0057", "Privileged container", "passed")))
		failed := makeControl("C-0057", "Privileged container", "failed")
		failed.Rules = []ruleEntry{{Name: "rule-privilege-escalation", Status: "failed", Paths: r.evidence}}
		head.Results = append(head.Results, makeResult(r.id, failed))
	}
	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	require.Len(t, cs.New, len(resources))

	lines := map[string][]int{}
	var sarif, sast, codeQuality, actions bytes.Buffer
	require.NoError(t, PrintSARIF(&sarif, cs, ""))
	require.NoError(t, PrintGitLabSAST(&sast, cs, ""))
	require.NoError(t, PrintGitLabCodeQuality(&codeQuality, cs, ""))
	require.NoError(t, PrintGitHubActions(&actions, cs, ""))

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
	return lines
}

// inEveryFormat is the lines of want in every CI format. GitHub Actions has no
// line for an annotation the others put on line 1.
func inEveryFormat(want ...int) map[string][]int {
	actions := make([]int, len(want))
	for i, line := range want {
		if line != 1 {
			actions[i] = line
		}
	}
	sort.Ints(actions)
	return map[string][]int{"sarif": want, "gitlab-sast": want, "gitlab-codequality": want, "github-actions": actions}
}

// A new finding is reported on the line of its evidence in the head manifest,
// as kubescape scan reports it.
func TestCIFormatsReportTheLineOfANewFinding(t *testing.T) {
	missingField := evidencePath{FixPath: fixPath{Path: "spec.containers[0].securityContext.readOnlyRootFilesystem"}}
	tests := []struct {
		name, file, content, fileType string
		resources                     []headResource
		want                          map[string][]int
	}{
		{
			name: "two documents", file: "app.yaml", content: twoPods, fileType: "YAML",
			resources: []headResource{{podAID, []evidencePath{deletePath(privilegedPath)}}, {podBID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(11, 23),
		},
		{
			name: "a document after one without a workload", file: "gap.yaml", content: podAfterGap, fileType: "YAML",
			resources: []headResource{{podAfterGapID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(13),
		},
		{
			// kubescape scan reports this fix path on line 13 as well.
			name: "a missing field", file: "gap.yaml", content: podAfterGap, fileType: "YAML",
			resources: []headResource{{podAfterGapID, []evidencePath{missingField}}},
			want:      inEveryFormat(13),
		},
		{
			name: "a null field", file: "app.yaml", content: strings.Replace(twoPods, "      securityContext:\n        privileged: true\n---", "      securityContext: null\n---", 1), fileType: "YAML",
			resources: []headResource{{podAID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(10),
		},
		{
			name: "an item of a List", file: "list.yaml", content: listOfOne, fileType: "YAML",
			resources: []headResource{{listItemID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(14),
		},
		{
			name: "a JSON manifest", file: "pod.json", content: jsonPod, fileType: "JSON",
			resources: []headResource{{jsonPodID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(8),
		},
		{
			name: "a finding without a path is on the kind line", file: "app.yaml", content: twoPods, fileType: "YAML",
			resources: []headResource{{podBID, nil}},
			want:      inEveryFormat(14),
		},
		{
			name: "evidence of another resource is on the kind line", file: "app.yaml", content: twoPods, fileType: "YAML",
			resources: []headResource{{podBID, []evidencePath{{ResourceID: podAID, DeletePath: privilegedPath}}}},
			want:      inEveryFormat(14),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, lineDiff(t, tt.file, tt.content, tt.fileType, tt.resources...))
		})
	}
}

// A line is reported only when the file on disk still holds the resource
// where the head scan read it. Otherwise the finding keeps line 1, and its
// GitHub Actions annotation has no line.
func TestCIFormatsKeepLineOneWhenTheHeadManifestCannotBeMatched(t *testing.T) {
	swapped := strings.SplitN(twoPods, "---\n", 2)
	tests := []struct {
		name, file, content, fileType string
	}{
		{name: "the resources changed places", file: "app.yaml", content: swapped[1] + "---\n" + swapped[0], fileType: "YAML"},
		{name: "the resource is gone", file: "app.yaml", content: swapped[0], fileType: "YAML"},
		{name: "the file is gone", file: "app.yaml", fileType: "YAML"},
		{name: "the file no longer parses", file: "app.yaml", content: twoPods + "---\n: [\n", fileType: "YAML"},
		{name: "a resource rendered from a Helm chart", file: "app.yaml", content: twoPods, fileType: "Helm Chart"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, inEveryFormat(1), lineDiff(t, tt.file, tt.content, tt.fileType, headResource{podBID, []evidencePath{deletePath(privilegedPath)}}))
		})
	}
}

// A report names its files, and may come from another job: no line is read
// from a file outside the scan root, even one that holds the resource. The
// printers don't ask for one, as the finding has no repository path, and the
// lines don't read one either.
func TestHeadLinesReadNoFileOutsideTheScanRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "..", "app.yaml"), []byte(twoPods), 0o600))
	outside := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "b", "namespace": "dev"},
	})
	outside.SetPath("../app.yaml:1")
	head := &scanReport{Resources: []resourceEntry{{
		ResourceID: outside.GetID(),
		Source:     &resourceSourceInfo{Path: root, RelativePath: "../app.yaml", FileType: "YAML"},
	}}}
	change := ControlChange{ResourceID: outside.GetID(), EvidenceType: evidenceTypeDeletePath, Path: privilegedPath}

	assert.Empty(t, headManifestSources(head))
	assert.Zero(t, newHeadLines(&ChangeSet{headSources: headManifestSources(head)}).line(change))

	// The same file inside the root has the line.
	inside := &scanReport{Resources: []resourceEntry{{
		ResourceID: podBID,
		Source:     &resourceSourceInfo{Path: filepath.Dir(root), RelativePath: "app.yaml", FileType: "YAML"},
	}}}
	change.ResourceID = podBID
	assert.Equal(t, 23, newHeadLines(&ChangeSet{headSources: headManifestSources(inside)}).line(change))
}
