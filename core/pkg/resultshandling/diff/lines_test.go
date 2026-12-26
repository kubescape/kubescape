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
	lines, _ := repoLineDiff(t, repo, name, fileType, resources...)
	return lines
}

// repoLineDiff is lineDiff for a repository the caller wrote, with the
// resources read from name, a path in report form. It also returns the
// change set.
func repoLineDiff(t *testing.T, repo, name, fileType string, resources ...headResource) (map[string][]int, *ChangeSet) {
	t.Helper()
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
	return lines, cs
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
			name: "the first of two documents", file: "app.yaml", content: twoPods, fileType: "YAML",
			resources: []headResource{{podAID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(11),
		},
		{
			name: "the second of two documents", file: "app.yaml", content: twoPods, fileType: "YAML",
			resources: []headResource{{podBID, []evidencePath{deletePath(privilegedPath)}}},
			want:      inEveryFormat(23),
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

// The formats sort no finding: each finding of a two-document file gets the
// line of its own resource, not the other's.
func TestHeadLinesGiveEachResourceOfAFileItsOwnLine(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.yaml"), []byte(twoPods), 0o600))
	_, cs := repoLineDiff(t, repo, "app.yaml", "YAML",
		headResource{podAID, []evidencePath{deletePath(privilegedPath)}},
		headResource{podBID, []evidencePath{deletePath(privilegedPath)}})

	want := map[string]int{podAID: 11, podBID: 23}
	lines := newHeadLines(cs)
	require.Len(t, cs.New, len(want))
	for _, change := range cs.New {
		assert.Equal(t, want[change.ResourceID], lines.line(change), change.ResourceID)
	}
}

// workloadID is the resource ID a scan gives the Pod named name, read as
// workload index of the file at relativePath, spelled as the scan's OS spells
// it.
func workloadID(name, relativePath string, index int) string {
	lw := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": "dev"},
	})
	lw.SetPath(relativePath + ":" + strconv.Itoa(index))
	return lw.GetID()
}

// The scan reads files as they are on disk, so the diff does too: a manifest
// that is a link, or is in a linked folder, has a line only if the link stays
// in the scan root. A link out of it keeps the line 1 the formats gave before.
func TestHeadLinesFollowNoLinkOutOfTheScanRoot(t *testing.T) {
	tests := []struct {
		name   string
		link   func(root, outside string) error
		source string
		want   map[string][]int
	}{
		{
			name: "a manifest linked out of the root",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join("..", "outside", "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(1),
		},
		{
			name: "a folder linked out of the root",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join("..", "outside"), filepath.Join(root, "k8s"))
			},
			source: "k8s/app.yaml",
			want:   inEveryFormat(1),
		},
		{
			name:   "a folder linked out of the root by an absolute link",
			link:   func(root, outside string) error { return os.Symlink(outside, filepath.Join(root, "k8s")) },
			source: "k8s/app.yaml",
			want:   inEveryFormat(1),
		},
		{
			name: "a manifest linked in the root",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join("real", "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(23),
		},
		{
			name:   "a folder linked in the root",
			link:   func(root, outside string) error { return os.Symlink("real", filepath.Join(root, "k8s")) },
			source: "k8s/app.yaml",
			want:   inEveryFormat(23),
		},
		{
			name: "a manifest linked in the root by an absolute link",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join(root, "real", "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(23),
		},
		{
			name: "a folder linked in the root by an absolute link",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "k8s"))
			},
			source: "k8s/app.yaml",
			want:   inEveryFormat(23),
		},
		{
			name: "a manifest linked out of the root by an absolute link",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join(outside, "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(1),
		},
		{
			// repo-other starts with the root's name, but is not in it.
			name: "a manifest linked to a folder named like the root",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join(root+"-other", "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(1),
		},
		{
			name: "a manifest linked to a folder named like the root by a relative link",
			link: func(root, outside string) error {
				return os.Symlink(filepath.Join("..", "repo-other", "app.yaml"), filepath.Join(root, "app.yaml"))
			},
			source: "app.yaml",
			want:   inEveryFormat(1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			root, outside := filepath.Join(dir, "repo"), filepath.Join(dir, "outside")
			for _, folder := range []string{outside, filepath.Join(root, "real"), root + "-other"} {
				require.NoError(t, os.MkdirAll(folder, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(folder, "app.yaml"), []byte(twoPods), 0o600))
			}
			if err := tt.link(root, outside); err != nil {
				t.Skipf("symbolic links are not available: %v", err)
			}
			lines, _ := repoLineDiff(t, root, tt.source, "YAML", headResource{workloadID("b", tt.source, 1), []evidencePath{deletePath(privilegedPath)}})
			assert.Equal(t, tt.want, lines)
		})
	}
}

// A scan root reached through a link, as /tmp is on macOS, is the folder the
// link points to: a manifest in it, and an absolute link in it written with
// either path of the root, have their line.
func TestHeadLinesInAScanRootReachedThroughALink(t *testing.T) {
	tests := []struct {
		name   string
		link   func(root, physical string) error
		source string
	}{
		{name: "a manifest", source: "real/app.yaml"},
		{
			name: "an absolute link through the root's link",
			link: func(root, physical string) error {
				return os.Symlink(filepath.Join(root, "real", "app.yaml"), filepath.Join(physical, "app.yaml"))
			},
			source: "app.yaml",
		},
		{
			name: "an absolute link to the root's folder",
			link: func(root, physical string) error {
				return os.Symlink(filepath.Join(physical, "real"), filepath.Join(physical, "k8s"))
			},
			source: "k8s/app.yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			physical, root := filepath.Join(dir, "repo"), filepath.Join(dir, "link")
			require.NoError(t, os.MkdirAll(filepath.Join(physical, "real"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(physical, "real", "app.yaml"), []byte(twoPods), 0o600))
			if err := os.Symlink(physical, root); err != nil {
				t.Skipf("symbolic links are not available: %v", err)
			}
			if tt.link != nil {
				require.NoError(t, tt.link(root, physical))
			}
			lines, _ := repoLineDiff(t, root, tt.source, "YAML", headResource{workloadID("b", tt.source, 1), []evidencePath{deletePath(privilegedPath)}})
			assert.Equal(t, inEveryFormat(23), lines)
		})
	}
}

// A scan on Windows hashes the native path, k8s\app.yaml, into the resource
// ID, while its report, like one made on Linux or macOS, gives the relative
// path as k8s/app.yaml. Both IDs find the resource.
func TestHeadLinesMatchTheResourceIDOfAScanOnAnyOS(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(repo, "k8s"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "k8s", "app.yaml"), []byte(twoPods), 0o600))
	for _, spelling := range []string{"k8s/app.yaml", `k8s\app.yaml`} {
		for name, want := range map[string]int{"a": 11, "b": 23} {
			index := 0
			if name == "b" {
				index = 1
			}
			t.Run(spelling+" "+name, func(t *testing.T) {
				lines, _ := repoLineDiff(t, repo, "k8s/app.yaml", "YAML", headResource{workloadID(name, spelling, index), []evidencePath{deletePath(privilegedPath)}})
				assert.Equal(t, inEveryFormat(want), lines)
			})
		}
	}
}

// The two spellings of a path can give two workloads of a file the same ID:
// "k8s/fbssoea.yaml:6" and "k8s\fbssoea.yaml:10" have the same FNV hash. The
// diff can't tell which workload a report with that ID means, so it gives no
// line, rather than maybe another workload's. Other workloads keep theirs.
func TestHeadLinesGiveNoLineForAnIDTwoWorkloadsShare(t *testing.T) {
	const name = "k8s/fbssoea.yaml"
	require.Equal(t, workloadID("dup", name, 6), workloadID("dup", `k8s\fbssoea.yaml`, 10))

	// Eleven copies of the first Pod of twoPods, renamed: privileged: true is
	// on line 11 + 12*i of copy i.
	pod := strings.Replace(strings.SplitN(twoPods, "---\n", 2)[0], "name: a\n", "name: dup\n", 1)
	repo := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(repo, "k8s"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(name)), []byte(strings.Repeat(pod+"---\n", 11)), 0o600))

	for _, tt := range []struct {
		name string
		id   string
		want map[string][]int
	}{
		{name: "the shared ID", id: workloadID("dup", name, 6), want: inEveryFormat(1)},
		{name: "another workload", id: workloadID("dup", name, 3), want: inEveryFormat(11 + 12*3)},
		{name: "another workload of a scan on Windows", id: workloadID("dup", `k8s\fbssoea.yaml`, 3), want: inEveryFormat(11 + 12*3)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lines, _ := repoLineDiff(t, repo, name, "YAML", headResource{tt.id, []evidencePath{deletePath(privilegedPath)}})
			assert.Equal(t, tt.want, lines)
		})
	}
}
