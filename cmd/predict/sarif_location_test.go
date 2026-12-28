package predict

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	gitv5 "github.com/go-git/go-git/v5"
	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteSARIF_PhysicalLocation(t *testing.T) {
	// Run outside any git worktree, so the path stays relative to the
	// working directory.
	t.Chdir(t.TempDir())
	res := sampleResult()
	res.Results[0].Source = &pss.Source{File: filepath.Join("manifests", "app.yaml"), Line: 12, Column: 5, UTF16Column: 3}

	var buf bytes.Buffer
	require.NoError(t, writeSARIF(&buf, res))

	var report sarifReport
	require.NoError(t, json.Unmarshal(buf.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 1)
	location := report.Runs[0].Results[0].Locations[0]
	require.NotNil(t, location.PhysicalLocation)
	assert.Equal(t, "manifests/app.yaml", location.PhysicalLocation.ArtifactLocation.URI)
	assert.Equal(t, sarifRegion{StartLine: 12, StartColumn: 3}, location.PhysicalLocation.Region)
	assert.Equal(t, "test-ns/Deployment/failing-app/main", location.LogicalLocations[0].FullyQualifiedName)
}

func TestWriteSARIF_NoPhysicalLocationWithoutSource(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, writeSARIF(&buf, sampleResult()))
	assert.NotContains(t, buf.String(), "physicalLocation")
	assert.NotContains(t, buf.String(), "columnKind")
}

func TestWriteSARIF_OmitsUnavailableColumn(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, column := range []int{0, -1} {
		t.Run(fmt.Sprint(column), func(t *testing.T) {
			res := sampleResult()
			res.Results[0].Source = &pss.Source{File: "app.yaml", Line: 12, Column: 5, UTF16Column: column}

			var buf bytes.Buffer
			require.NoError(t, writeSARIF(&buf, res))
			assert.Contains(t, buf.String(), `"startLine": 12`)
			assert.NotContains(t, buf.String(), `"startColumn"`)
		})
	}
}

func TestSARIFArtifactURI(t *testing.T) {
	// Outside any git worktree, paths are relative to the working directory.
	wd, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Chdir(wd)
	outside := filepath.Join(filepath.Dir(wd), "elsewhere", "pod.yaml")

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"relative path", filepath.Join("manifests", "app.yaml"), "manifests/app.yaml"},
		{"uncleaned relative path", "./manifests/../manifests/app.yaml", "manifests/app.yaml"},
		{"absolute path under the working directory", filepath.Join(wd, "manifests", "app.yaml"), "manifests/app.yaml"},
		{"absolute path outside the working directory", outside, fileURI(outside)},
		{"relative path outside the working directory", filepath.Join("..", "elsewhere", "pod.yaml"), fileURI(outside)},
		{"characters a URI must escape", filepath.Join("my manifests", "app#1.yaml"), "my%20manifests/app%231.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sarifArtifactURI(tc.path))
		})
	}
}

// TestSARIFArtifactURIInGitWorktree checks that a manifest in a git worktree
// gets a path relative to the worktree's root, which is what Code Scanning
// resolves it against, even when the command runs from a subdirectory.
func TestSARIFArtifactURIInGitWorktree(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	_, err = gitv5.PlainInit(root, false)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "deploy"), 0o750))
	t.Chdir(filepath.Join(root, "deploy"))

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"relative path in a subdirectory", "pod.yaml", "deploy/pod.yaml"},
		{"relative path in a sibling directory", filepath.Join("..", "other", "pod.yaml"), "other/pod.yaml"},
		{"absolute path", filepath.Join(root, "deploy", "pod.yaml"), "deploy/pod.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sarifArtifactURI(tc.path))
		})
	}
}

// fileURI returns the file URI of the absolute path path.
func fileURI(path string) string {
	if runtime.GOOS == "windows" {
		return "file:///" + filepath.ToSlash(path)
	}
	return "file://" + filepath.ToSlash(path)
}

// TestRunPSSSARIFLocatesLocalManifests runs the command on a manifest
// directory and checks that each finding points at its workload's file and
// line, which GitHub Code Scanning requires to accept the report.
func TestRunPSSSARIFLocatesLocalManifests(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.Mkdir("manifests", 0o750))
	require.NoError(t, os.WriteFile(filepath.Join("manifests", "workloads.yaml"), []byte(stdinManifests), 0o600))

	output := filepath.Join(dir, "pss.sarif")
	err := runPSS(context.Background(), &pssFlags{
		level:  "Baseline",
		format: "sarif",
		output: output,
	}, []string{"manifests/"})
	require.ErrorContains(t, err, "PSS compliance check failed")

	data, err := os.ReadFile(output)
	require.NoError(t, err)
	var report sarifReport
	require.NoError(t, json.Unmarshal(data, &report))
	require.Len(t, report.Runs, 1)
	require.NotEmpty(t, report.Runs[0].Results)

	// The Deployment starts on line 1, the Pod after the "---" on line 22.
	wantLines := map[string]int{"web": 1, "worker": 22}
	for _, result := range report.Runs[0].Results {
		location := result.Locations[0]
		name := location.LogicalLocations[0].Name
		require.NotNil(t, location.PhysicalLocation, name)
		assert.Equal(t, "manifests/workloads.yaml", location.PhysicalLocation.ArtifactLocation.URI, name)
		assert.Equal(t, sarifRegion{StartLine: wantLines[name], StartColumn: 1}, location.PhysicalLocation.Region, name)
	}
}

func TestRunPSSOutputColumnUnits(t *testing.T) {
	const prefix = `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"prefix"},"data":{"label":"%s"}} `
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"privileged-pod"},"spec":{"containers":[{"name":"app","image":"nginx:1.25","securityContext":{"privileged":true}}]}}`
	const list = `{"apiVersion":"v1","kind":"List","items":[` + pod + `]}`
	t.Setenv("GITHUB_STEP_SUMMARY", "")

	for _, tc := range []struct {
		name          string
		label         string
		record        string
		sarifColumn   int
		actionsColumn int
	}{
		{"ASCII JSON stream", "abc", pod, 92, 92},
		{"Unicode JSON stream", "é中😀", pod, 93, 98},
		// The Pod is located at its own item, 42 characters into the List.
		{"Unicode before an inline List", "é中😀", list, 135, 140},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile("workloads.json", []byte(fmt.Sprintf(prefix, tc.label)+tc.record), 0o600))

			var sarif bytes.Buffer
			err := runPSS(t.Context(), &pssFlags{
				level: "Baseline", format: "sarif", stdout: &sarif,
			}, []string{"workloads.json"})
			require.ErrorContains(t, err, "PSS compliance check failed")

			var report sarifReport
			require.NoError(t, json.Unmarshal(sarif.Bytes(), &report))
			require.Len(t, report.Runs, 1)
			require.Len(t, report.Runs[0].Results, 1)
			location := report.Runs[0].Results[0].Locations[0]
			require.NotNil(t, location.PhysicalLocation)
			assert.Equal(t, "privileged-pod", location.LogicalLocations[0].Name)
			assert.Equal(t, sarifRegion{StartLine: 1, StartColumn: tc.sarifColumn}, location.PhysicalLocation.Region)
			assert.Equal(t, "utf16CodeUnits", report.Runs[0].ColumnKind)

			var actions bytes.Buffer
			err = runPSS(t.Context(), &pssFlags{
				level: "Baseline", format: "github-actions", stdout: &actions,
			}, []string{"workloads.json"})
			require.ErrorContains(t, err, "PSS compliance check failed")
			assert.Contains(t, actions.String(), fmt.Sprintf("file=workloads.json,line=1,col=%d,", tc.actionsColumn))
		})
	}
}

// TestRunPSSSARIFListItemColumnUnits checks List items that share a line with
// non-ASCII text before them: each is reported on its own line, at its own
// column, which SARIF counts in UTF-16 code units and GitHub Actions in bytes.
func TestRunPSSSARIFListItemColumnUnits(t *testing.T) {
	pod := func(name, label string) string {
		return `{apiVersion: v1, kind: Pod, metadata: {name: ` + name + `, annotations: {label: "` + label + `"}}, ` +
			`spec: {containers: [{name: app, image: nginx, securityContext: {privileged: true}}]}}`
	}
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	t.Chdir(t.TempDir())
	// é, 中 and 😀 are 2, 3 and 4 bytes, and 1, 1 and 2 UTF-16 code units.
	first := "  " + pod("a", "é中😀") + ", " + pod("b", "😀") + ", " + pod("c", "") + ","
	second := "  " + pod("d", "")
	manifest := "# 😀\napiVersion: v1\nkind: List\nitems: [\n" + first + "\n" + second + "\n]\n"
	require.NoError(t, os.WriteFile("list.yaml", []byte(manifest), 0o600))

	byteColumn := func(line, name string) int {
		return strings.Index(line, "{apiVersion: v1, kind: Pod, metadata: {name: "+name+",") + 1
	}
	want := map[string]struct{ line, sarifColumn, actionsColumn int }{
		"a": {5, 3, 3},
		"b": {5, byteColumn(first, "b") - 5, byteColumn(first, "b")},
		"c": {5, byteColumn(first, "c") - 7, byteColumn(first, "c")},
		"d": {6, 3, 3},
	}

	var sarif bytes.Buffer
	err := runPSS(t.Context(), &pssFlags{level: "Baseline", format: "sarif", stdout: &sarif}, []string{"list.yaml"})
	require.ErrorContains(t, err, "PSS compliance check failed")
	var report sarifReport
	require.NoError(t, json.Unmarshal(sarif.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	assert.Equal(t, "utf16CodeUnits", report.Runs[0].ColumnKind)
	require.Len(t, report.Runs[0].Results, len(want))

	var actions bytes.Buffer
	err = runPSS(t.Context(), &pssFlags{level: "Baseline", format: "github-actions", stdout: &actions}, []string{"list.yaml"})
	require.ErrorContains(t, err, "PSS compliance check failed")

	got := map[string]sarifRegion{}
	for _, result := range report.Runs[0].Results {
		location := result.Locations[0]
		require.NotNil(t, location.PhysicalLocation)
		got[location.LogicalLocations[0].Name] = location.PhysicalLocation.Region
	}
	for name, w := range want {
		assert.Equal(t, sarifRegion{StartLine: w.line, StartColumn: w.sarifColumn}, got[name], name)
		assert.Contains(t, actions.String(),
			fmt.Sprintf("line=%d,col=%d,title=PSS Baseline%%3A Privileged::Pod/%s ", w.line, w.actionsColumn, name))
	}
}

// TestRunPSSSARIFFromRepositorySubdirectory runs the command from a
// subdirectory of a git worktree and checks that the findings still point at
// the manifest's path from the worktree's root.
func TestRunPSSSARIFFromRepositorySubdirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	_, err = gitv5.PlainInit(root, false)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(root, "deploy"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(root, "deploy", "workloads.yaml"), []byte(stdinManifests), 0o600))
	t.Chdir(filepath.Join(root, "deploy"))

	output := filepath.Join(t.TempDir(), "pss.sarif")
	err = runPSS(context.Background(), &pssFlags{
		level:  "Baseline",
		format: "sarif",
		output: output,
	}, []string{"workloads.yaml"})
	require.ErrorContains(t, err, "PSS compliance check failed")

	data, err := os.ReadFile(output)
	require.NoError(t, err)
	var report sarifReport
	require.NoError(t, json.Unmarshal(data, &report))
	require.Len(t, report.Runs, 1)
	require.NotEmpty(t, report.Runs[0].Results)
	for _, result := range report.Runs[0].Results {
		location := result.Locations[0]
		require.NotNil(t, location.PhysicalLocation, location.LogicalLocations[0].Name)
		assert.Equal(t, "deploy/workloads.yaml", location.PhysicalLocation.ArtifactLocation.URI)
	}
}

// TestRunPSSSARIFFromStdinHasNoPhysicalLocation checks that manifests read
// from stdin, which have no file to point at, keep only logical locations.
func TestRunPSSSARIFFromStdinHasNoPhysicalLocation(t *testing.T) {
	output := filepath.Join(t.TempDir(), "pss.sarif")
	err := runPSS(context.Background(), &pssFlags{
		level:  "Baseline",
		format: "sarif",
		output: output,
		stdin:  strings.NewReader(stdinManifests),
	}, []string{"-"})
	require.ErrorContains(t, err, "PSS compliance check failed")

	data, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Contains(t, string(data), "logicalLocations")
	assert.NotContains(t, string(data), "physicalLocation")
}
