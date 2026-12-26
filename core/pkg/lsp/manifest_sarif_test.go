package lsp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	gitserver "github.com/go-git/go-git/v5/plumbing/transport/server"
	"github.com/kubescape/kubescape/v4/core/core"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sarifFinding struct {
	PartialFingerprints map[string]string
	Locations           []struct {
		PhysicalLocation struct{ Region struct{ StartLine int } }
	}
}

func TestChangedCloneSARIF(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "pod.yaml")
	pod := podManifest("web", false)
	require.NoError(t, os.WriteFile(path, []byte(pod), 0600))
	scan, err := realScanner(t).Scan(ctx, core.LocalInput{Paths: []string{dir}})
	require.NoError(t, err)
	scan.Session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Repo
	scan.Session.Metadata.ContextMetadata = reporthandlingv2.ContextMetadata{RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{}}
	// Model a clone with no public root and a different working-directory file.
	for id, source := range scan.Session.ResourceSource {
		scan.Session.CloneRoots[id] = dir
		source.Path = ""
		scan.Session.ResourceSource[id] = source
	}
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("pod.yaml", []byte("\n\n"+pod), 0600))
	read := func() sarifFinding {
		t.Helper()
		output := filepath.Join(t.TempDir(), "scan.sarif")
		p := printerv2.NewSARIFPrinter(false)
		require.NoError(t, p.SetWriter(ctx, output))
		require.NoError(t, p.ActionPrint(ctx, scan.Session, nil))
		require.NoError(t, p.CloseWriter())
		raw, err := os.ReadFile(output)
		require.NoError(t, err)
		var report struct {
			Runs []struct{ Results []sarifFinding }
		}
		require.NoError(t, json.Unmarshal(raw, &report))
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		return report.Runs[0].Results[0]
	}
	before := read()
	require.Equal(t, 1, before.Locations[0].PhysicalLocation.Region.StartLine)
	const logical = "kubescapeLogicalFindingFingerprint"
	const precise = "kubescapeFindingFingerprint"
	require.NotEmpty(t, before.PartialFingerprints[logical])
	require.NotContains(t, before.PartialFingerprints, precise)
	require.NoError(t, os.WriteFile(path, []byte(pod+"\n# changed\n"), 0600))
	after := read()
	require.Equal(t, 1, after.Locations[0].PhysicalLocation.Region.StartLine)
	require.Equal(t, before.PartialFingerprints[logical], after.PartialFingerprints[logical])
	require.NotContains(t, after.PartialFingerprints, precise)
}

func TestSARIFLogicalFingerprintTracksNamedWorkloadAcrossReorder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pods.yaml")
	bad, good := podManifest("web", false), podManifest("other", true)
	scanFingerprints := func(data string) []string {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
		return scanLogicalFingerprints(t, dir)
	}
	before := scanFingerprints(bad + "---\n" + good)
	after := scanFingerprints(good + "---\n" + bad)
	require.Len(t, before, 1)
	require.Equal(t, before, after)
	duplicates := scanFingerprints(bad + "---\n" + bad)
	require.Len(t, duplicates, 2)
	require.NotEqual(t, duplicates[0], duplicates[1], "duplicate identities must remain distinct")
}

func scanSARIFResults(t *testing.T, paths ...string) []sarifFinding {
	t.Helper()
	ctx := t.Context()
	scan, err := realScanner(t).Scan(ctx, core.LocalInput{Paths: paths})
	require.NoError(t, err)
	for id := range scan.Session.CloneRoots {
		require.Equal(t, "pod.yaml", scan.Session.ResourceSource[id].RelativePath)
		resource, ok := scan.Session.GetResource(id)
		require.True(t, ok)
		require.Equal(t, id, resource.GetID())
	}
	output := filepath.Join(t.TempDir(), "scan.sarif")
	p := printerv2.NewSARIFPrinter(false)
	require.NoError(t, p.SetWriter(ctx, output))
	require.NoError(t, p.ActionPrint(ctx, scan.Session, nil))
	require.NoError(t, p.CloseWriter())
	raw, err := os.ReadFile(output)
	require.NoError(t, err)
	var report struct {
		Runs []struct {
			Results []sarifFinding
		}
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	return report.Runs[0].Results
}

func scanLogicalFingerprints(t *testing.T, paths ...string) []string {
	t.Helper()
	var keys []string
	for _, finding := range scanSARIFResults(t, paths...) {
		key := finding.PartialFingerprints["kubescapeLogicalFindingFingerprint"]
		require.NotEmpty(t, key)
		keys = append(keys, key)
	}
	return keys
}

const (
	githubOne = "https://github.com/owner/one"
	githubTwo = "https://github.com/owner/two"
	projectA  = "https://dev.azure.com/owner/a/_git/r"
	projectB  = "https://dev.azure.com/owner/b/_git/r"
)

// Serve the same Pod at every URL and ref without network access.
func serveSARIFRepositories(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	tree, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(podManifest("web", false)), 0600))
	_, err = tree.Add("pod.yaml")
	require.NoError(t, err)
	author := &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}
	hash, err := tree.Commit("add pod", &git.CommitOptions{Author: author})
	require.NoError(t, err)
	tip, err := tree.Commit("same pod", &git.CommitOptions{Author: author, AllowEmptyCommits: true})
	require.NoError(t, err)
	for _, branch := range []string{"main", "release"} {
		require.NoError(t, repo.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName(branch), hash)))
	}
	client.InstallProtocol("https", gitserver.NewServer(gitserver.MapLoader{
		githubOne + ".git": repo.Storer,
		githubTwo + ".git": repo.Storer,
		projectA:           repo.Storer,
		projectB:           repo.Storer,
	}))
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	t.Setenv("GITHUB_TOKEN", "test-token")
	t.Setenv("AZURE_TOKEN", "test-token")
	return hash.String(), tip.String()
}

func TestSARIFAliasedGitCheckout(t *testing.T) {
	serveSARIFRepositories(t)
	dir := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skipf("cannot symlink temp directory: %v", err)
	}

	// Git resolves the symlink, while the clone cache keeps the original path.
	scan := func(tmp string) string {
		t.Helper()
		t.Setenv("TMPDIR", tmp)
		t.Setenv("TMP", tmp)
		t.Setenv("TEMP", tmp)
		results := scanSARIFResults(t, githubOne+"/tree/main")
		require.Len(t, results, 1)
		result := results[0]
		require.NotEmpty(t, result.Locations)
		require.Equal(t, 1, result.Locations[0].PhysicalLocation.Region.StartLine)
		require.NotContains(t, result.PartialFingerprints, "kubescapeFindingFingerprint")
		key := result.PartialFingerprints["kubescapeLogicalFindingFingerprint"]
		require.NotEmpty(t, key)
		return key
	}
	require.Equal(t, scan(dir), scan(alias))
}

func TestSARIFLogicalFingerprintAcrossRepositoryScans(t *testing.T) {
	serveSARIFRepositories(t)
	alone := func(url string) string {
		t.Helper()
		keys := scanLogicalFingerprints(t, url)
		require.Len(t, keys, 1)
		return keys[0]
	}
	first := alone(githubOne + "/tree/main")
	together := scanLogicalFingerprints(t, githubOne+"/tree/main", githubTwo+"/tree/main")
	again := alone(githubOne + "/tree/main")
	other := alone(githubTwo + "/tree/main")
	release := alone(githubOne + "/tree/release")
	require.Len(t, together, 2)
	assert.Equal(t, first, again)
	assert.NotEqual(t, first, other)
	assert.NotEqual(t, first, release)
	assert.ElementsMatch(t, []string{first, other}, together)
}

func TestSARIFLogicalFingerprintProjectAndCommit(t *testing.T) {
	first, second := serveSARIFRepositories(t)
	const otherURL = githubTwo + "/tree/main"
	other := scanLogicalFingerprints(t, otherURL)
	require.Len(t, other, 1)
	for _, pair := range []struct{ name, left, right string }{
		{"default", projectA, projectB},
		{"branch", projectA + "?version=GBmain", projectB + "?version=GBmain"},
		{"commit", githubOne + "/commit/" + first, githubOne + "/commit/" + second},
	} {
		t.Run(pair.name, func(t *testing.T) {
			left := scanLogicalFingerprints(t, pair.left)
			right := scanLogicalFingerprints(t, pair.right)
			require.Len(t, left, 1)
			require.Len(t, right, 1)
			assert.NotEqual(t, left, right)
			// Use a third repository so each checkout gets a catalog prefix.
			assert.ElementsMatch(t, []string{left[0], other[0]}, scanLogicalFingerprints(t, pair.left, otherURL))
			assert.ElementsMatch(t, []string{right[0], other[0]}, scanLogicalFingerprints(t, pair.right, otherURL))
		})
	}
}
