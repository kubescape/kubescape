package mcpserver

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/version"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

type fixPlanOutput struct {
	Counts struct {
		Actions         int `json:"actions"`
		Workloads       int `json:"workloads"`
		FixableFindings int `json:"fixable_findings"`
		Unresolved      int `json:"unresolved"`
		NotFixable      int `json:"not_fixable"`
		InSeveralImages int `json:"in_several_images"`
	} `json:"counts"`
	Total      int             `json:"total"`
	Returned   int             `json:"returned"`
	Truncated  bool            `json:"truncated"`
	NarrowWith map[string]any  `json:"narrow_with"`
	Items      []fixPlanAction `json:"items"`
	Warnings   []string        `json:"warnings"`
	Scope      map[string]any  `json:"scope"`
}

// deploymentRunning is a Deployment whose pod template runs image in
// container app, the container workloadReport names.
func deploymentRunning(ns, name, image string) *unstructured.Unstructured {
	d := unstructuredDeployment(ns, name, map[string]any{"app": name})
	_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": image}}, "spec", "template", "spec", "containers")
	return d
}

func callFixPlan(t *testing.T, reports []*storagev1.VulnerabilityManifest, objects []runtime.Object, args any) *mcp.CallToolResult {
	t.Helper()
	return callFixPlanWithSummaries(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, objects, args)
}

func callFixPlanWithSummaries(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, objects []runtime.Object, args any) *mcp.CallToolResult {
	t.Helper()
	ksServer := newHTTPStorageServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifestsummaries":
			w.Header().Set("Content-Type", "application/json")
			list := *summaries
			list.TypeMeta = metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}
			_ = json.NewEncoder(w).Encode(&list)
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifests":
			page := &storagev1.VulnerabilityManifestList{}
			for _, m := range reports {
				page.Items = append(page.Items, *m)
			}
			writeExposureManifestPage(w, page)
		default:
			http.Error(w, "unexpected request "+r.URL.Path, http.StatusBadRequest)
		}
	}, objects...)
	createFixPlanTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "fix_plan", args))
}

func fixPlan(t *testing.T, reports []*storagev1.VulnerabilityManifest, objects []runtime.Object, args map[string]any) fixPlanOutput {
	t.Helper()
	return fixPlanWithSummaries(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, objects, args)
}

func fixPlanWithSummaries(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, objects []runtime.Object, args map[string]any) fixPlanOutput {
	t.Helper()
	result := callFixPlanWithSummaries(t, reports, summaries, objects, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out fixPlanOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

// debMatch is a grype match on a Debian package, fixed in the given versions.
func debMatch(id, severity, pkg, installed string, fixedIn ...string) storagev1.Match {
	m := storagev1.Match{
		Vulnerability: storagev1.Vulnerability{VulnerabilityMetadata: storagev1.VulnerabilityMetadata{ID: id, Severity: severity}},
		Artifact:      storagev1.GrypePackage{Name: pkg, Version: installed, Type: "deb"},
	}
	if len(fixedIn) > 0 {
		m.Vulnerability.Fix = storagev1.Fix{State: "fixed", Versions: fixedIn}
	}
	return m
}

func fixPlanFixture() ([]*storagev1.VulnerabilityManifest, []runtime.Object) {
	nginx := []storagev1.Match{
		debMatch("CVE-1", "Critical", "openssl", "3.0.11-1", "3.0.13-1"),
		// Fixed in two release lines: only the one above 3.0.11-1 applies,
		// and it is higher than CVE-1's, so it is the version to take.
		debMatch("CVE-2", "High", "openssl", "3.0.11-1", "1.1.1w-0", "3.0.14-1"),
		debMatch("CVE-3", "High", "libxml2", "2.9.14-2"), // no fix
	}
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web1", "sha-nginx", false, "", nginx...),
		workloadReport("prod", "web2", "sha-nginx", false, "", nginx...),
		workloadReport("prod", "cache", "sha-redis", false, "", debMatch("CVE-4", "High", "zlib", "1:1.2.13", "1:1.3")),
	}
	objects := []runtime.Object{
		deploymentRunning("prod", "web1", "nginx:1.25"),
		// Another spelling of the same image.
		deploymentRunning("prod", "web2", "docker.io/library/nginx:1.25"),
		deploymentRunning("prod", "cache", "redis:7"),
	}
	return reports, objects
}

// One action per image, whatever its spelling; packages get the version that
// fixes every CVE. Actions are ranked by the scores of the most urgent
// findings they clear: nginx clears a Critical in two workloads, redis a High
// in one. Each workload's score after the action is that of its most urgent
// finding left, here CVE-3, which has no fix.
func TestFixPlanGroupsByImageAndRanksByScoreCleared(t *testing.T) {
	reports, objects := fixPlanFixture()
	out := fixPlan(t, reports, objects, map[string]any{})

	require.Equal(t, 2, out.Total)
	require.Equal(t, 2, out.Counts.Actions)
	require.Equal(t, 3, out.Counts.Workloads)
	require.Equal(t, 5, out.Counts.FixableFindings, "CVE-1 and CVE-2 in web1 and web2, CVE-4 in cache")
	require.Equal(t, 2, out.Counts.NotFixable, "CVE-3 in web1 and web2")

	nginx, redis := out.Items[0], out.Items[1]
	require.Equal(t, 1, nginx.Rank)
	require.Equal(t, "upgrade_image", nginx.Action)
	require.Equal(t, "docker.io/library/nginx:1.25", nginx.Image)
	require.Len(t, nginx.Workloads, 2, "web1 and web2 spell the image differently")
	cleared := 0
	for _, w := range nginx.Workloads {
		require.Equal(t, []string{"app"}, w.Containers)
		require.Greater(t, w.ScoreBefore, w.ScoreAfter)
		require.NotZero(t, w.ScoreAfter, "CVE-3 has no fix and stays")
		cleared += w.ScoreBefore // CVE-1 is each workload's most urgent finding
	}
	require.Equal(t, cleared, nginx.ScoreCleared)
	require.Equal(t, 4, nginx.Clears.Findings)
	require.Zero(t, nginx.Clears.LoadedCriticalHigh, "the reports are not filtered, so loaded is unknown")
	require.Equal(t, map[string]int{"Critical": 2, "High": 2}, nginx.Clears.BySeverity)
	require.Equal(t, 1, nginx.PackagesTot)
	require.Equal(t, "openssl", nginx.Packages[0].Name)
	require.Equal(t, "3.0.14-1", nginx.Packages[0].FixVersion, "the version that fixes both CVEs")
	require.Equal(t, []string{"CVE-1", "CVE-2"}, nginx.Packages[0].CVEs)
	require.Empty(t, nginx.Unresolved)

	require.Equal(t, "docker.io/library/redis:7", redis.Image)
	require.Equal(t, 2, redis.Rank)
	require.Len(t, redis.Workloads, 1)
	require.Equal(t, 0, redis.Workloads[0].ScoreAfter, "its only finding is cleared")
	require.Equal(t, redis.Workloads[0].ScoreBefore, redis.ScoreCleared)
	require.Equal(t, "1:1.3", redis.Packages[0].FixVersion)
	require.Greater(t, nginx.ScoreCleared, redis.ScoreCleared)
}

// Of two actions with the same score_cleared, the one that clears more loaded
// Critical and High findings comes first.
func TestFixPlanTieBreaksOnLoadedCriticalHigh(t *testing.T) {
	a := &fixPlanAction{Image: "a", ScoreCleared: 100, Clears: fixPlanClears{LoadedCriticalHigh: 1, Findings: 50}}
	b := &fixPlanAction{Image: "b", ScoreCleared: 100, Clears: fixPlanClears{LoadedCriticalHigh: 9, Findings: 10}}
	list := []*fixPlanAction{a, b}
	sortFixPlanActions(list)
	require.Equal(t, []*fixPlanAction{b, a}, list)
}

func rawVersions(vs []*version.Version) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Raw)
	}
	return out
}

func TestFixesAbove(t *testing.T) {
	for _, tc := range []struct {
		name, installed, fixedIn, pkgType string
		want                              []string
	}{
		{"one release line above", "3.0.11-1", "1.1.1w-0, 3.0.13-1", "deb", []string{"3.0.13-1"}},
		{"several above, lowest first", "3.0.11-1", "3.1.0-1, 3.0.13-1", "deb", []string{"3.0.13-1", "3.1.0-1"}},
		{"duplicates once", "1.0", "1.1, 1.1", "deb", []string{"1.1"}},
		{"deb epoch", "1:1.2.13", "1:1.3", "deb", []string{"1:1.3"}},
		{"apk", "1.36.1-r15", "1.36.1-r29", "apk", []string{"1.36.1-r29"}},
		{"unknown type: fuzzy", "1.0", "1.10, 1.9", "binary", []string{"1.9", "1.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, reason := fixesAbove([]string{tc.installed}, tc.fixedIn, tc.pkgType)
			require.Empty(t, reason)
			require.Equal(t, tc.want, rawVersions(v))
		})
	}
	for _, tc := range []struct {
		name, installed, fixedIn, pkgType, reason string
	}{
		// A version at or below the installed one is not an upgrade.
		{"none above", "2.0.0", "1.5.0, 1.2.0", "go-module", unresolvedNoneAbove},
		{"equal is not above", "2.0.0", "2.0.0", "go-module", unresolvedNoneAbove},
		{"no fixed version", "1.0", "", "deb", unresolvedNoneAbove},
		{"not comparable", "1.0.0", "not a version", "go-module", unresolvedUncomparable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, reason := fixesAbove([]string{tc.installed}, tc.fixedIn, tc.pkgType)
			require.Nil(t, v)
			require.Equal(t, tc.reason, reason)
		})
	}
}

// A finding whose fixed versions are all at or below the installed one has
// no known upgrade: it is not cleared, it stays in score_after, and the
// action lists it under unresolved. An image with only such findings is not
// an action, and a warning names it.
func TestFixPlanFindingWithoutAnUpgradeIsNotCleared(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "api", "sha-api", false, "",
			debMatch("CVE-1", "Critical", "libfoo", "2.0.0", "1.5.0", "1.2.0"),
			debMatch("CVE-2", "High", "openssl", "3.0.11-1", "3.0.13-1"),
		),
		workloadReport("prod", "old", "sha-old", false, "", debMatch("CVE-3", "High", "libbar", "2.0.0", "1.0.0")),
	}
	objects := []runtime.Object{deploymentRunning("prod", "api", "api:1"), deploymentRunning("prod", "old", "old:1")}
	out := fixPlan(t, reports, objects, map[string]any{})

	require.Equal(t, 1, out.Total, "old has no known upgrade, so it is not an action")
	require.Equal(t, 1, out.Counts.FixableFindings)
	require.Equal(t, 2, out.Counts.Unresolved)
	a := out.Items[0]
	require.Equal(t, "docker.io/library/api:1", a.Image)
	require.Equal(t, 1, a.Clears.Findings)
	require.Equal(t, "openssl", a.Packages[0].Name)
	require.Len(t, a.Unresolved, 1)
	require.Equal(t, "libfoo", a.Unresolved[0].Name)
	require.Equal(t, []string{"1.2.0", "1.5.0"}, a.Unresolved[0].FixedIn)
	require.Equal(t, []string{"CVE-1"}, a.Unresolved[0].CVEs)
	require.Equal(t, unresolvedNoneAbove, a.Unresolved[0].Reason)
	w := a.Workloads[0]
	require.Equal(t, w.ScoreBefore, w.ScoreAfter, "the Critical stays, so the workload's score does not drop")
	require.Less(t, a.ScoreCleared, w.ScoreBefore, "score_cleared is the High that is cleared")
	require.Contains(t, strings.Join(out.Warnings, "\n"), "1 image(s) have fixed versions, but none that is an upgrade known to fix them, so they are not actions (counts.unresolved includes their findings): docker.io/library/old:1")
}

// Fixed versions that cannot be compared give no upgrade either.
func TestFixPlanUncomparableVersionsAreUnresolved(t *testing.T) {
	m := debMatch("CVE-1", "High", "mod", "1.0.0", "not a version")
	m.Artifact.Type = "go-module"
	reports := []*storagev1.VulnerabilityManifest{workloadReport("prod", "api", "sha-api", false, "", m, debMatch("CVE-2", "High", "openssl", "3.0.11-1", "3.0.13-1"))}
	out := fixPlan(t, reports, []runtime.Object{deploymentRunning("prod", "api", "api:1")}, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Equal(t, 1, out.Counts.Unresolved)
	require.Equal(t, unresolvedUncomparable, out.Items[0].Unresolved[0].Reason)
}

// A container whose image cannot be read from the live workload is left out
// of the plan, with a warning, not grouped under a guessed image.
func TestFixPlanWarnsWhenTheImageIsUnknown(t *testing.T) {
	reports, objects := fixPlanFixture()
	objects[2] = unstructuredDeployment("prod", "cache", map[string]any{"app": "cache"}) // no containers
	out := fixPlan(t, reports, objects, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "docker.io/library/nginx:1.25", out.Items[0].Image)
	require.Equal(t, 3, out.Counts.Workloads, "cache is still a ranked workload")
	require.Contains(t, strings.Join(out.Warnings, "\n"), "prod/cache/app")
}

func TestFixPlanLimitAndTopPackages(t *testing.T) {
	reports, objects := fixPlanFixture()
	out := fixPlan(t, reports, objects, map[string]any{"limit": 1, "top_packages": 1})
	require.Equal(t, 2, out.Total)
	require.Equal(t, 1, out.Returned)
	require.True(t, out.Truncated)
	require.Nil(t, out.NarrowWith, "one namespace: nothing to narrow by")

	out = fixPlan(t, reports, objects, map[string]any{"namespace": "dev"})
	require.Zero(t, out.Total)
	require.Empty(t, out.Items)

	out = fixPlan(t, reports, objects, map[string]any{"min_severity": "Critical"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "docker.io/library/nginx:1.25", out.Items[0].Image)
	require.Equal(t, []string{"CVE-1"}, out.Items[0].Packages[0].CVEs)
	require.Equal(t, "3.0.13-1", out.Items[0].Packages[0].FixVersion, "only CVE-1 is in scope")
}

func TestFixPlanRejectsBadArguments(t *testing.T) {
	reports, objects := fixPlanFixture()
	for _, args := range []any{
		[]any{"limit", 1},
		map[string]any{"limit": 0},
		map[string]any{"limit": 51},
		map[string]any{"limit": 1.5},
		map[string]any{"top_packages": 0},
		map[string]any{"top_packages": 51},
		map[string]any{"min_severity": "Severe"},
		map[string]any{"loaded_only": "yes"},
		map[string]any{"exposure": "public"},
		map[string]any{"namespace": 3},
	} {
		result := callFixPlan(t, reports, objects, args)
		require.True(t, result.IsError, "%v: %s", args, toolResultText(t, result))
		require.Contains(t, toolResultText(t, result), "INVALID_ARGUMENT", "%v", args)
	}
}

// The packages were found in the image the report was made for, so that is
// the action's image. A workload that runs another image now is still in the
// plan, with the image it runs and a warning that its report may be old.
func TestFixPlanUsesTheReportImageAndFlagsAChangedWorkload(t *testing.T) {
	reports, objects := fixPlanFixture()
	reports[2].Annotations[manifestImageTagAnnotation] = "redis:7"
	objects[2] = deploymentRunning("prod", "cache", "redis:7.2")
	out := fixPlan(t, reports, objects, map[string]any{})

	require.Equal(t, 2, out.Total)
	redis := out.Items[1]
	require.Equal(t, "docker.io/library/redis:7", redis.Image)
	require.Equal(t, map[string]string{"app": "docker.io/library/redis:7.2"}, redis.Workloads[0].RunsNow)
	require.Empty(t, out.Items[0].Workloads[0].RunsNow, "nginx runs the image of its report")
	require.Contains(t, strings.Join(out.Warnings, "\n"), "prod/cache/app (Deployment) runs docker.io/library/redis:7.2, its report is for docker.io/library/redis:7")
}

// With relevancy off, a workload has only its image's report, which names no
// workload; the VulnerabilityManifestSummary links them, and the image comes
// from that report.
func TestFixPlanImageFromTheSummaryReport(t *testing.T) {
	image := imageReport("sha-busybox", debMatch("CVE-9", "Critical", "busybox", "1.36.1-1", "1.36.1-2"))
	image.Annotations[manifestImageTagAnnotation] = "busybox:1.36.1"
	// The pod template names no image, so only the report can give it.
	objects := []runtime.Object{unstructuredDeployment("prod", "bb", map[string]any{"app": "bb"})}
	out := fixPlanWithSummaries(t, []*storagev1.VulnerabilityManifest{image}, summaryList(manifestSummary("prod", "deployment", "bb", "app", image.Name, "")), objects, map[string]any{})

	require.Equal(t, 1, out.Total, toolResultWarnings(out.Warnings))
	require.Equal(t, "docker.io/library/busybox:1.36.1", out.Items[0].Image)
	require.Equal(t, "prod", out.Items[0].Workloads[0].Namespace)
	require.Equal(t, "1.36.1-2", out.Items[0].Packages[0].FixVersion)
	require.Empty(t, out.Warnings)
}

func toolResultWarnings(w []string) string { return strings.Join(w, "\n") }

// One tag can name two images with different packages, scanned at different
// times; their digests keep them apart, as the ranking pairs reports by
// digest.
func TestFixPlanSameTagDifferentDigestsAreTwoActions(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "old", "sha-a", false, "", debMatch("CVE-1", "Critical", "openssl", "3.0.11-1", "3.0.13-1")),
		workloadReport("prod", "new", "sha-b", false, "", debMatch("CVE-2", "High", "zlib", "1:1.2.13", "1:1.3")),
	}
	for _, r := range reports {
		r.Annotations[manifestImageTagAnnotation] = "app:latest"
	}
	objects := []runtime.Object{deploymentRunning("prod", "old", "app:latest"), deploymentRunning("prod", "new", "app:latest")}
	out := fixPlan(t, reports, objects, map[string]any{})

	require.Equal(t, 2, out.Total)
	require.Equal(t, "docker.io/library/app:latest", out.Items[0].Image)
	require.Equal(t, "sha-a", out.Items[0].ImageID)
	require.Equal(t, "openssl", out.Items[0].Packages[0].Name)
	require.Equal(t, "docker.io/library/app:latest", out.Items[1].Image)
	require.Equal(t, "sha-b", out.Items[1].ImageID)
	require.Equal(t, "zlib", out.Items[1].Packages[0].Name)
	require.Empty(t, out.Warnings)
}

func TestSameImage(t *testing.T) {
	const id = "docker.io/library/nginx@sha256:6784fb0834aa7dbbe12e3d7471e69c290df3e6ba810dc38b34ae33d3c1c05f7d"
	for _, tc := range []struct {
		live, tag, id string
		same          bool
	}{
		{"nginx:1.25", "docker.io/library/nginx:1.25", id, true},
		{"index.docker.io/library/nginx:1.25", "nginx:1.25", id, true},
		{"Mirror.Example.Com/app:1", "mirror.example.com/app:1", "", true},
		{"nginx:1.25@sha256:6784fb0834aa7dbbe12e3d7471e69c290df3e6ba810dc38b34ae33d3c1c05f7d", "docker.io/library/nginx:1.25", id, true},
		{"nginx@sha256:6784fb0834aa7dbbe12e3d7471e69c290df3e6ba810dc38b34ae33d3c1c05f7d", "nginx:1.25", id, true},
		// Same digest, another repository: not the report's image.
		{"other/nginx@sha256:6784fb0834aa7dbbe12e3d7471e69c290df3e6ba810dc38b34ae33d3c1c05f7d", "nginx:1.25", id, false},
		{"nginx:1.25@sha256:0000000000000000000000000000000000000000000000000000000000000000", "nginx:1.25", id, false},
		{"nginx:1.26", "nginx:1.25", id, false},
		{"mirror.example.com/App:1", "mirror.example.com/app:1", "", false},
	} {
		require.Equal(t, tc.same, sameImage(tc.live, tc.tag, tc.id), "%s vs %s", tc.live, tc.tag)
	}
}

// A report without an image tag still gives its digest, so a workload whose
// tag comes from the live pod template joins the action of the same image.
func TestFixPlanReportWithoutTagKeepsItsDigest(t *testing.T) {
	match := debMatch("CVE-1", "Critical", "openssl", "3.0.11-1", "3.0.13-1")
	tagged := workloadReport("prod", "a", "sha-nginx", false, "", match)
	tagged.Annotations[manifestImageTagAnnotation] = "nginx:1.27"
	untagged := workloadReport("prod", "b", "sha-nginx", false, "", match)
	objects := []runtime.Object{deploymentRunning("prod", "a", "nginx:1.27"), deploymentRunning("prod", "b", "nginx:1.27")}
	out := fixPlan(t, []*storagev1.VulnerabilityManifest{tagged, untagged}, objects, map[string]any{})

	require.Equal(t, 1, out.Total)
	require.Equal(t, "sha-nginx", out.Items[0].ImageID)
	require.Len(t, out.Items[0].Workloads, 2)
}

// A report that names only a digest is not planned for a live image that
// pins another digest: the packages are the report's, not the live image's.
func TestFixPlanReportDigestConflictsWithTheLiveDigest(t *testing.T) {
	const reportID = "docker.io/library/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const liveB = "nginx@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	match := debMatch("CVE-1", "Critical", "openssl", "3.0.11-1", "3.0.13-1")
	report := workloadReport("prod", "web", reportID, false, "", match)
	out := fixPlan(t, []*storagev1.VulnerabilityManifest{report}, []runtime.Object{deploymentRunning("prod", "web", liveB)}, map[string]any{})
	require.Zero(t, out.Total)
	require.Contains(t, strings.Join(out.Warnings, "\n"), "run another image than the digest their report was made for, and the report names no tag")

	// The same digest is the report's image.
	out = fixPlan(t, []*storagev1.VulnerabilityManifest{report}, []runtime.Object{deploymentRunning("prod", "web", "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")}, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Empty(t, out.Items[0].Workloads[0].ImageUnverified)
	require.Empty(t, out.Warnings)

	// A live tag cannot be checked against the digest: it is flagged.
	out = fixPlan(t, []*storagev1.VulnerabilityManifest{report}, []runtime.Object{deploymentRunning("prod", "web", "nginx:1.27")}, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Equal(t, []string{"app"}, out.Items[0].Workloads[0].ImageUnverified)
	require.Contains(t, strings.Join(out.Warnings, "\n"), "could not be checked against the report's digest (image_unverified): prod/web/app (Deployment)")
}

// Two containers of one workload that share the reported image but run
// different images now each keep their own runs_now.
func TestFixPlanRunsNowPerContainer(t *testing.T) {
	match := debMatch("CVE-1", "Critical", "openssl", "3.0.11-1", "3.0.13-1")
	a := workloadReport("prod", "web", "sha-1", false, "", match)
	a.Annotations[manifestImageTagAnnotation] = "nginx:1.25"
	b := workloadReport("prod", "web", "sha-1", false, "", match)
	b.Name += "-side"
	b.Annotations[manifestContainerAnnotation] = "side"
	b.Annotations[manifestImageTagAnnotation] = "nginx:1.25"
	d := unstructuredDeployment("prod", "web", map[string]any{"app": "web"})
	_ = unstructured.SetNestedSlice(d.Object, []any{
		map[string]any{"name": "app", "image": "nginx:1.26"},
		map[string]any{"name": "side", "image": "nginx:1.27"},
	}, "spec", "template", "spec", "containers")
	out := fixPlan(t, []*storagev1.VulnerabilityManifest{a, b}, []runtime.Object{d}, map[string]any{})
	require.Equal(t, 1, out.Total)
	w := out.Items[0].Workloads[0]
	require.Equal(t, []string{"app", "side"}, w.Containers)
	require.Equal(t, map[string]string{"app": "docker.io/library/nginx:1.26", "side": "docker.io/library/nginx:1.27"}, w.RunsNow)
}

// A Debian binary package is matched on its source package: bsdutils
// 1:2.38.1-5+b1 is matched as util-linux 2.38.1-5, which the fixed version
// 2.38.1-5+deb12u1 is for (real data from the kind cluster). Compared with
// the binary's version, whose epoch the fix lacks, the fix would look lower.
func TestFixPlanComparesWithTheVersionGrypeMatched(t *testing.T) {
	m := debMatch("CVE-2024-28085", "High", "bsdutils", "1:2.38.1-5+b1", "2.38.1-5+deb12u1")
	m.MatchDetails = []storagev1.MatchDetails{{
		Type:       "exact-indirect-match",
		Matcher:    "dpkg-matcher",
		SearchedBy: json.RawMessage(`{"distro":{"type":"debian","version":"12.2"},"package":{"name":"util-linux","version":"2.38.1-5"},"namespace":"debian:distro:debian:12"}`),
	}}
	reports := []*storagev1.VulnerabilityManifest{workloadReport("prod", "web", "sha-1", false, "", m)}
	objects := []runtime.Object{deploymentRunning("prod", "web", "nginx:1.25.3")}
	out := fixPlan(t, reports, objects, map[string]any{})
	require.Equal(t, 1, out.Total, "%v", out.Warnings)
	require.Zero(t, out.Counts.Unresolved)
	p := out.Items[0].Packages[0]
	require.Equal(t, "bsdutils", p.Name)
	require.Equal(t, "2.38.1-5+deb12u1", p.FixVersion)
	require.Equal(t, &matchedPackage{Name: "util-linux", Version: "2.38.1-5"}, p.MatchedAs)

	// Without the match details, the binary's own version is compared, and
	// the fix is not above it.
	m.MatchDetails = nil
	reports = []*storagev1.VulnerabilityManifest{workloadReport("prod", "web", "sha-1", false, "", m)}
	out = fixPlan(t, reports, objects, map[string]any{})
	require.Zero(t, out.Total)
	require.Equal(t, 1, out.Counts.Unresolved)
}

// A fix must be above every version grype matched the CVE on.
func TestFixesAboveEveryMatchedVersion(t *testing.T) {
	v, reason := fixesAbove([]string{"1.2.0", "1.4.0"}, "1.3.0, 1.5.0", "go-module")
	require.Empty(t, reason)
	require.Equal(t, []string{"1.5.0"}, rawVersions(v))
	_, reason = fixesAbove([]string{"1.2.0", "1.6.0"}, "1.3.0, 1.5.0", "go-module")
	require.Equal(t, unresolvedNoneAbove, reason)
}

// The matched versions of one image do not change the plan of another:
// the same package and CVE can be matched on different versions in two
// images, as when one has no source package.
func TestFixPlanMatchedVersionsAreKeptPerImage(t *testing.T) {
	withSource := debMatch("CVE-2024-28085", "High", "bsdutils", "1:2.38.1-5+b1", "2.38.1-5+deb12u1")
	withSource.MatchDetails = []storagev1.MatchDetails{{Type: "exact-indirect-match", Matcher: "dpkg-matcher", SearchedBy: json.RawMessage(`{"package":{"name":"util-linux","version":"2.38.1-5"}}`)}}
	own := debMatch("CVE-2024-28085", "High", "bsdutils", "1:2.38.1-5+b1", "2.38.1-5+deb12u1")
	own.MatchDetails = []storagev1.MatchDetails{{Type: "exact-direct-match", Matcher: "dpkg-matcher", SearchedBy: json.RawMessage(`{"package":{"name":"bsdutils","version":"1:2.38.1-5+b1"}}`)}}
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", false, "", withSource),
		workloadReport("prod", "other", "sha-other", false, "", own),
	}
	objects := []runtime.Object{deploymentRunning("prod", "web", "nginx:1.25.3"), deploymentRunning("prod", "other", "other:1")}
	out := fixPlan(t, reports, objects, map[string]any{})
	require.Equal(t, 1, out.Total, "%v", out.Warnings)
	require.Equal(t, "docker.io/library/nginx:1.25.3", out.Items[0].Image)
	require.Equal(t, &matchedPackage{Name: "util-linux", Version: "2.38.1-5"}, out.Items[0].Packages[0].MatchedAs)
	require.Equal(t, 1, out.Counts.Unresolved, "other's own match is at its installed version, which the fix is not above")
}

// A registry host is not case-sensitive: INDEX.DOCKER.IO is Docker Hub too.
func TestFixPlanImageRegistryCase(t *testing.T) {
	for _, in := range []string{"nginx:1.25", "docker.io/library/nginx:1.25", "index.docker.io/library/nginx:1.25", "INDEX.DOCKER.IO/library/nginx:1.25", "Docker.IO/library/nginx:1.25"} {
		require.Equal(t, "docker.io/library/nginx:1.25", fixPlanImage(in), in)
	}
	require.Equal(t, "ghcr.io/org/app:1", fixPlanImage("GHCR.io/org/app:1"))
	require.Equal(t, "localhost:5000/app:1", fixPlanImage("LOCALHOST:5000/app:1"))
	require.True(t, sameImage("INDEX.DOCKER.IO/library/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "nginx:1.25", "docker.io/library/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
}

// pickFix takes the lowest version known to fix every finding of a package:
// one of a finding's own fixes, one at or above all of them, or one on the
// release line of its nearest fix below it.
func TestPickFix(t *testing.T) {
	finding := func(fixedIn string) fixPlanFinding {
		fixes, reason := fixesAbove([]string{"1.2.3"}, fixedIn, "go-module")
		require.Empty(t, reason)
		return fixPlanFinding{fixes: fixes}
	}
	for _, tc := range []struct {
		name  string
		fixed []string
		want  string
	}{
		{"one finding", []string{"1.2.5, 1.3.1"}, "1.2.5"},
		{"the review case: 1.3.0 leaves A open on the 1.3 line", []string{"1.2.5, 1.3.1", "1.3.0"}, "1.3.1"},
		{"a shared fix", []string{"1.2.5, 1.3.1", "1.2.5"}, "1.2.5"},
		{"above every fix of each", []string{"1.2.5, 1.3.1", "1.4.0"}, "1.4.0"},
		{"on a fixed release line", []string{"1.2.5, 1.3.1", "1.2.6"}, "1.2.6"},
		{"the go stdlib case", []string{"1.26.10, 1.27.3", "1.26.11"}, "1.26.11"},
		{"node: lines are majors", []string{"20.20.2, 22.22.2, 24.14.1", "22.23.5"}, "22.23.5"},
		{"a line with no fix of its own", []string{"1.2.5, 1.4.1", "1.3.2"}, "1.4.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fs []fixPlanFinding
			for _, f := range tc.fixed {
				fs = append(fs, finding(f))
			}
			v, ok := pickFix(fs)
			require.True(t, ok)
			require.Equal(t, tc.want, v.Raw)
		})
	}
}

// The review case end to end: CVE-A is fixed at 1.2.5 and 1.3.1, CVE-B at
// 1.3.0. The plan names 1.3.1, the version that fixes both, and clears both.
func TestFixPlanCombinedUpgradeFixesEveryCVE(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{workloadReport("prod", "api", "sha-api", false, "",
		debMatch("CVE-A", "Critical", "libfoo", "1.2.3", "1.2.5", "1.3.1"),
		debMatch("CVE-B", "High", "libfoo", "1.2.3", "1.3.0"),
	)}
	out := fixPlan(t, reports, []runtime.Object{deploymentRunning("prod", "api", "api:1")}, map[string]any{})
	require.Equal(t, 1, out.Total)
	a := out.Items[0]
	require.Len(t, a.Packages, 1)
	require.Equal(t, "1.3.1", a.Packages[0].FixVersion)
	require.Equal(t, []string{"CVE-A", "CVE-B"}, a.Packages[0].CVEs)
	require.Equal(t, 2, a.Clears.Findings)
	require.Zero(t, out.Counts.Unresolved)
	w := a.Workloads[0]
	require.Zero(t, w.ScoreAfter, "both findings are cleared")
	require.Equal(t, w.ScoreBefore, a.ScoreCleared)
}

// A workload that runs the image stays in the action when none of its
// findings has a known upgrade: it is listed with an unchanged score.
func TestFixPlanKeepsAWorkloadWithOnlyUnresolvedFindings(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "api", "sha-1", false, "", debMatch("CVE-1", "High", "openssl", "3.0.11-1", "3.0.13-1")),
		workloadReport("staging", "worker", "sha-1", false, "", debMatch("CVE-2", "High", "libbar", "2.0.0", "1.0.0")),
	}
	objects := []runtime.Object{deploymentRunning("prod", "api", "app:1"), deploymentRunning("staging", "worker", "app:1")}
	out := fixPlan(t, reports, objects, map[string]any{})
	require.Equal(t, 1, out.Total)
	a := out.Items[0]
	require.Len(t, a.Workloads, 2)
	var worker fixPlanWorkload
	for _, w := range a.Workloads {
		if w.Name == "worker" {
			worker = w
		}
	}
	require.Equal(t, "staging", worker.Namespace)
	require.Equal(t, []string{"app"}, worker.Containers)
	require.NotZero(t, worker.ScoreBefore)
	require.Equal(t, worker.ScoreBefore, worker.ScoreAfter)
	require.Equal(t, 1, a.Clears.Findings)
	require.Equal(t, 1, out.Counts.Unresolved)
}

func TestFixesFindingByReleaseLine(t *testing.T) {
	format := version.SemanticFormat
	for _, tc := range []struct {
		v, fixes string
		want     bool
	}{
		{"1.3.0", "1.2.5, 1.3.1", false},               // the review case
		{"1.26.11", "1.26.10, 1.27.3", true},           // go stdlib
		{"22.23.5", "20.20.2, 22.22.2, 24.14.1", true}, // node: lines are majors
		{"1.20.3", "1.19.23, 1.20.17, 1.21.12", false}, // vault on kind
		{"1.3.2", "1.2.5, 1.4.1", false},               // as close to both: not known
		{"1.2.0", "1.2.5, 1.3.1", false},               // below every fix
		{"2.0.0", "1.2.5, 1.3.1", true},                // above every fix
		{"1.3.1", "1.2.5, 1.3.1", true},                // a listed fix
	} {
		var fixes []*version.Version
		for _, f := range strings.Split(tc.fixes, ", ") {
			fixes = append(fixes, version.New(f, format))
		}
		got, err := fixesFinding(version.New(tc.v, format), fixes)
		require.NoError(t, err)
		require.Equal(t, tc.want, got, "%s with fixes %s", tc.v, tc.fixes)
	}
}

func TestVersionNumbers(t *testing.T) {
	require.Equal(t, []string{"1", "20", "4"}, versionNumbers("go1.20.4"))
	require.Equal(t, []string{"3", "0", "11", "1"}, versionNumbers("1:3.0.11-1"))
	require.Equal(t, []string{"3", "0", "22", "1", "12", "2"}, versionNumbers("3.0.22-1~deb12u2"))
	require.Empty(t, versionNumbers(""))
	require.Equal(t, 2, sharedNumbers(versionNumbers("1.26.11"), versionNumbers("1.26.10")))
	require.Equal(t, 2, sharedNumbers(versionNumbers("1.05.0"), versionNumbers("1.5")), "05 and 5 are one number")
}

// A workload that runs the image but keeps only findings without a fixed
// version (here under loaded_only, as CodeRabbit described) is listed in the
// action with an unchanged score. Its findings are counted in not_fixable,
// not in unresolved, and give no warning.
func TestFixPlanKeepsAWorkloadWhoseFindingsHaveNoFix(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "api", "sha-1", false, "", debMatch("CVE-1", "High", "openssl", "3.0.11-1", "3.0.13-1")),
		workloadReport("staging", "worker", "sha-1", false, "", debMatch("CVE-2", "High", "libbar", "2.0.0")),
	}
	objects := []runtime.Object{deploymentRunning("prod", "api", "app:1"), deploymentRunning("staging", "worker", "app:1")}
	out := fixPlan(t, reports, objects, map[string]any{})
	require.Equal(t, 1, out.Total)
	a := out.Items[0]
	require.Len(t, a.Workloads, 2)
	var worker fixPlanWorkload
	for _, w := range a.Workloads {
		if w.Name == "worker" {
			worker = w
		}
	}
	require.Equal(t, []string{"app"}, worker.Containers)
	require.NotZero(t, worker.ScoreBefore)
	require.Equal(t, worker.ScoreBefore, worker.ScoreAfter)
	require.Equal(t, 1, a.Clears.Findings)
	require.Equal(t, 1, out.Counts.NotFixable)
	require.Zero(t, out.Counts.Unresolved)
	require.NotContains(t, strings.Join(out.Warnings, "\n"), "none that is an upgrade")
}

// An image whose findings all lack a fixed version is not an action, and is
// not named as an image with no known upgrade: it has no fixed version.
func TestFixPlanImageWithoutFixesIsNotAnAction(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{workloadReport("prod", "api", "sha-1", false, "", debMatch("CVE-2", "High", "libbar", "2.0.0"))}
	out := fixPlan(t, reports, []runtime.Object{deploymentRunning("prod", "api", "app:1")}, map[string]any{})
	require.Zero(t, out.Total)
	require.Equal(t, 1, out.Counts.NotFixable)
	require.NotContains(t, strings.Join(out.Warnings, "\n"), "none that is an upgrade")
}

// Many workloads with the same fixes give each version once to check: the
// answer is the same as for one workload.
func TestPickFixWithManyWorkloads(t *testing.T) {
	var fs []fixPlanFinding
	for range 1000 {
		fixes, _ := fixesAbove([]string{"1.2.3"}, "1.2.4, 1.2.5", "go-module")
		fs = append(fs, fixPlanFinding{fixes: fixes})
	}
	last, _ := fixesAbove([]string{"1.2.3"}, "1.3.0", "go-module")
	fs = append(fs, fixPlanFinding{fixes: last})
	start := time.Now()
	v, ok := pickFix(fs)
	t.Logf("pickFix over %d findings: %s", len(fs), time.Since(start))
	require.True(t, ok)
	require.Equal(t, "1.3.0", v.Raw)
}

// rolloutReports are two reports of one container after a rollout: the same
// tag, two digests (kubevuln names them by ReplicaSet, and the old one stays
// until storage removes it). Each has its own CVE, and they share CVE-S.
func rolloutReports() []*storagev1.VulnerabilityManifest {
	shared := debMatch("CVE-S", "Critical", "libxml2", "2.9.14-2", "2.9.14-3")
	a := workloadReport("prod", "api", "sha-a", false, "", debMatch("CVE-A", "High", "openssl", "3.0.11-1", "3.0.13-1"), shared)
	a.Name = "replicaset-api-6d4f-app"
	a.Annotations[manifestImageTagAnnotation] = "docker.io/library/app:1"
	b := workloadReport("prod", "api", "sha-b", false, "", debMatch("CVE-B", "High", "zlib", "1:1.2.13", "1:1.3"), shared)
	b.Name = "replicaset-api-7f9c-app"
	b.Annotations[manifestImageTagAnnotation] = "docker.io/library/app:1"
	return []*storagev1.VulnerabilityManifest{a, b}
}

// Each finding is planned for the image whose report has it, whatever the
// order of the reports. A CVE in both is an upgrade of each, but neither
// clears it alone.
func TestFixPlanKeepsEachFindingWithItsReport(t *testing.T) {
	objects := []runtime.Object{deploymentRunning("prod", "api", "app:1")}
	reports := rolloutReports()
	var answers []string
	for _, order := range [][]*storagev1.VulnerabilityManifest{reports, {reports[1], reports[0]}} {
		result := callFixPlan(t, order, objects, map[string]any{})
		require.False(t, result.IsError, toolResultText(t, result))
		answers = append(answers, toolResultText(t, result))
		var out fixPlanOutput
		require.NoError(t, json.Unmarshal([]byte(answers[len(answers)-1]), &out))

		require.Equal(t, 2, out.Total)
		byImage := map[string]fixPlanAction{}
		for _, a := range out.Items {
			byImage[a.ImageID] = a
		}
		require.Len(t, byImage, 2)
		for id, want := range map[string]struct {
			packages []string
			cleared  string
		}{
			"sha-a": {[]string{"libxml2 2.9.14-3", "openssl 3.0.13-1"}, "CVE-A"},
			"sha-b": {[]string{"libxml2 2.9.14-3", "zlib 1:1.3"}, "CVE-B"},
		} {
			a := byImage[id]
			require.Equal(t, "docker.io/library/app:1", a.Image, id)
			var got []string
			for _, p := range a.Packages {
				got = append(got, p.Name+" "+p.FixVersion)
			}
			slices.Sort(got)
			require.Equal(t, want.packages, got, id)
			// Only its own High CVE is cleared: CVE-S stays in the other
			// report, so the workload keeps its Critical score.
			require.Equal(t, 1, a.Clears.Findings, id)
			require.Equal(t, map[string]int{"High": 1}, a.Clears.BySeverity, id)
			require.Len(t, a.Workloads, 1, id)
			require.Equal(t, a.Workloads[0].ScoreBefore, a.Workloads[0].ScoreAfter, id)
		}
		require.Equal(t, 2, out.Counts.FixableFindings)
		require.Equal(t, 1, out.Counts.InSeveralImages)
		require.Contains(t, strings.Join(out.Warnings, "\n"), "1 container(s) have reports for more than one image")
		require.Contains(t, strings.Join(out.Warnings, "\n"), "prod/api/app (Deployment): docker.io/library/app:1 (sha-a), docker.io/library/app:1 (sha-b)")
	}
	require.Equal(t, answers[0], answers[1], "the order of the reports does not change the answer")
}

// fixVersionsByImage runs fix_plan over both orders of the reports and gives,
// per image, the fix version of each package in its action.
func fixVersionsByImage(t *testing.T, reports []*storagev1.VulnerabilityManifest) map[string]map[string]string {
	t.Helper()
	objects := []runtime.Object{deploymentRunning("prod", "api", "app:1")}
	var answers []string
	var fixes map[string]map[string]string
	for _, order := range [][]*storagev1.VulnerabilityManifest{reports, {reports[1], reports[0]}} {
		result := callFixPlan(t, order, objects, map[string]any{})
		require.False(t, result.IsError, toolResultText(t, result))
		answers = append(answers, toolResultText(t, result))
		var out fixPlanOutput
		require.NoError(t, json.Unmarshal([]byte(answers[len(answers)-1]), &out))
		fixes = map[string]map[string]string{}
		for _, a := range out.Items {
			fixes[a.ImageID] = map[string]string{}
			for _, p := range a.Packages {
				fixes[a.ImageID][p.Name] = p.FixVersion
			}
		}
	}
	require.Equal(t, answers[0], answers[1], "the order of the reports does not change the answer")
	return fixes
}

// A CVE in both images is fixed in each by the version its own report gives:
// the two grype databases can list different fixes.
func TestFixPlanTakesEachImagesOwnFixVersion(t *testing.T) {
	reports := rolloutReports()
	reports[1].Spec.Payload.Matches[1] = debMatch("CVE-S", "Critical", "libxml2", "2.9.14-2", "2.9.14-4")
	require.Equal(t, map[string]map[string]string{
		"sha-a": {"openssl": "3.0.13-1", "libxml2": "2.9.14-3"},
		"sha-b": {"zlib": "1:1.3", "libxml2": "2.9.14-4"},
	}, fixVersionsByImage(t, reports))
}

// A CVE that only one image's report has a fix for is an upgrade of that
// image only: the other image's action does not get the fix.
func TestFixPlanDoesNotLendAFixToTheOtherImage(t *testing.T) {
	reports := rolloutReports()
	reports[1].Spec.Payload.Matches[1] = debMatch("CVE-S", "Critical", "libxml2", "2.9.14-2")
	require.Equal(t, map[string]map[string]string{
		"sha-a": {"openssl": "3.0.13-1", "libxml2": "2.9.14-3"},
		"sha-b": {"zlib": "1:1.3"},
	}, fixVersionsByImage(t, reports))
}

// The packages grype searched with are read from the finding's own report:
// the same CVE matched on another source version in the other image does
// not move this image's fix.
func TestFixPlanReadsSearchedByFromTheFindingsReport(t *testing.T) {
	reports := rolloutReports()
	reports[0].Spec.Payload.Matches[0].MatchDetails = []storagev1.MatchDetails{{SearchedBy: json.RawMessage(`{"package":{"name":"openssl","version":"3.0.11-1"}}`)}}
	reports[1].Spec.Payload.Matches = append(reports[1].Spec.Payload.Matches, debMatch("CVE-A", "High", "openssl", "3.0.11-1", "3.0.13-1"))
	reports[1].Spec.Payload.Matches[2].MatchDetails = []storagev1.MatchDetails{{SearchedBy: json.RawMessage(`{"package":{"name":"openssl-src","version":"3.0.20"}}`)}}
	out := fixPlan(t, reports, []runtime.Object{deploymentRunning("prod", "api", "app:1")}, map[string]any{})
	fixes := map[string]string{}
	for _, a := range out.Items {
		for _, p := range a.Packages {
			if p.Name == "openssl" {
				fixes[a.ImageID] = p.FixVersion
			}
		}
	}
	// sha-b's openssl was searched as openssl-src 3.0.20, above the fix, so
	// it has no known upgrade there; sha-a's was searched as itself.
	require.Equal(t, map[string]string{"sha-a": "3.0.13-1"}, fixes)
}
