package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type findWorkloadsItem struct {
	Namespace       string `json:"namespace"`
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	Container       string `json:"container"`
	Package         string `json:"package"`
	Version         string `json:"version"`
	Loaded          string `json:"loaded"`
	Vulnerabilities int    `json:"vulnerabilities"`
}

type findWorkloadsOutput struct {
	Scope  map[string]any `json:"scope"`
	Note   string         `json:"note"`
	Counts struct {
		Workloads int            `json:"workloads"`
		Rows      int            `json:"rows"`
		ByLoaded  map[string]int `json:"by_loaded"`
	} `json:"counts"`
	Total      int                 `json:"total"`
	Returned   int                 `json:"returned"`
	Truncated  bool                `json:"truncated"`
	NextOffset *int                `json:"next_offset"`
	NarrowWith map[string]any      `json:"narrow_with"`
	Items      []findWorkloadsItem `json:"items"`
	Warnings   []string            `json:"warnings"`
}

func callFindWorkloads(t *testing.T, reports []*storagev1.VulnerabilityManifest, args map[string]any) findWorkloadsOutput {
	t.Helper()
	result := callFindWorkloadsRaw(t, reports, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out findWorkloadsOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func callFindWorkloadsRaw(t *testing.T, reports []*storagev1.VulnerabilityManifest, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	return callFindWorkloadsWithSummaries(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, args)
}

// callFindWorkloadsWithSummaries also serves the given summaries; a nil list
// makes listing them fail.
func callFindWorkloadsWithSummaries(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ksServer := newHTTPStorageServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifests":
			page := &storagev1.VulnerabilityManifestList{}
			for _, m := range reports {
				page.Items = append(page.Items, *m)
			}
			writeExposureManifestPage(w, page)
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifestsummaries":
			if summaries == nil {
				http.Error(w, "storage unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			page := *summaries
			page.TypeMeta = metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}
			_ = json.NewEncoder(w).Encode(&page)
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
		}
	})
	createFindWorkloadsByPackageTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "find_workloads_by_package", args))
}

// callFindWorkloadsWithSummariesOut decodes the response of a run with the
// given summaries.
func callFindWorkloadsWithSummariesOut(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, args map[string]any) findWorkloadsOutput {
	t.Helper()
	result := callFindWorkloadsWithSummaries(t, reports, summaries, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out findWorkloadsOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func findWorkloadByName(t *testing.T, out findWorkloadsOutput, name string) findWorkloadsItem {
	t.Helper()
	for _, it := range out.Items {
		if it.Name == name {
			return it
		}
	}
	require.Failf(t, "workload not found", "no row for %q in %+v", name, out.Items)
	return findWorkloadsItem{}
}

// The loaded signal is per workload container and package version, and comes
// from pairing the workload's filtered report with its image's full report:
// "yes" when the package is in the filtered report, "no" once that report was
// made from a completed profile and the package is not in it, "unknown" while
// profiling is still running or the filtered report was written before it completed.
func TestFindWorkloadsByPackageLoadedStates(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "yes", "sha-yes", true, "complete", wtffMatch("CVE-yes", "Critical", "openssl", "3.0.5")),
		imageReport("sha-yes", wtffMatch("CVE-yes", "Critical", "openssl", "3.0.5")),
		workloadReport("prod", "no", "sha-no", true, "complete"),
		imageReport("sha-no", wtffMatch("CVE-no", "High", "openssl", "")),
		workloadReport("prod", "unknown", "sha-unk", true, "partial"),
		imageReport("sha-unk", wtffMatch("CVE-unk", "Medium", "openssl", "")),
	}
	out := callFindWorkloads(t, reports, map[string]any{"package": "OpenSSL"})

	require.Equal(t, 3, out.Total)
	require.Equal(t, 3, out.Returned)
	require.Equal(t, 3, out.Counts.Workloads)
	require.Equal(t, 3, out.Counts.Rows)
	require.Equal(t, map[string]int{"yes": 1, "no": 1, "unknown": 1}, out.Counts.ByLoaded)
	require.False(t, out.Truncated)
	require.Empty(t, out.Warnings)
	require.Equal(t, map[string]any{"package": "OpenSSL", "version": "", "namespace": "all namespaces"}, out.Scope)

	require.Equal(t, "yes", findWorkloadByName(t, out, "yes").Loaded)
	require.Equal(t, "no", findWorkloadByName(t, out, "no").Loaded)
	require.Equal(t, "unknown", findWorkloadByName(t, out, "unknown").Loaded)
	for _, it := range out.Items {
		require.Equal(t, "Deployment", it.Kind)
		require.Equal(t, "app", it.Container)
		require.Equal(t, "1.0", it.Version)
		require.Equal(t, 1, it.Vulnerabilities)
	}
}

// One row per workload container and package version: several CVEs in one
// package version aggregate into one row with their count, other packages
// are left out, and each container is its own row.
func TestFindWorkloadsByPackageGroupsByContainerAndVersion(t *testing.T) {
	t.Run("two CVEs in one package, another package ignored", func(t *testing.T) {
		report := workloadReport("prod", "web", "sha-web", false, "",
			wtffMatch("CVE-a", "Critical", "openssl", ""),
			wtffMatch("CVE-b", "Low", "openssl", ""),
			wtffMatch("CVE-c", "Critical", "curl", ""))
		out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{report}, map[string]any{"package": "openssl"})
		require.Equal(t, 0, out.Counts.ByLoaded["no"], "relevancy is off, so loaded is unknown")
		require.Len(t, out.Items, 1)
		require.Equal(t, 2, out.Items[0].Vulnerabilities)
		require.Equal(t, "unknown", out.Items[0].Loaded)
	})

	t.Run("each container is its own row", func(t *testing.T) {
		app := workloadReport("prod", "web", "sha-app", true, "complete", wtffMatch("CVE-app", "Critical", "openssl", ""))
		sidecar := workloadReport("prod", "web", "sha-sidecar", true, "complete", wtffMatch("CVE-sidecar", "High", "openssl", ""))
		sidecar.Name = "deployment-web-sidecar"
		sidecar.Annotations[manifestContainerAnnotation] = "sidecar"
		out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{app, sidecar}, map[string]any{"package": "openssl"})
		require.Equal(t, 1, out.Counts.Workloads)
		require.Equal(t, 2, out.Counts.Rows)
		require.Len(t, out.Items, 2)
		containers := map[string]int{}
		for _, it := range out.Items {
			containers[it.Container] = it.Vulnerabilities
			require.Equal(t, "yes", it.Loaded)
		}
		require.Equal(t, map[string]int{"app": 1, "sidecar": 1}, containers)
		// Neither filtered report has its full image report, so the answer
		// says which containers were only partially visible.
		require.Len(t, out.Warnings, 1)
		require.Contains(t, out.Warnings[0], "full image report is missing for 2 container(s)")
	})
}

// A source-package match can put several installed packages in one answer:
// Debian's openssl and libssl3 share a version. Each installed package is its
// own row and names itself, so the two are not merged into one row.
func TestFindWorkloadsByPackageSeparatesInstalledPackages(t *testing.T) {
	libssl := wtffMatch("CVE-ssl", "Critical", "libssl3", "")
	libssl.Artifact.Version = "3.0.11-1~deb12u2"
	libssl.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "openssl", Version: "3.0.11-1~deb12u2"}}
	openssl := wtffMatch("CVE-ossl", "High", "openssl", "")
	openssl.Artifact.Version = "3.0.11-1~deb12u2"

	out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", false, "", libssl, openssl),
	}, map[string]any{"package": "openssl"})

	require.Equal(t, 2, out.Total)
	require.Len(t, out.Items, 2)
	require.Equal(t, "libssl3", out.Items[0].Package)
	require.Equal(t, "openssl", out.Items[1].Package)
	for _, it := range out.Items {
		require.Equal(t, "3.0.11-1~deb12u2", it.Version)
		require.Equal(t, 1, it.Vulnerabilities)
	}
}

// version narrows to the release line: a prefix that a longer version merely
// starts with is not the same line, so 0.3 does not match 0.30.0 and 3.1
// does not match 3.10.2.
func TestFindWorkloadsByPackageVersionBoundary(t *testing.T) {
	match := func(id, version string) storagev1.Match {
		m := wtffMatch(id, "Low", "curl", "")
		m.Artifact.Version = version
		return m
	}
	report := workloadReport("prod", "web", "sha-web", false, "",
		match("CVE-030", "0.30.0"),
		match("CVE-03", "0.3.0"),
		match("CVE-307", "3.0.7"),
		match("CVE-3110", "3.10.2"),
		match("CVE-31", "3.1"),
		match("CVE-310", "3.1.0"),
		match("CVE-epoch", "1:3.0.11-1~deb12u2"),
		match("CVE-v", "v0.17.0"),
		match("CVE-go", "go1.20.4"),
	)
	reports := []*storagev1.VulnerabilityManifest{report}

	versions := func(prefix string) []string {
		out := callFindWorkloads(t, reports, map[string]any{"package": "curl", "version": prefix})
		var got []string
		for _, it := range out.Items {
			got = append(got, it.Version)
		}
		return got
	}

	for _, tc := range []struct {
		prefix string
		want   []string
	}{
		{"0.3", []string{"0.3.0"}},
		{"3.1", []string{"3.1", "3.1.0"}},
		{"3.10", []string{"3.10.2"}},
		// A prefix that already ends at a separator names the next component.
		{"3.0.", []string{"1:3.0.11-1~deb12u2", "3.0.7"}},
		// A Debian epoch and a leading v or go are dropped on both sides before
		// comparing, so they are not part of the release line.
		{"3.0", []string{"1:3.0.11-1~deb12u2", "3.0.7"}},
		{"3.0.11", []string{"1:3.0.11-1~deb12u2"}},
		{"1:3.0", []string{"1:3.0.11-1~deb12u2", "3.0.7"}},
		{"0.17", []string{"v0.17.0"}},
		{"v0.17", []string{"v0.17.0"}},
		{"1.20", []string{"go1.20.4"}},
		{"go1.20", []string{"go1.20.4"}},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			require.Equal(t, tc.want, versions(tc.prefix))
		})
	}
}

// namespace narrows the answer to one namespace; workloads elsewhere are not
// counted or returned.
func TestFindWorkloadsByPackageNamespaceFilter(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
		workloadReport("dev", "api", "sha-2", false, "", wtffMatch("CVE-2", "Critical", "openssl", "")),
	}
	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl", "namespace": "dev"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "dev", out.Items[0].Namespace)
	require.Equal(t, "api", out.Items[0].Name)
	require.Equal(t, map[string]any{"package": "openssl", "version": "", "namespace": "dev"}, out.Scope)

	out = callFindWorkloads(t, reports, map[string]any{"package": "openssl", "namespace": "nowhere"})
	require.Equal(t, 0, out.Total)
	require.Empty(t, out.Items)
}

// version matches the exact version or a version starting with it, so a new
// advisory can be checked against one release line.
func TestFindWorkloadsByPackageVersionPrefix(t *testing.T) {
	older := wtffMatch("CVE-old", "Critical", "openssl", "")
	older.Artifact.Version = "1.1.1"
	newer := wtffMatch("CVE-new", "Critical", "openssl", "")
	newer.Artifact.Version = "3.0.7"
	report := workloadReport("prod", "web", "sha-1", false, "", older, newer)

	out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{report}, map[string]any{"package": "openssl", "version": "3.0"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "3.0.7", out.Items[0].Version)

	out = callFindWorkloads(t, []*storagev1.VulnerabilityManifest{report}, map[string]any{"package": "openssl", "version": "1.1.1"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "1.1.1", out.Items[0].Version)

	out = callFindWorkloads(t, []*storagev1.VulnerabilityManifest{report}, map[string]any{"package": "openssl", "version": "2."})
	require.Equal(t, 0, out.Total)
	require.Empty(t, out.Items)
}

// A package that no stored report mentions is an empty, successful answer.
func TestFindWorkloadsByPackageNoMatch(t *testing.T) {
	report := workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))
	out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{report}, map[string]any{"package": "zlib"})
	require.Equal(t, 0, out.Total)
	require.Equal(t, 0, out.Returned)
	require.False(t, out.Truncated)
	require.Empty(t, out.Items)
	require.Empty(t, out.Warnings)
}

// limit cuts the rows and, when rows in several namespaces were dropped, the
// answer says how many rows each namespace has so it can be narrowed. The
// maximum limit is accepted.
func TestFindWorkloadsByPackageLimit(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "a", "sha-a", false, "", wtffMatch("CVE-a", "Critical", "openssl", "")),
		workloadReport("prod", "b", "sha-b", false, "", wtffMatch("CVE-b", "High", "openssl", "")),
		workloadReport("dev", "c", "sha-c", false, "", wtffMatch("CVE-c", "Medium", "openssl", "")),
	}
	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl", "limit": 1})
	require.Equal(t, 3, out.Total)
	require.Equal(t, 1, out.Returned)
	require.True(t, out.Truncated)
	require.Equal(t, "dev", out.Items[0].Namespace, "rows are sorted by namespace first")
	require.Equal(t, map[string]any{"namespace": map[string]any{"prod": float64(2), "dev": float64(1)}}, out.NarrowWith)

	// Dropping rows from one namespace only is not narrowable by namespace.
	out = callFindWorkloads(t, reports, map[string]any{"package": "openssl", "namespace": "prod", "limit": 1})
	require.Equal(t, 2, out.Total)
	require.Equal(t, 1, out.Returned)
	require.True(t, out.Truncated)
	require.Nil(t, out.NarrowWith)

	var many []*storagev1.VulnerabilityManifest
	for i := 0; i < findWorkloadsMaxLimit+5; i++ {
		many = append(many, workloadReport("prod", fmt.Sprintf("w%03d", i), fmt.Sprintf("sha-%d", i), false, "",
			wtffMatch(fmt.Sprintf("CVE-%d", i), "High", "openssl", "")))
	}
	out = callFindWorkloads(t, many, map[string]any{"package": "openssl", "limit": findWorkloadsMaxLimit})
	require.Equal(t, findWorkloadsMaxLimit+5, out.Total)
	require.Equal(t, findWorkloadsMaxLimit, out.Returned)
	require.True(t, out.Truncated)
	require.NotNil(t, out.NextOffset)
	require.Equal(t, findWorkloadsMaxLimit, *out.NextOffset)

	args := map[string]any{"package": "openssl", "limit": findWorkloadsMaxLimit, "offset": *out.NextOffset}
	last := callFindWorkloads(t, many, args)
	require.Equal(t, out.Counts, last.Counts)
	require.Equal(t, out.Total, last.Total)
	require.Equal(t, 5, last.Returned)
	require.False(t, last.Truncated)
	require.Nil(t, last.NextOffset)
	for i, item := range last.Items {
		require.Equal(t, fmt.Sprintf("w%03d", findWorkloadsMaxLimit+i), item.Name)
	}

	args["offset"] = out.Total + 1
	empty := callFindWorkloads(t, many, args)
	require.Equal(t, out.Counts, empty.Counts)
	require.Equal(t, []findWorkloadsItem{}, empty.Items)
	require.False(t, empty.Truncated)
	require.Nil(t, empty.NextOffset)
}

func TestFindWorkloadsByPackageRejectsArgumentsOutOfRange(t *testing.T) {
	for _, args := range []map[string]any{
		{},
		{"package": ""},
		{"package": "  "},
		{"package": 3},
		{"package": "openssl", "limit": 0},
		{"package": "openssl", "limit": findWorkloadsMaxLimit + 1},
		{"package": "openssl", "limit": 2.5},
		{"package": "openssl", "offset": -1},
		{"package": "openssl", "offset": "2"},
		{"package": "openssl", "version": 3},
		{"package": "openssl", "namespace": 3},
	} {
		result := callFindWorkloadsRaw(t, nil, args)
		require.True(t, result.IsError, args)
		require.Equal(t, ErrCodeInvalidArgument, toolErrorOf(t, result).Code, args)
	}

	for _, args := range []map[string]any{
		{"package": "openssl"},
		{"package": "openssl", "limit": 1},
		{"package": "openssl", "limit": findWorkloadsMaxLimit},
	} {
		result := callFindWorkloadsRaw(t, nil, args)
		require.False(t, result.IsError, args)
	}
}

// With relevancy off, and before a container's runtime profile is ready,
// kubevuln stores only the image's report, which names no workload; the
// workload's VulnerabilityManifestSummary links it to that report. The row
// is found anyway, with loaded "unknown".
func TestFindWorkloadsByPackageImageOnlyWorkload(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	out := callFindWorkloadsWithSummariesOut(t,
		[]*storagev1.VulnerabilityManifest{image},
		summaryList(manifestSummary("prod", "deployment", "web", "app", image.Name, "")),
		map[string]any{"package": "openssl"})

	require.False(t, out.Total == 0, "the image-only workload must be matched")
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, "prod", item.Namespace)
	require.Equal(t, "Deployment", item.Kind)
	require.Equal(t, "app", item.Container)
	require.Equal(t, "1.0", item.Version)
	require.Equal(t, "unknown", item.Loaded)
	require.Equal(t, 1, item.Vulnerabilities)
	require.Equal(t, map[string]int{"yes": 0, "no": 0, "unknown": 1}, out.Counts.ByLoaded)
	require.Empty(t, out.Warnings)
}

// A filtered report can be newer than the image's full report and name a
// vulnerability the full report does not. It was seen loaded, so the row is
// "yes" instead of "no".
func TestFindWorkloadsByPackageFilteredOnlyMatch(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-new", "Critical", "openssl", "")),
		imageReport("sha-web", wtffMatch("CVE-old", "Critical", "openssl", "")),
	}
	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, "yes", item.Loaded)
	require.Equal(t, 2, item.Vulnerabilities)
}

// The same vulnerability can be named by more than one stored report for a
// container, for example while relevancy is being turned off. The row counts
// it once and keeps the strongest loaded state.
func TestFindWorkloadsByPackageCountsEachVulnerabilityOnce(t *testing.T) {
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", ""))
	unfiltered := workloadReport("prod", "web", "sha-web", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))
	unfiltered.Name = "deployment-web-app-relevancy-off"
	out := callFindWorkloads(t, []*storagev1.VulnerabilityManifest{
		filtered, unfiltered, imageReport("sha-web", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}, map[string]any{"package": "openssl"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, 1, out.Items[0].Vulnerabilities)
	require.Equal(t, "yes", out.Items[0].Loaded)
}

// If the summaries cannot be listed, workloads that have their own report are
// still matched, and the answer says what may be missing.
func TestFindWorkloadsByPackageUnlistableSummariesWarn(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", "")),
		imageReport("sha-web", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	out := callFindWorkloadsWithSummariesOut(t, reports, nil, map[string]any{"package": "openssl"})
	require.Equal(t, 1, out.Total)
	require.Len(t, out.Warnings, 1)
	require.Contains(t, out.Warnings[0], "VulnerabilityManifestSummary")
}

// The reports list packages with a recorded vulnerability, not every
// installed package, and every response says so, including an empty one.
func TestFindWorkloadsByPackageEmptyResultExplainsItsScope(t *testing.T) {
	out := callFindWorkloads(t, nil, map[string]any{"package": "openssl"})
	require.Equal(t, 0, out.Total)
	require.Contains(t, out.Note, "does not prove")
	require.Contains(t, out.Note, "recorded vulnerability")
}

// On Debian/Ubuntu the OpenSSL library is the libssl3 package, built from the
// openssl source package, and kubevuln records the source in
// artifact.upstreams. Asking for openssl must find the workload running
// libssl3, and version must still narrow the installed version.
func TestFindWorkloadsByPackageMatchesSourcePackage(t *testing.T) {
	libssl := wtffMatch("CVE-2026-1000", "Critical", "libssl3", "")
	libssl.Artifact.Version = "3.0.11"
	libssl.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "openssl", Version: "9.9.9"}}
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", libssl),
		imageReport("sha-web", libssl),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "OpenSSL"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, "3.0.11", item.Version)
	require.Equal(t, "yes", item.Loaded)
	require.Equal(t, 1, item.Vulnerabilities)

	// version narrows the installed package, not the recorded upstream.
	require.Equal(t, 1, callFindWorkloads(t, reports, map[string]any{"package": "openssl", "version": "3.0"}).Total)
	require.Equal(t, 0, callFindWorkloads(t, reports, map[string]any{"package": "openssl", "version": "9.9"}).Total)

	// the installed name still matches, and an unrelated name does not.
	require.Equal(t, 1, callFindWorkloads(t, reports, map[string]any{"package": "libssl3"}).Total)
	require.Equal(t, 0, callFindWorkloads(t, reports, map[string]any{"package": "zlib"}).Total)
}

// The same installed name can name different packages in different
// ecosystems. A source package recorded for the deb "common" must not match
// an npm package that happens to share the name, while a copy of the deb
// package that omits its upstream metadata still matches.
func TestFindWorkloadsByPackageSourceMatchKeepsArtifactIdentity(t *testing.T) {
	deb := wtffMatch("CVE-deb", "Critical", "common", "")
	deb.Artifact.Version = "1"
	deb.Artifact.Type = "deb"
	deb.Artifact.PURL = "pkg:deb/debian/common@1"
	deb.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	debCopy := wtffMatch("CVE-deb", "Critical", "common", "")
	debCopy.Artifact.Version = "1"
	debCopy.Artifact.Type = "deb"
	debCopy.Artifact.PURL = "pkg:deb/debian/common@1"

	npm := wtffMatch("CVE-npm", "High", "common", "")
	npm.Artifact.Version = "2"
	npm.Artifact.Type = "npm"
	npm.Artifact.PURL = "pkg:npm/common@2"
	npm.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "with-upstream", "sha-a", false, "", deb),
		workloadReport("prod", "no-upstream", "sha-b", false, "", debCopy),
		workloadReport("dev", "npm", "sha-c", false, "", npm),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 2, out.Total)
	require.Equal(t, "no-upstream", out.Items[0].Name)
	require.Equal(t, "with-upstream", out.Items[1].Name)

	out = callFindWorkloads(t, reports, map[string]any{"package": "source-b"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "npm", out.Items[0].Name)
	require.Equal(t, "dev", out.Items[0].Namespace)
}

// The image's full report and the workload's filtered report can record the
// same installed package under different PURLs, with the upstream only on one
// copy. A source-name query must still see the filtered copy's loaded state
// instead of reporting "unknown" from the image copy alone.
func TestFindWorkloadsByPackageSourceMatchKeepsLoadedState(t *testing.T) {
	imageCopy := wtffMatch("CVE-2026-2000", "Critical", "libssl3", "")
	imageCopy.Artifact.Version = "3.0.11-1~deb12u2"
	imageCopy.Artifact.Type = "deb"
	imageCopy.Artifact.PURL = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64"
	imageCopy.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "openssl", Version: "3.0.11-1~deb12u2"}}

	filteredCopy := wtffMatch("CVE-2026-2000", "Critical", "libssl3", "")
	filteredCopy.Artifact.Version = "3.0.11-1~deb12u2"
	filteredCopy.Artifact.Type = "deb"
	filteredCopy.Artifact.PURL = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", filteredCopy),
		imageReport("sha-web", imageCopy),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, "yes", item.Loaded)
	require.Equal(t, 1, item.Vulnerabilities)

	// the installed name reports the same package the same way.
	out = callFindWorkloads(t, reports, map[string]any{"package": "libssl3"})
	require.Equal(t, 1, out.Total)
	item = findWorkloadByName(t, out, "web")
	require.Equal(t, "yes", item.Loaded)
	require.Equal(t, 1, item.Vulnerabilities)
}

// A source-package match must not admit an unrelated package that merely
// shares the installed name and ecosystem: only the selected artifact and its
// copies in the same container produce rows.
func TestFindWorkloadsByPackageSourceMatchNeedsAGenuineCopy(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "selected", "sha-a", false, "", selected),
		workloadReport("prod", "same-name", "sha-b", false, "", foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, "selected", out.Items[0].Name)
}

// A copy must keep the PURL namespace apart: two maven packages can share the
// installed name, type and version in the same container while being different
// packages. A source match on one must not fold the other's vulnerabilities
// into its row.
func TestFindWorkloadsByPackageSourceMatchSeparatesSameContainerNamespaces(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", selected, foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, 1, item.Vulnerabilities, "only the selected package's vulnerability is counted")
	require.Equal(t, "yes", item.Loaded)
}

// A selected copy whose PURL omits the namespace, as a report may record it,
// must not admit every same-name package in the container: a finding that
// names a different namespace is still a different package, not a copy.
func TestFindWorkloadsByPackageSourceMatchOmittedNamespaceStaysNarrow(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"
	foreign.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", selected, foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, 1, item.Vulnerabilities, "the other namespace's package is not a copy")
}

// The filtered report can record the same installed package without a PURL
// namespace where the image report names one. That copy must still attach its
// loaded state to the selected package's row.
func TestFindWorkloadsByPackageSourceMatchAdmitsNamespaceOmittedCopy(t *testing.T) {
	imageCopy := wtffMatch("CVE-2026-2000", "Critical", "libssl3", "")
	imageCopy.Artifact.Version = "3.0.11"
	imageCopy.Artifact.Type = "deb"
	imageCopy.Artifact.PURL = "pkg:deb/debian/libssl3@3.0.11"
	imageCopy.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "openssl"}}

	filteredCopy := wtffMatch("CVE-2026-2000", "Critical", "libssl3", "")
	filteredCopy.Artifact.Version = "3.0.11"
	filteredCopy.Artifact.Type = "deb"
	filteredCopy.Artifact.PURL = "pkg:deb/libssl3@3.0.11"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", filteredCopy),
		imageReport("sha-web", imageCopy),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl"})
	require.Equal(t, 1, out.Total)
	item := findWorkloadByName(t, out, "web")
	require.Equal(t, "yes", item.Loaded)
	require.Equal(t, 1, item.Vulnerabilities)
}

// completion alone says the container was watched from its start, not that the
// profile had finished learning, so a package missing from such a filtered
// report stays unknown rather than being reported as not loaded.
func TestFindWorkloadsByPackageCompleteReportsNeedACompletedProfile(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "learning", "sha-web", true, "complete"),
		imageReport("sha-web", wtffMatch("CVE-2026-3000", "High", "openssl", "")),
	}
	reports[0].Annotations[manifestProfileStatusAnnot] = "ready"

	out := callFindWorkloads(t, reports, map[string]any{"package": "openssl"})
	item := findWorkloadByName(t, out, "learning")
	require.Equal(t, "unknown", item.Loaded)
}

func TestFindWorkloadsByPackageAmbiguousNamespaceOmittedCopy(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"
	foreign.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	ambiguous := wtffMatch("CVE-b", "High", "common", "")
	ambiguous.Artifact.Version = "1"
	ambiguous.Artifact.Type = "maven"
	ambiguous.Artifact.PURL = "pkg:maven/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", ambiguous),
		imageReport("sha-web", selected, foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)

	require.Contains(t, out.Warnings, "Some namespace-less package findings could not be attributed unambiguously and were excluded from vulnerability counts; ambiguous runtime evidence does not establish that a selected package is loaded.")
	item := findWorkloadByName(t, out, "web")

	t.Logf("Loaded: %s", item.Loaded)
	t.Logf("Vulnerabilities: %d", item.Vulnerabilities)

	require.Equal(t, 1, item.Vulnerabilities,
		"ambiguous finding must not increase the selected package's vulnerability count")
	require.Equal(t, "unknown", item.Loaded,
		"ambiguous finding must not establish that the selected package is loaded")
}

func TestFindWorkloadsByPackageAmbiguousGloballyMatchedCopy(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"

	ambiguous := wtffMatch("CVE-b", "High", "common", "")
	ambiguous.Artifact.Version = "1"
	ambiguous.Artifact.Type = "maven"
	ambiguous.Artifact.PURL = "pkg:maven/common@1"

	other := wtffMatch("CVE-c", "High", "common", "")
	other.Artifact.Version = "1"
	other.Artifact.Type = "maven"
	other.Artifact.PURL = "pkg:maven/common@1"
	other.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", ambiguous),
		imageReport("sha-web", selected, foreign),
		workloadReport("prod", "other", "sha-other", false, "", other),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 2, out.Total)

	require.Contains(t, out.Warnings, "Some namespace-less package findings could not be attributed unambiguously and were excluded from vulnerability counts; ambiguous runtime evidence does not establish that a selected package is loaded.")
	item := findWorkloadByName(t, out, "web")
	t.Logf("Loaded: %s, Vulnerabilities: %d", item.Loaded, item.Vulnerabilities)
	require.Equal(t, 1, item.Vulnerabilities)
	require.Equal(t, "unknown", item.Loaded)

	otherItem := findWorkloadByName(t, out, "other")
	require.Equal(t, 1, otherItem.Vulnerabilities)
}

func TestFindWorkloadsByPackageAmbiguousMixedCaseCopy(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"
	foreign.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	ambiguous := wtffMatch("CVE-b", "High", "COMMON", "")
	ambiguous.Artifact.Version = "1"
	ambiguous.Artifact.Type = "maven"
	ambiguous.Artifact.PURL = "pkg:maven/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", ambiguous),
		imageReport("sha-web", selected, foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)

	require.Contains(t, out.Warnings, "Some namespace-less package findings could not be attributed unambiguously and were excluded from vulnerability counts; ambiguous runtime evidence does not establish that a selected package is loaded.")
	item := findWorkloadByName(t, out, "web")

	t.Logf("Loaded: %s", item.Loaded)
	t.Logf("Vulnerabilities: %d", item.Vulnerabilities)

	require.Equal(t, 1, item.Vulnerabilities,
		"ambiguous finding must not increase the selected package's vulnerability count")
	require.Equal(t, "unknown", item.Loaded,
		"ambiguous finding must not establish that the selected package is loaded")
}

func TestFindWorkloadsByPackageAmbiguousConfirmedLoaded(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"
	foreign.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	ambiguous := wtffMatch("CVE-b", "High", "COMMON", "")
	ambiguous.Artifact.Version = "1"
	ambiguous.Artifact.Type = "maven"
	ambiguous.Artifact.PURL = "pkg:maven/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", ambiguous, selected),
		imageReport("sha-web", selected, foreign),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})
	require.Equal(t, 1, out.Total)

	require.Contains(t, out.Warnings, "Some namespace-less package findings could not be attributed unambiguously and were excluded from vulnerability counts; ambiguous runtime evidence does not establish that a selected package is loaded.")
	item := findWorkloadByName(t, out, "web")

	t.Logf("Loaded: %s", item.Loaded)
	t.Logf("Vulnerabilities: %d", item.Vulnerabilities)

	require.Equal(t, 1, item.Vulnerabilities,
		"ambiguous finding must not increase the selected package's vulnerability count")
	require.Equal(t, "yes", item.Loaded,
		"confirmed loaded evidence must take precedence over ambiguity")
}

func TestFindWorkloadsByPackageAmbiguousFindingLocalUpstream(t *testing.T) {
	first := wtffMatch("CVE-a", "High", "common", "")
	first.Artifact.Version = "1"
	first.Artifact.Type = "maven"
	first.Artifact.PURL = "pkg:maven/group-a/common@1"

	second := wtffMatch("CVE-b", "High", "common", "")
	second.Artifact.Version = "1"
	second.Artifact.Type = "maven"
	second.Artifact.PURL = "pkg:maven/group-b/common@1"

	selected := wtffMatch("CVE-c", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", selected),
		imageReport("sha-web", first, second),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})

	t.Logf("Total rows: %d", out.Total)
	require.Equal(t, 1, out.Total,
		"explicit finding-local upstream evidence must preserve the selected package")

	item := findWorkloadByName(t, out, "web")
	t.Logf("Loaded: %s, Vulnerabilities: %d", item.Loaded, item.Vulnerabilities)

	require.Equal(t, 1, item.Vulnerabilities)
	require.Equal(t, "yes", item.Loaded)
}

func TestFindWorkloadsByPackageAmbiguousPairedLocalUpstream(t *testing.T) {
	first := wtffMatch("CVE-a", "High", "common", "")
	first.Artifact.Version = "1"
	first.Artifact.Type = "maven"
	first.Artifact.PURL = "pkg:maven/group-a/common@1"

	second := wtffMatch("CVE-b", "High", "common", "")
	second.Artifact.Version = "1"
	second.Artifact.Type = "maven"
	second.Artifact.PURL = "pkg:maven/group-b/common@1"

	selected := wtffMatch("CVE-c", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	fullCopy := selected
	fullCopy.Artifact.Upstreams = nil

	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete", selected),
		imageReport("sha-web", first, second, fullCopy),
	}

	out := callFindWorkloads(t, reports, map[string]any{"package": "source-a"})

	t.Logf("Total rows: %d", out.Total)
	require.Equal(t, 1, out.Total,
		"explicit finding-local upstream evidence must preserve the selected package")

	item := findWorkloadByName(t, out, "web")
	t.Logf("Loaded: %s, Vulnerabilities: %d", item.Loaded, item.Vulnerabilities)

	require.Equal(t, 1, item.Vulnerabilities)
	require.Equal(t, "yes", item.Loaded)
}
