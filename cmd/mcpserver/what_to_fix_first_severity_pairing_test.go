package mcpserver

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
)

// A full report and a filtered report can disagree on a match's severity. The
// paired finding must keep the highest severity even when the other report's
// severity is below minSeverity, so the default High threshold does not drop
// a Critical finding reported by the filtered report.
func TestWhatToFixFirstPairedReportsKeepHighestSeverity(t *testing.T) {
	cases := []struct {
		name            string
		full            string
		filtered        string
		fullFixedIn     string
		filteredFixedIn string
		wantFixable     bool
		wantFixedIn     string
	}{
		{"filtered report raises severity", "Low", "Critical", "", "3.0.1", true, "3.0.1"},
		{"full report has the higher severity", "Critical", "Low", "3.0.1", "", true, "3.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			full := imageReport("sha-web", wtffMatch("CVE-2024-1", tc.full, "openssl", tc.fullFixedIn))
			filtered := workloadReport("prod", "web", "sha-web", true, "complete",
				wtffMatch("CVE-2024-1", tc.filtered, "openssl", tc.filteredFixedIn))
			objects := []runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}
			result := callWhatToFixFirstRaw(t, []*storagev1.VulnerabilityManifest{full, filtered}, objects, map[string]any{"top_findings": 5})
			require.False(t, result.IsError, toolResultText(t, result))
			if tc.name == "filtered report raises severity" {
				var pretty bytes.Buffer
				require.NoError(t, json.Indent(&pretty, []byte(toolResultText(t, result)), "", "  "))
				t.Logf("what_to_fix_first response:\n%s", pretty.String())
			}
			var out wtffOutput
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
			var detailed struct {
				Items []struct {
					TopFindings []struct {
						ID       string `json:"id"`
						Severity string `json:"severity"`
					} `json:"top_findings"`
				} `json:"items"`
			}
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &detailed))
			require.Len(t, out.Items, 1)
			item := out.Items[0]
			require.Equal(t, "web", item.Workload.Name)
			require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1, Loaded: 1, LoadedFixable: 1}, item.Findings)
			require.Len(t, item.TopFindings, 1)
			f := item.TopFindings[0]
			require.Equal(t, "CVE-2024-1", f.ID)
			require.Equal(t, "Critical", detailed.Items[0].TopFindings[0].Severity)
			require.Equal(t, "yes", f.Loaded)
			require.Equal(t, tc.wantFixable, f.Fixable)
			require.Equal(t, tc.wantFixedIn, f.FixedIn)
		})
	}
}

func TestWhatToFixFirstDuplicateFilteredMatchesKeepHighestSeverityAndFix(t *testing.T) {
	cases := []struct {
		name     string
		filtered []storagev1.Match
	}{
		{
			name: "higher severity and fix first",
			filtered: []storagev1.Match{
				wtffMatch("CVE-2024-1", "Critical", "openssl", "3.0.1"),
				wtffMatch("CVE-2024-1", "High", "openssl", ""),
			},
		},
		{
			name: "higher severity and fix last",
			filtered: []storagev1.Match{
				wtffMatch("CVE-2024-1", "High", "openssl", ""),
				wtffMatch("CVE-2024-1", "Critical", "openssl", "3.0.1"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			full := imageReport("sha-web", wtffMatch("CVE-2024-1", "Low", "openssl", ""))
			filtered := workloadReport("prod", "web", "sha-web", true, "complete", tc.filtered...)
			objects := []runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}
			result := callWhatToFixFirstRaw(t, []*storagev1.VulnerabilityManifest{full, filtered}, objects, map[string]any{"top_findings": 5})
			require.False(t, result.IsError, toolResultText(t, result))

			var out struct {
				Items []struct {
					Findings    prioritize.Counts `json:"findings"`
					TopFindings []struct {
						ID       string `json:"id"`
						Severity string `json:"severity"`
						Fixable  bool   `json:"fixable"`
						FixedIn  string `json:"fixed_in"`
					} `json:"top_findings"`
				} `json:"items"`
			}
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
			require.Len(t, out.Items, 1)
			require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1, Loaded: 1, LoadedFixable: 1}, out.Items[0].Findings)
			require.Len(t, out.Items[0].TopFindings, 1)
			f := out.Items[0].TopFindings[0]
			require.Equal(t, "CVE-2024-1", f.ID)
			require.Equal(t, "Critical", f.Severity)
			require.True(t, f.Fixable)
			require.Equal(t, "3.0.1", f.FixedIn)
		})
	}
}
