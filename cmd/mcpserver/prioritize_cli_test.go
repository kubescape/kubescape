package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestWhatToFixFirstRefusesBadArgumentsBeforeTouchingTheCluster(t *testing.T) {
	_, err := WhatToFixFirst(context.Background(), map[string]any{"min_severity": "Severe"})
	require.ErrorContains(t, err, "min_severity must be one of")

	_, err = WhatToFixFirst(context.Background(), map[string]any{"exposure": "nowhere"})
	require.ErrorContains(t, err, "exposure must be a comma-separated list")

	_, err = WhatToFixFirst(context.Background(), map[string]any{"limit": 0})
	require.ErrorContains(t, err, "limit must be between 1 and 50")
}

// WhatToFixFirstEveryFinding refuses the arguments that would cut the answer,
// before it reads the cluster.
func TestWhatToFixFirstEveryFindingRefusesLimits(t *testing.T) {
	for _, name := range []string{"limit", "top_findings"} {
		_, err := WhatToFixFirstEveryFinding(context.Background(), map[string]any{name: 5})
		require.ErrorContains(t, err, name+" does not apply: the answer lists every workload and finding in scope")
	}
}

// With every, the answer lists every ranked workload and every finding, past
// the tool's caps of 50 workloads and 20 findings per workload, in the same
// order as the capped answer.
func TestWhatToFixFirstEveryFindingListsTheWholeScope(t *testing.T) {
	const workloads, findings = 55, 25
	var reports []*storagev1.VulnerabilityManifest
	var objects []runtime.Object
	for w := range workloads {
		name := fmt.Sprintf("w%02d", w)
		var matches []storagev1.Match
		for f := range findings {
			sev := "High"
			if f == 0 && w%5 == 0 {
				sev = "Critical"
			}
			matches = append(matches, wtffMatch(fmt.Sprintf("CVE-%d", f), sev, fmt.Sprintf("pkg%d", f), "1.1"))
		}
		reports = append(reports, workloadReport("shop", name, "sha-"+name, false, "", matches...))
		objects = append(objects, unstructuredDeployment("shop", name, map[string]any{"app": name}))
	}
	ksServer := newHTTPStorageServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifestsummaries" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&storagev1.VulnerabilityManifestSummaryList{TypeMeta: metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}})
			return
		}
		page := &storagev1.VulnerabilityManifestList{}
		for _, m := range reports {
			page.Items = append(page.Items, *m)
		}
		writeExposureManifestPage(w, page)
	}, objects...)

	type answer struct {
		Total     int        `json:"total"`
		Returned  int        `json:"returned"`
		Truncated bool       `json:"truncated"`
		Items     []wtffItem `json:"items"`
	}
	call := func(args map[string]any, every bool) answer {
		res := ksServer.callWhatToFixFirstScoped(context.Background(), args, every)
		require.False(t, res.IsError, toolResultText(t, res))
		var out answer
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &out))
		return out
	}
	all := call(map[string]any{}, true)
	require.Equal(t, workloads, all.Total)
	require.Equal(t, workloads, all.Returned)
	require.False(t, all.Truncated)
	for _, item := range all.Items {
		require.Len(t, item.TopFindings, findings)
	}
	capped := call(map[string]any{"limit": 50, "top_findings": 20}, false)
	require.Len(t, capped.Items, 50)
	for i, item := range capped.Items {
		require.Equal(t, item.Workload, all.Items[i].Workload, "the same order")
		require.Len(t, item.TopFindings, 20)
	}
}
