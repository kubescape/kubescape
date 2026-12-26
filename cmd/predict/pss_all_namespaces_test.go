package predict

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
)

func allNamespacesPod(name, namespace string, hostNetwork bool) unstructured.Unstructured {
	spec := map[string]any{
		"securityContext": map[string]any{
			"runAsNonRoot":   true,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"containers": []any{map[string]any{
			"name":  "app",
			"image": "app:v1",
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"capabilities":             map[string]any{"drop": []any{"ALL"}},
			},
		}},
	}
	if hostNetwork {
		spec["hostNetwork"] = true
	}
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       spec,
	}}
}

func stubAllNamespacesCluster(t *testing.T, levels map[string]pss.Level, levelsErr error) *string {
	t.Helper()
	origFetch, origLevels := fetchClusterWorkloadsFn, fetchNamespaceEnforceLevelsFn
	t.Cleanup(func() {
		fetchClusterWorkloadsFn = origFetch
		fetchNamespaceEnforceLevelsFn = origLevels
	})

	requested := "unset"
	fetchClusterWorkloadsFn = func(_ context.Context, namespace, _ string, _ io.Writer) ([]unstructured.Unstructured, error) {
		requested = namespace
		return []unstructured.Unstructured{
			allNamespacesPod("api", "payments", false),
			allNamespacesPod("agent", "monitoring", true),
			allNamespacesPod("worker", "payments", false),
		}, nil
	}
	fetchNamespaceEnforceLevelsFn = func(context.Context) (map[string]pss.Level, []string, error) {
		return levels, nil, levelsErr
	}
	return &requested
}

func TestRunPSS_AllNamespacesFlagConflicts(t *testing.T) {
	tests := []struct {
		name    string
		flags   *pssFlags
		args    []string
		wantErr string
	}{
		{
			name:    "with file paths",
			flags:   &pssFlags{allNamespaces: true, level: "Restricted", format: "json"},
			args:    []string{"manifests/"},
			wantErr: "--all-namespaces (-A) evaluates live cluster workloads and cannot be combined with file paths",
		},
		{
			name:    "with namespace",
			flags:   &pssFlags{allNamespaces: true, namespace: "prod", level: "Restricted", format: "json"},
			wantErr: "--all-namespaces (-A) cannot be combined with --namespace (-n)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runPSS(context.Background(), tt.flags, tt.args)
			require.Error(t, err)
			assert.Equal(t, tt.wantErr, err.Error())
		})
	}
}

func TestRunPSS_NamespaceRequiredMentionsAllNamespaces(t *testing.T) {
	err := runPSS(context.Background(), &pssFlags{level: "Restricted", format: "json"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "use --all-namespaces (-A) to scan every namespace")
}

func TestRunPSS_AllNamespacesJSON(t *testing.T) {
	requested := stubAllNamespacesCluster(t, map[string]pss.Level{"payments": pss.Baseline, "monitoring": pss.Privileged}, nil)

	var out bytes.Buffer
	flags := &pssFlags{allNamespaces: true, level: "Restricted", format: "json", stdout: &out}
	err := runPSS(context.Background(), flags, nil)

	require.EqualError(t, err, "PSS compliance check failed: 1/3 workload(s) violated target level Restricted")
	assert.Empty(t, *requested)

	var report jsonOutput
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	assert.True(t, report.AllNamespaces)
	assert.Empty(t, report.Namespace)
	assert.Equal(t, "Privileged", report.Summary.CurrentEffective)
	assert.Equal(t, []jsonNamespace{
		{Namespace: "monitoring", EnforceLevel: "Privileged", CurrentEffective: "Privileged", TotalWorkloads: 1, Failing: 1},
		{Namespace: "payments", EnforceLevel: "Baseline", CurrentEffective: "Restricted", ReadyForTarget: true, TotalWorkloads: 2, Passing: 2},
	}, report.Namespaces)
	require.Len(t, report.FailingWorkload, 1)
	assert.Equal(t, "monitoring", report.FailingWorkload[0].Namespace)
}

func TestRunPSS_AllNamespacesWithoutNamespaceAccess(t *testing.T) {
	stubAllNamespacesCluster(t, nil, errors.New("namespaces is forbidden"))

	var out, errOut bytes.Buffer
	flags := &pssFlags{allNamespaces: true, level: "Baseline", format: "json", stdout: &out, stderr: &errOut}
	require.Error(t, runPSS(context.Background(), flags, nil))

	assert.Equal(t, "Warning: cannot read namespace pod-security labels; enforced levels are omitted: namespaces is forbidden\n", errOut.String())
	var report jsonOutput
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Len(t, report.Namespaces, 2)
	for _, ns := range report.Namespaces {
		assert.Empty(t, ns.EnforceLevel)
	}
}

func allNamespacesResult() pss.NamespaceResult {
	result := pss.Aggregate("", []unstructured.Unstructured{
		allNamespacesPod("api", "payments", false),
		allNamespacesPod("agent", "monitoring", true),
	}, pss.Restricted)
	result.AllNamespaces = true
	result.ApplyEnforceLevels(map[string]pss.Level{"payments": pss.Baseline})
	return result
}

func TestWriteOutput_AllNamespacesReadiness(t *testing.T) {
	result := allNamespacesResult()

	tests := []struct {
		format string
		want   []string
	}{
		{format: "pretty-printer", want: []string{
			"Namespace:    (all namespaces)",
			"Namespace Readiness (2):",
			"  NAMESPACE   ENFORCED  EFFECTIVE   STATUS     PASSING  FAILING  UNEVALUATED",
			"  monitoring  -         Privileged  NOT READY  0        1        0",
			"  payments    Baseline  Restricted  READY      1        0        0",
			"Current effective level across namespaces: Privileged",
		}},
		{format: "table", want: []string{
			"NAMESPACE   ENFORCED  EFFECTIVE   STATUS     PASSING  FAILING  UNEVALUATED",
			"payments    Baseline  Restricted  READY      1        0        0",
		}},
		{format: "markdown", want: []string{
			"| Namespace | (all namespaces) |",
			"## Namespace Readiness",
			"| monitoring | - | Privileged | NOT READY | 0 | 1 | 0 |",
			"| payments | Baseline | Restricted | READY | 1 | 0 | 0 |",
		}},
		{format: "junit", want: []string{
			`name="PSS Compliance: all-namespaces @ Restricted"`,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, writeOutput(result, tt.format, "", false, &out))
			for _, want := range tt.want {
				assert.Contains(t, out.String(), want)
			}
		})
	}
}

func TestBuildPredictStepSummary_AllNamespaces(t *testing.T) {
	summary := buildPredictStepSummary(allNamespacesResult())

	assert.Contains(t, summary, "- **Namespace:** (all namespaces)")
	assert.Contains(t, summary, "| payments | Baseline | Restricted | READY | 1 | 0 | 0 |")
}

func TestWriteOutput_SingleNamespaceOmitsReadiness(t *testing.T) {
	result := pss.Aggregate("payments", []unstructured.Unstructured{allNamespacesPod("api", "payments", false)}, pss.Restricted)

	for _, format := range []string{"pretty-printer", "table", "markdown", "json"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, writeOutput(result, format, "", false, &out))
			assert.NotContains(t, strings.ToLower(out.String()), "readiness")
			assert.NotContains(t, out.String(), `"namespaces"`)
			assert.NotContains(t, out.String(), "ENFORCED")
		})
	}
}

func TestWriteOutput_LocalManifestsAcrossNamespaces(t *testing.T) {
	result := pss.Aggregate("", []unstructured.Unstructured{
		allNamespacesPod("api", "payments", false),
		allNamespacesPod("tool", "", true),
	}, pss.Restricted)

	var out bytes.Buffer
	require.NoError(t, writeOutput(result, "markdown", "", false, &out))

	assert.Contains(t, out.String(), "| Namespace | (local files) |")
	assert.Contains(t, out.String(), "| (none) | - | Privileged | NOT READY | 0 | 1 | 0 |")
	assert.Contains(t, out.String(), "| payments | - | Restricted | READY | 1 | 0 | 0 |")
}

func TestWriteOutput_TableKeepsLocalOutputUnchanged(t *testing.T) {
	result := pss.Aggregate("", []unstructured.Unstructured{
		allNamespacesPod("api", "payments", false),
		allNamespacesPod("agent", "monitoring", true),
	}, pss.Restricted)

	var out bytes.Buffer
	require.NoError(t, writeOutput(result, "table", "", false, &out))
	assert.NotContains(t, out.String(), "ENFORCED")
}

func TestWriteOutput_NamespaceWithoutEvaluatedWorkloads(t *testing.T) {
	broken := allNamespacesPod("broken", "legacy", false)
	broken.Object["spec"] = "not-a-map"
	result := pss.Aggregate("", []unstructured.Unstructured{allNamespacesPod("api", "payments", false), broken}, pss.Restricted)
	result.AllNamespaces = true

	var md bytes.Buffer
	require.NoError(t, writeOutput(result, "markdown", "", false, &md))
	assert.Contains(t, md.String(), "| legacy | - | - | INCOMPLETE | 0 | 0 | 1 |")

	var js bytes.Buffer
	require.NoError(t, writeOutput(result, "json", "", false, &js))
	var report jsonOutput
	require.NoError(t, json.Unmarshal(js.Bytes(), &report))
	require.Len(t, report.Namespaces, 2)
	assert.Equal(t, jsonNamespace{Namespace: "legacy", TotalWorkloads: 1, Unevaluated: 1}, report.Namespaces[0])
}

func TestFetchNamespaceEnforceLevelsWithoutConnection(t *testing.T) {
	orig := clusterConfigFn
	t.Cleanup(func() { clusterConfigFn = orig })
	clusterConfigFn = func() *rest.Config { return nil }

	_, err := fetchNamespaceEnforceLevels(context.Background())
	assert.EqualError(t, err, "no cluster connection")
}

func TestRunPSS_AllNamespacesWithWorkloadFilterOmitsReadiness(t *testing.T) {
	stubAllNamespacesCluster(t, nil, nil)
	fetchNamespaceEnforceLevelsFn = func(context.Context) (map[string]pss.Level, []string, error) {
		t.Fatal("enforce labels must not be read for a single-workload scan")
		return nil, nil, nil
	}

	var out bytes.Buffer
	flags := &pssFlags{allNamespaces: true, workload: "Pod/api", level: "Restricted", format: "json", stdout: &out}
	require.ErrorContains(t, runPSS(context.Background(), flags, nil), "PSS compliance check failed")

	var report jsonOutput
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	assert.True(t, report.AllNamespaces)
	assert.Empty(t, report.Namespaces)
}

func TestRunPSS_LocalWorkloadFilterOmitsReadiness(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata: {name: api, namespace: payments}
spec:
  containers: [{name: api, image: app:v1}]
---
apiVersion: v1
kind: Pod
metadata: {name: api, namespace: staging}
spec:
  containers: [{name: api, image: app:v1}]
`
	var out bytes.Buffer
	flags := &pssFlags{workload: "api", level: "Baseline", format: "markdown", stdin: strings.NewReader(manifest), stdout: &out}
	require.NoError(t, runPSS(context.Background(), flags, []string{"-"}))

	assert.NotContains(t, out.String(), "Namespace Readiness")
	assert.Contains(t, out.String(), "| Total Workloads | 2 |")
}

func TestGetPSSCmd_NamespaceFlagHelpMentionsAllNamespaces(t *testing.T) {
	cmd := getPSSCmd()
	flag := cmd.Flags().Lookup("namespace")
	require.NotNil(t, flag)
	assert.Contains(t, flag.Usage, "--all-namespaces")
	assert.NotContains(t, flag.Usage, "`", "pflag treats backticks as value placeholders")
}

func TestWriteOutput_NamespacePartialEvaluation(t *testing.T) {
	brokenPassing := allNamespacesPod("broken-pass", "mixed-pass", false)
	brokenPassing.Object["spec"] = "not-a-map"

	brokenFailing := allNamespacesPod("broken-fail", "mixed-fail", false)
	brokenFailing.Object["spec"] = "not-a-map"

	brokenOnly := allNamespacesPod("broken-only", "none-eval", false)
	brokenOnly.Object["spec"] = "not-a-map"

	result := pss.Aggregate("", []unstructured.Unstructured{
		allNamespacesPod("ok", "mixed-pass", false),
		brokenPassing,
		allNamespacesPod("bad", "mixed-fail", true),
		brokenFailing,
		brokenOnly,
	}, pss.Restricted)
	result.AllNamespaces = true

	var md bytes.Buffer
	require.NoError(t, writeOutput(result, "markdown", "", false, &md))
	assert.Contains(t, md.String(), "| mixed-fail | - | Privileged | NOT READY | 0 | 1 | 1 |")
	assert.Contains(t, md.String(), "| mixed-pass | - | Restricted | INCOMPLETE | 1 | 0 | 1 |")
	assert.Contains(t, md.String(), "| none-eval | - | - | INCOMPLETE | 0 | 0 | 1 |")
}

func TestRunPSS_AllNamespacesSurfacesInvalidEnforceLabelWarning(t *testing.T) {
	stubAllNamespacesCluster(t, nil, nil)
	fetchNamespaceEnforceLevelsFn = func(context.Context) (map[string]pss.Level, []string, error) {
		return map[string]pss.Level{"payments": pss.Restricted},
			[]string{`namespace "payments" has invalid pod-security.kubernetes.io/enforce label "Baseline" (enforcing Restricted fail-closed)`},
			nil
	}

	var out, errBuf bytes.Buffer
	flags := &pssFlags{allNamespaces: true, level: "Restricted", format: "json", stdout: &out, stderr: &errBuf}
	require.ErrorContains(t, runPSS(context.Background(), flags, nil), "PSS compliance check failed")

	assert.Contains(t, errBuf.String(), `Warning: namespace "payments" has invalid pod-security.kubernetes.io/enforce label "Baseline"`)

	var report jsonOutput
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Len(t, report.Namespaces, 2)
	assert.Equal(t, "Restricted", report.Namespaces[1].EnforceLevel)
}
