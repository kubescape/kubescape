package printer

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"
)

// TestNewPolicyReportPrinter tests that NewPolicyReportPrinter constructs a valid instance.
func TestNewPolicyReportPrinter(t *testing.T) {
	pp := NewPolicyReportPrinter()
	assert.NotNil(t, pp)
	assert.Nil(t, pp.writer)
}

// TestCloseWriter_PolicyReport tests that SetWriter and CloseWriter succeed on standard output files.
func TestCloseWriter_PolicyReport(t *testing.T) {
	pp := NewPolicyReportPrinter()
	require.NoError(t, pp.SetWriter(context.TODO(), ""))
	assert.NotNil(t, pp.writer)
	assert.NoError(t, pp.CloseWriter())
}

// Regression for issue-3407: PolicyReportPrinter previously implemented the
// void CloseWriter() signature every other v2 printer moved away from in
// #3214, so a real close failure had no way to reach the caller. CloseWriter
// must now return the error, matching every sibling printer.
func TestCloseWriter_PolicyReport_ReturnsCloseError(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "policyreport-*.yaml")
	require.NoError(t, err)
	require.NoError(t, f.Close()) // pre-close so the printer's own Close() call fails

	pp := &PolicyReportPrinter{writer: f}
	err = pp.CloseWriter()

	require.Error(t, err, "a genuine close failure must be surfaced, not silently discarded")
	assert.ErrorIs(t, err, os.ErrClosed)
}

// TestCloseWriter_PolicyReport_NilWriter verifies that CloseWriter does not error when writer is nil.
func TestCloseWriter_PolicyReport_NilWriter(t *testing.T) {
	pp := NewPolicyReportPrinter()
	assert.NoError(t, pp.CloseWriter())
}

// TestCloseWriter_PolicyReport_Stdout verifies that CloseWriter never closes os.Stdout.
func TestCloseWriter_PolicyReport_Stdout(t *testing.T) {
	pp := &PolicyReportPrinter{writer: os.Stdout}
	assert.NoError(t, pp.CloseWriter(), "must never close stdout")
}

// Regression for issue-3469: scanContextName() returns a kubeconfig context name, which in
// practice is often an EKS ARN or an API server URL. Both were interpolated straight into
// metadata.name and into the kubescape.io/cluster label value, producing manifests that
// `kubectl apply` rejects outright.
func TestPolicyReportName_SanitizesClusterAndNamespace(t *testing.T) {
	tests := []struct {
		name        string
		clusterName string
		namespace   string
		expected    string
	}{
		{
			name:     "no cluster or namespace",
			expected: "kubescape",
		},
		{
			name:        "already valid values are untouched",
			clusterName: "prod-cluster",
			namespace:   "kube-system",
			expected:    "kubescape-prod-cluster-kube-system",
		},
		{
			name:        "eks arn loses colons and slashes",
			clusterName: "arn:aws:eks:us-east-1:123456789012:cluster/prod-cluster",
			namespace:   "default",
			expected:    "kubescape-arn-aws-eks-us-east-1-123456789012-cluster-prod-cluster-default",
		},
		{
			name:        "api server url is lowercased and stripped of scheme punctuation",
			clusterName: "https://k8s-cluster.example.com",
			expected:    "kubescape-https-k8s-cluster-example-com",
		},
		{
			name:        "uppercase is folded",
			clusterName: "Prod-Cluster-EU",
			namespace:   "Default",
			expected:    "kubescape-prod-cluster-eu-default",
		},
		{
			name:        "underscores become hyphens",
			clusterName: "gke_my-project_us-central1_prod",
			expected:    "kubescape-gke-my-project-us-central1-prod",
		},
		{
			name:        "runs of invalid characters collapse to one hyphen",
			clusterName: "cluster:://__..name",
			expected:    "kubescape-cluster-name",
		},
		{
			name:        "leading and trailing punctuation is dropped",
			clusterName: "---prod-cluster___",
			expected:    "kubescape-prod-cluster",
		},
		{
			name:        "a cluster name with nothing usable is treated as absent",
			clusterName: ":::///___",
			namespace:   "default",
			expected:    "kubescape-default",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policyReportName(tt.clusterName, tt.namespace)
			assert.Equal(t, tt.expected, got)
			assert.Empty(t, validation.IsDNS1123Subdomain(got),
				"metadata.name must be a valid RFC 1123 subdomain")
		})
	}
}

// A context name long enough to exhaust the apiserver's 253-character name budget must not push
// the namespace out of the name: two namespaces sharing one metadata.name would collide when the
// multi-document report is applied.
func TestPolicyReportName_TruncatesWithoutLosingNamespace(t *testing.T) {
	got := policyReportName(strings.Repeat("a", 300), "default")

	assert.LessOrEqual(t, len(got), validation.DNS1123SubdomainMaxLength)
	assert.True(t, strings.HasSuffix(got, "-default"),
		"the namespace must survive truncation, got %q", got)
	assert.Empty(t, validation.IsDNS1123Subdomain(got))

	// Two namespaces under the same over-long cluster name must still differ.
	other := policyReportName(strings.Repeat("a", 300), "kube-system")
	assert.NotEqual(t, got, other)
	assert.Empty(t, validation.IsDNS1123Subdomain(other))
}

// Truncation can land on a separator, which would leave a trailing hyphen and fail validation.
func TestPolicyReportName_TruncationNeverEndsOnSeparator(t *testing.T) {
	got := policyReportName(strings.Repeat("ab:", 100), "")

	assert.False(t, strings.HasSuffix(got, "-"), "got %q", got)
	assert.LessOrEqual(t, len(got), validation.DNS1123SubdomainMaxLength)
	assert.Empty(t, validation.IsDNS1123Subdomain(got))
}

// TestPolicyReportLabels_SanitizesClusterLabelValue tests that policyReportLabels produces valid Kubernetes label values.
func TestPolicyReportLabels_SanitizesClusterLabelValue(t *testing.T) {
	tests := []struct {
		name        string
		clusterName string
		expected    string // "" means the cluster label must be absent
	}{
		{
			name:        "no cluster name",
			clusterName: "",
			expected:    "",
		},
		{
			name:        "already valid value is untouched",
			clusterName: "prod-cluster",
			expected:    "prod-cluster",
		},
		{
			name:        "eks arn loses colons and slashes",
			clusterName: "arn:aws:eks:us-east-1:123456789012:cluster/prod-cluster",
			expected:    "arn-aws-eks-us-east-1-123456789012-cluster-prod-cluster",
		},
		{
			name:        "dots survive as legal separators",
			clusterName: "https://k8s-cluster.example.com",
			expected:    "https-k8s-cluster.example.com",
		},
		{
			name:        "case is preserved because label values permit it",
			clusterName: "Prod-Cluster-EU",
			expected:    "Prod-Cluster-EU",
		},
		{
			name:        "underscores survive as legal separators",
			clusterName: "gke_my-project_us-central1_prod",
			expected:    "gke_my-project_us-central1_prod",
		},
		{
			name:        "a value with nothing usable drops the label entirely",
			clusterName: ":::///",
			expected:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			labels := policyReportLabels(tt.clusterName)

			assert.Equal(t, policyReportSource, labels["app.kubernetes.io/managed-by"])

			got, present := labels["kubescape.io/cluster"]
			if tt.expected == "" {
				assert.False(t, present, "an unusable cluster name must not emit an empty label")
				return
			}
			require.True(t, present)
			assert.Equal(t, tt.expected, got)
			assert.Empty(t, validation.IsValidLabelValue(got),
				"label value must satisfy the apiserver's label constraints")
		})
	}
}

// TestPolicyReportLabels_TruncatesToLabelValueLimit verifies that labels longer than 63 chars are truncated.
func TestPolicyReportLabels_TruncatesToLabelValueLimit(t *testing.T) {
	got := policyReportLabels(strings.Repeat("a", 300))["kubescape.io/cluster"]

	assert.Len(t, got, validation.LabelValueMaxLength)
	assert.Empty(t, validation.IsValidLabelValue(got))
}

// scope.name references the cluster the report describes rather than naming a Kubernetes object,
// so it is deliberately left as the operator configured it — sanitizing it would discard the only
// place the full context name still appears.
func TestPolicyReportClusterScope_PreservesRawContextName(t *testing.T) {
	const arn = "arn:aws:eks:us-east-1:123456789012:cluster/prod-cluster"

	scope := policyReportClusterScope(arn)
	require.NotNil(t, scope)
	assert.Equal(t, arn, scope.Name)

	assert.Nil(t, policyReportClusterScope(""))
}

// TestBuildPolicyReports_TimestampMatchesCRDSchema asserts that the generated result and report timestamps
// adhere to RFC3339 format as expected by Kubernetes PolicyReport CRDs.
func TestBuildPolicyReports_TimestampMatchesCRDSchema(t *testing.T) {
	const resourceID = "path=1/api/v1/default/Pod/demo"
	const controlID = "C-0012"

	lw := localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]interface{}{"name": "demo", "namespace": "default"},
		"spec":       map[string]interface{}{},
	})

	session := cautils.NewOPASessionObjMock()
	session.AllResources[resourceID] = lw
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{ControlID: controlID, Name: "Applications credentials in configuration files", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
		},
	}

	built := time.Date(2026, 9, 21, 8, 26, 56, 0, time.UTC)
	session.Report = &reporthandlingv2.PostureReport{
		ReportGenerationTime: built,
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{ControlID: controlID, Name: "Applications credentials in configuration files", ScoreFactor: 7.0},
			},
		},
	}

	reports := buildPolicyReports(session, nil)
	require.Len(t, reports, 1)
	require.NotEmpty(t, reports[0].Results)

	encoded, err := yaml.Marshal(reports[0])
	require.NoError(t, err)

	var decoded struct {
		Results []struct {
			Timestamp struct {
				Seconds *int64 `json:"seconds"`
				Nanos   *int32 `json:"nanos"`
			} `json:"timestamp"`
		} `json:"results"`
	}
	require.NoError(t, yaml.Unmarshal(encoded, &decoded), "wgpolicyk8s types results[].timestamp as an object with seconds and nanos")
	require.NotEmpty(t, decoded.Results)

	require.NotNil(t, decoded.Results[0].Timestamp.Seconds, "the CRD requires results[].timestamp.seconds")
	require.NotNil(t, decoded.Results[0].Timestamp.Nanos, "the CRD requires results[].timestamp.nanos")
	assert.Equal(t, built.Unix(), *decoded.Results[0].Timestamp.Seconds)
	assert.NotContains(t, string(encoded), built.Format(time.RFC3339), "an RFC 3339 string is rejected by the PolicyReport CRD")
}

func TestBuildPolicyReports_ManifestResourceScope(t *testing.T) {
	tests := []struct {
		name          string
		target        reporthandlingv2.ScanningTarget
		apiVersion    string
		kind          string
		namespace     string
		wantNamespace string
	}{
		{name: "file", target: reporthandlingv2.File, apiVersion: "v1", kind: "Pod", wantNamespace: "default"},
		{name: "directory", target: reporthandlingv2.Directory, apiVersion: "apps/v1", kind: "Deployment", wantNamespace: "default"},
		{name: "local repository", target: reporthandlingv2.GitLocal, apiVersion: "v1", kind: "Service", wantNamespace: "default"},
		{name: "remote repository", target: reporthandlingv2.Repo, apiVersion: "batch/v1", kind: "Job", wantNamespace: "default"},
		{name: "explicit namespace", target: reporthandlingv2.File, apiVersion: "v1", kind: "Pod", namespace: "team-a", wantNamespace: "team-a"},
		{name: "cluster-scoped kind", target: reporthandlingv2.File, apiVersion: "v1", kind: "Namespace"},
		{name: "custom kind distinguished by group", target: reporthandlingv2.File, apiVersion: "example.org/v1", kind: "Pod"},
		{name: "modern HPA", target: reporthandlingv2.File, apiVersion: "autoscaling/v2", kind: "HorizontalPodAutoscaler", wantNamespace: "default"},
		{name: "kind newer than the kyaml schema", target: reporthandlingv2.File, apiVersion: "resource.k8s.io/v1", kind: "ResourceClaim", wantNamespace: "default"},
		{name: "cluster-scoped kind newer than the kyaml schema", target: reporthandlingv2.File, apiVersion: "resource.k8s.io/v1", kind: "DeviceClass"},
		{name: "live cluster", target: reporthandlingv2.Cluster, apiVersion: "v1", kind: "Pod"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := map[string]any{"name": "demo"}
			if tt.namespace != "" {
				metadata["namespace"] = tt.namespace
			}
			workload := localworkload.NewLocalWorkload(map[string]any{
				"apiVersion": tt.apiVersion,
				"kind":       tt.kind,
				"metadata":   metadata,
			})
			session := cautils.NewOPASessionObjMock()
			session.Metadata.ScanMetadata.ScanningTarget = tt.target
			session.AllResources["demo"] = workload
			session.ResourcesResult["demo"] = resourcesresults.Result{
				ResourceID: "demo",
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-0017", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			}

			wantKind := clusterPolicyReportKind
			if tt.wantNamespace != "" {
				wantKind = policyReportKind
			}
			reports := buildPolicyReports(session, nil)
			require.Len(t, reports, 1)
			assert.Equal(t, wantKind, reports[0].Kind)
			assert.Equal(t, tt.wantNamespace, reports[0].Metadata.Namespace)
			assert.Equal(t, 1, reports[0].Summary.Fail)
			require.Len(t, reports[0].Results, 1)
			assert.Equal(t, []policyReportResourceRef{{
				APIVersion: tt.apiVersion,
				Kind:       tt.kind,
				Name:       "demo",
				Namespace:  tt.wantNamespace,
			}}, reports[0].Results[0].Resources)
			assert.Equal(t, tt.namespace, workload.GetNamespace())
		})
	}
}

// TestPolicyReport_RBACSubjectInMissingNamespace asserts that an RBAC subject in a namespace the
// cluster does not have is reported where its binding is, because the API server rejects a
// PolicyReport in a missing namespace. A scan that does not know all namespaces must not move a
// subject: its namespace can exist.
func TestPolicyReport_RBACSubjectInMissingNamespace(t *testing.T) {
	object := func(apiVersion, kind, namespace, name string) map[string]any {
		metadata := map[string]any{"name": name}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}
	}
	const rbac = "rbac.authorization.k8s.io/v1"
	clusterRoleBinding := object(rbac, "ClusterRoleBinding", "", "deployer")
	roleBinding := object(rbac, "RoleBinding", "team-a", "deployer")
	serviceAccount := map[string]any{"kind": "ServiceAccount", "name": "deployer", "namespace": "team-b"}
	user := map[string]any{"kind": "User", "name": "jane"}

	tests := []struct {
		name          string
		subject       map[string]any
		binding       map[string]any
		namespaces    []string // Namespaces the scan collected
		labelFiltered bool
		change        func(session *cautils.OPASessionObj)
		wantNamespace string // "" is the ClusterPolicyReport
	}{
		{name: "missing namespace, ClusterRoleBinding", binding: clusterRoleBinding, namespaces: []string{"team-a"}, wantNamespace: ""},
		{name: "missing namespace, RoleBinding", binding: roleBinding, namespaces: []string{"team-a"}, wantNamespace: "team-a"},
		{name: "existing namespace, ClusterRoleBinding", binding: clusterRoleBinding, namespaces: []string{"team-a", "team-b"}, wantNamespace: "team-b"},
		{name: "existing namespace, RoleBinding", binding: roleBinding, namespaces: []string{"team-a", "team-b"}, wantNamespace: "team-b"},
		{name: "user without a namespace, RoleBinding", subject: user, binding: roleBinding, namespaces: []string{"team-a"}, wantNamespace: ""},
		{name: "namespaces not listed", binding: clusterRoleBinding, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.ListedGVRs = map[string]bool{"rbac.authorization.k8s.io/v1/clusterrolebindings": true}
		}},
		{name: "namespaces listed with a rule field selector only", binding: clusterRoleBinding, namespaces: []string{"team-a"}, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.ListedGVRs[namespacesGVR] = false
		}},
		{name: "listing namespaces failed", binding: clusterRoleBinding, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.InfoMap = map[string]apis.StatusInfo{namespacesGVR: {InnerStatus: apis.StatusSkipped, InnerInfo: "forbidden"}}
		}},
		{name: "listing namespaces failed in part", binding: clusterRoleBinding, namespaces: []string{"team-a"}, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.PartialGVRFailures = []cautils.PartialGVRPull{{GVR: namespacesGVR, Error: "timeout"}}
		}},
		{name: "label selector", binding: clusterRoleBinding, namespaces: []string{"team-a"}, labelFiltered: true, wantNamespace: "team-b"},
		{name: "scan of the missing namespace only", binding: clusterRoleBinding, wantNamespace: ""},
		{name: "namespaces listed for the report only", binding: clusterRoleBinding, wantNamespace: "", change: func(session *cautils.OPASessionObj) {
			session.ListedGVRs = map[string]bool{"rbac.authorization.k8s.io/v1/clusterrolebindings": true}
			session.ClusterNamespaces = map[string]struct{}{"team-a": {}}
		}},
		{name: "namespaces listed for the report only, existing namespace", binding: clusterRoleBinding, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.ListedGVRs = map[string]bool{"rbac.authorization.k8s.io/v1/clusterrolebindings": true}
			session.ClusterNamespaces = map[string]struct{}{"team-a": {}, "team-b": {}}
		}},
		{name: "label selector, namespaces listed for the report", binding: roleBinding, labelFiltered: true, wantNamespace: "team-a", change: func(session *cautils.OPASessionObj) {
			session.ClusterNamespaces = map[string]struct{}{"team-a": {}}
		}},
		{name: "hidden or encrypted names, namespaces listed for the report", binding: clusterRoleBinding, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.SourcePathsAnonymized = true
			session.ClusterNamespaces = map[string]struct{}{"team-a": {}}
		}},
		{name: "single workload scan", binding: clusterRoleBinding, namespaces: []string{"team-a"}, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.SingleResourceScan = workloadinterface.NewWorkloadObj(object("v1", "Pod", "team-a", "web"))
		}},
		{name: "hidden or encrypted names", binding: clusterRoleBinding, namespaces: []string{"res-1"}, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.SourcePathsAnonymized = true
		}},
		{name: "manifest scan", binding: clusterRoleBinding, namespaces: []string{"team-a"}, wantNamespace: "team-b", change: func(session *cautils.OPASessionObj) {
			session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.File
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
			session.ListedGVRs = map[string]bool{namespacesGVR: true}
			for _, name := range tt.namespaces {
				session.AllResources["namespace-"+name] = localworkload.NewLocalWorkload(object("v1", "Namespace", "", name))
			}
			subject := maps.Clone(serviceAccount)
			if tt.subject != nil {
				subject = maps.Clone(tt.subject)
			}
			want := []policyReportResourceRef{{Kind: subject["kind"].(string), Name: subject["name"].(string)}}
			if namespace, ok := subject["namespace"].(string); ok {
				want[0].Namespace = namespace
			}
			subject["relatedObjects"] = []any{tt.binding, object(rbac, "ClusterRole", "", "cluster-admin")}
			session.AllResources["subject"] = objectsenvelopes.NewRegoResponseVectorObject(subject)
			session.ResourcesResult["subject"] = resourcesresults.Result{
				ResourceID: "subject",
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-0035", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			}
			if tt.change != nil {
				tt.change(session)
			}

			output := filepath.Join(t.TempDir(), "report.yaml")
			pp := NewPolicyReportPrinter()
			pp.SetLabelFiltered(tt.labelFiltered)
			require.NoError(t, pp.SetWriter(context.Background(), output))
			require.NoError(t, pp.ActionPrint(context.Background(), session, nil))
			require.NoError(t, pp.CloseWriter())
			content, err := os.ReadFile(output)
			require.NoError(t, err)
			require.NotContains(t, string(content), "---", "one report only")
			var report policyReport
			require.NoError(t, yaml.UnmarshalStrict(content, &report))

			wantKind := clusterPolicyReportKind
			if tt.wantNamespace != "" {
				wantKind = policyReportKind
			}
			assert.Equal(t, wantKind, report.Kind)
			assert.Equal(t, tt.wantNamespace, report.Metadata.Namespace)
			assert.Equal(t, policyReportSummary{Fail: 1}, report.Summary)
			require.Len(t, report.Results, 1)
			assert.Equal(t, want, report.Results[0].Resources, "the result still names the subject")
		})
	}
}

// TestBuildPolicyReports_SurfacesClusterSkippedControls asserts that cluster-wide skipped controls
// are collected and emitted as results in ClusterPolicyReport with result: skip, diagnostic skip reasons,
// and accurate summary counters (#3989).
func TestBuildPolicyReports_SurfacesClusterSkippedControls(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	built := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	session.Report = &reporthandlingv2.PostureReport{
		ReportGenerationTime: built,
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				"C-0001": reportsummary.ControlSummary{
					ControlID:   "C-0001",
					Name:        "Cluster audit logs",
					ScoreFactor: 8.0,
					StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: "missing audit GVR"},
				},
				"C-0002": reportsummary.ControlSummary{
					ControlID:   "C-0002",
					Name:        "API Server encryption",
					ScoreFactor: 9.0,
					StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusNotEvaluated, InnerInfo: "unsupported provider"},
				},
			},
		},
	}

	reports := buildPolicyReports(session, nil)
	require.Len(t, reports, 1, "must emit ClusterPolicyReport even without evaluated resources")
	clusterReport := reports[0]
	assert.Equal(t, clusterPolicyReportKind, clusterReport.Kind)
	assert.Equal(t, 2, clusterReport.Summary.Skip)
	require.Len(t, clusterReport.Results, 2)

	// Results are sorted deterministically by control ID from collectSkippedControls
	res1 := clusterReport.Results[0]
	assert.Equal(t, "C-0001", res1.Policy)
	assert.Equal(t, "Cluster audit logs", res1.Rule)
	assert.Equal(t, policyReportResultSkip, res1.Result)
	assert.Contains(t, res1.Message, "missing audit GVR")
	assert.Equal(t, "missing audit GVR", res1.Properties["skipReason"])
	assert.NotEmpty(t, res1.Properties["controlURL"])
	assert.Equal(t, "high", res1.Severity)

	res2 := clusterReport.Results[1]
	assert.Equal(t, "C-0002", res2.Policy)
	assert.Equal(t, "API Server encryption", res2.Rule)
	assert.Equal(t, policyReportResultSkip, res2.Result)
	assert.Contains(t, res2.Message, "unsupported provider")
	assert.Equal(t, "unsupported provider", res2.Properties["skipReason"])
	assert.Equal(t, "critical", res2.Severity)
}

// TestBuildPolicyReports_NamespaceOnlyScanEmitsClusterReportForSkippedControls verifies that
// when all evaluated resources belong to a namespace (e.g. default), ClusterPolicyReport is still
// emitted to hold cluster-wide skipped controls alongside the namespaced PolicyReport (#3989).
func TestBuildPolicyReports_NamespaceOnlyScanEmitsClusterReportForSkippedControls(t *testing.T) {
	const resourceID = "apps/v1/default/Deployment/demo"
	const passedControlID = "C-0050"
	const skippedControlID = "C-0001"

	lw := localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "demo", "namespace": "default"},
		"spec":       map[string]interface{}{},
	})

	session := cautils.NewOPASessionObjMock()
	session.AllResources[resourceID] = lw
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{ControlID: passedControlID, Name: "Privilege escalation", Status: apis.StatusInfo{InnerStatus: apis.StatusPassed}},
		},
	}

	built := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	session.Report = &reporthandlingv2.PostureReport{
		ReportGenerationTime: built,
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				passedControlID: reportsummary.ControlSummary{
					ControlID:   passedControlID,
					Name:        "Privilege escalation",
					ScoreFactor: 5.0,
					StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusPassed},
				},
				skippedControlID: reportsummary.ControlSummary{
					ControlID:   skippedControlID,
					Name:        "Cluster audit logs",
					ScoreFactor: 8.0,
					StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: "missing audit GVR"},
				},
			},
		},
	}

	reports := buildPolicyReports(session, nil)
	require.Len(t, reports, 2, "must emit ClusterPolicyReport (for cluster skipped control) and PolicyReport (for default namespace)")

	// ClusterPolicyReport has namespace == "" which sorts before "default"
	clusterReport := reports[0]
	assert.Equal(t, clusterPolicyReportKind, clusterReport.Kind)
	assert.Equal(t, 1, clusterReport.Summary.Skip)
	require.Len(t, clusterReport.Results, 1)
	assert.Equal(t, skippedControlID, clusterReport.Results[0].Policy)
	assert.Equal(t, policyReportResultSkip, clusterReport.Results[0].Result)

	namespacedReport := reports[1]
	assert.Equal(t, policyReportKind, namespacedReport.Kind)
	assert.Equal(t, "default", namespacedReport.Metadata.Namespace)
	assert.Equal(t, 1, namespacedReport.Summary.Pass)
	assert.Equal(t, 0, namespacedReport.Summary.Skip)
	require.Len(t, namespacedReport.Results, 1)
	assert.Equal(t, passedControlID, namespacedReport.Results[0].Policy)
	assert.Equal(t, policyReportResultPass, namespacedReport.Results[0].Result)
}

// TestBuildPolicyReports_DoesNotDuplicateEmittedClusterResourceControls verifies that
// a skipped control already evaluated on a cluster-scoped resource is not duplicated (#3989).
func TestBuildPolicyReports_DoesNotDuplicateEmittedClusterResourceControls(t *testing.T) {
	const clusterResourceID = "rbac.authorization.k8s.io/v1//ClusterRole/demo-role"
	const controlID = "C-0001"

	lw := localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata":   map[string]interface{}{"name": "demo-role"},
		"spec":       map[string]interface{}{},
	})

	session := cautils.NewOPASessionObjMock()
	session.AllResources[clusterResourceID] = lw
	session.ResourcesResult[clusterResourceID] = resourcesresults.Result{
		ResourceID: clusterResourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{ControlID: controlID, Name: "Cluster audit logs", Status: apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: "role not applicable"}},
		},
	}

	built := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	session.Report = &reporthandlingv2.PostureReport{
		ReportGenerationTime: built,
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Cluster audit logs",
					ScoreFactor: 8.0,
					StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: "role not applicable"},
				},
			},
		},
	}

	reports := buildPolicyReports(session, nil)
	require.Len(t, reports, 1)
	clusterReport := reports[0]
	assert.Equal(t, clusterPolicyReportKind, clusterReport.Kind)
	assert.Equal(t, 1, clusterReport.Summary.Skip, "must not double count skipped control")
	require.Len(t, clusterReport.Results, 1, "must not emit duplicate results for same cluster control")
	assert.Equal(t, controlID, clusterReport.Results[0].Policy)
	assert.NotEmpty(t, clusterReport.Results[0].Resources, "resource-level finding must keep resource reference")
	assert.Equal(t, "Cluster audit logs: role not applicable", clusterReport.Results[0].Message)
	assert.Equal(t, "role not applicable", clusterReport.Results[0].Properties["skipReason"])
}

func TestPolicyReportActionPrintNilReport(t *testing.T) {
	pp := NewPolicyReportPrinter()
	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), session, nil)
		assert.Error(t, err)
		assert.Equal(t, "failed to write results in PolicyReport format: no data provided", err.Error())
	})
}

// TestBuildPolicyReports_RetainsClusterVerdictAndEmitsSkippedControlOnTimeout asserts that
// when an earlier-scope cluster resource verdict (Pass or Fail) is retained, but the control summary
// is marked skipped/not-evaluated due to a later scope timeout, the cluster verdict is preserved AND
// the control-level skip with diagnostic reason is emitted, with Summary counters and results accurately tracking both (#3989, #3990).
func TestBuildPolicyReports_RetainsClusterVerdictAndEmitsSkippedControlOnTimeout(t *testing.T) {
	for _, tc := range []struct {
		name           string
		resourceStatus apis.StatusInfo
		expectedResult string
	}{
		{
			name:           "retained pass with timeout skip",
			resourceStatus: apis.StatusInfo{InnerStatus: apis.StatusPassed},
			expectedResult: policyReportResultPass,
		},
		{
			name:           "retained fail with timeout skip",
			resourceStatus: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			expectedResult: policyReportResultFail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const clusterResourceID = "rbac.authorization.k8s.io/v1//ClusterRole/demo-role"
			const controlID = "C-0001"

			lw := localworkload.NewLocalWorkload(map[string]interface{}{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRole",
				"metadata":   map[string]interface{}{"name": "demo-role"},
				"spec":       map[string]interface{}{},
			})

			session := cautils.NewOPASessionObjMock()
			session.AllResources[clusterResourceID] = lw
			session.ResourcesResult[clusterResourceID] = resourcesresults.Result{
				ResourceID: clusterResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: controlID, Name: "Cluster audit logs", Status: tc.resourceStatus},
				},
			}

			built := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
			session.Report = &reporthandlingv2.PostureReport{
				ReportGenerationTime: built,
				SummaryDetails: reportsummary.SummaryDetails{
					Controls: reportsummary.ControlSummaries{
						controlID: reportsummary.ControlSummary{
							ControlID:   controlID,
							Name:        "Cluster audit logs",
							ScoreFactor: 8.0,
							StatusInfo: apis.StatusInfo{
								InnerStatus: apis.StatusSkipped,
								SubStatus:   apis.SubStatusNotEvaluated,
								InnerInfo:   "timeout evaluating remaining resources",
							},
						},
					},
				},
			}

			reports := buildPolicyReports(session, nil)
			require.Len(t, reports, 1)
			clusterReport := reports[0]
			assert.Equal(t, clusterPolicyReportKind, clusterReport.Kind)
			if tc.expectedResult == policyReportResultPass {
				assert.Equal(t, 1, clusterReport.Summary.Pass, "retained cluster pass must be counted")
				assert.Equal(t, 0, clusterReport.Summary.Fail)
			} else {
				assert.Equal(t, 1, clusterReport.Summary.Fail, "retained cluster fail must be counted")
				assert.Equal(t, 0, clusterReport.Summary.Pass)
			}
			assert.Equal(t, 1, clusterReport.Summary.Skip, "timeout-skipped control must be counted in skip")
			require.Len(t, clusterReport.Results, 2, "must emit both retained verdict and control-level skip")

			verdictResult := clusterReport.Results[0]
			assert.Equal(t, controlID, verdictResult.Policy)
			assert.Equal(t, tc.expectedResult, verdictResult.Result)
			assert.NotEmpty(t, verdictResult.Resources)

			skipResult := clusterReport.Results[1]
			assert.Equal(t, controlID, skipResult.Policy)
			assert.Equal(t, policyReportResultSkip, skipResult.Result)
			assert.Contains(t, skipResult.Message, "timeout evaluating remaining resources")
			assert.Equal(t, "timeout evaluating remaining resources", skipResult.Properties["skipReason"])
			assert.Empty(t, skipResult.Resources)
		})
	}
}

func TestActionPrint_PolicyReport_NilWriterReturnsError(t *testing.T) {
	pp := NewPolicyReportPrinter()

	// Posture scan path
	require.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), cautils.NewOPASessionObjMock(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})

	// Image scan fallback path
	require.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{{Image: "nginx:1.23"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})
}

func TestBuildPolicyReports_NilSafety(t *testing.T) {
	t.Run("nil session returns nil without panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			reports := buildPolicyReports(nil, nil)
			assert.Nil(t, reports)
		})
	})

	t.Run("nil summary controls does not panic", func(t *testing.T) {
		session := cautils.NewOPASessionObjMock()
		session.Report.SummaryDetails.Controls = nil

		require.NotPanics(t, func() {
			reports := buildPolicyReports(session, nil)
			require.NotNil(t, reports)
		})
	})
}

func TestPolicyReport_NilReceiverSafety(t *testing.T) {
	var pp *PolicyReportPrinter

	assert.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		err := pp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := pp.SetWriter(context.Background(), "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		pp.Score(100)
		pp.PrintNextSteps()
	})
}

// The built-in scope table agrees with well-known kinds of both scopes.
func TestBuiltinKindScopes(t *testing.T) {
	scopes := builtinKindScopes()
	for gk, want := range map[schema.GroupKind]bool{
		{Kind: "Pod"}:                       true,
		{Kind: "ConfigMap"}:                 true,
		{Kind: "Namespace"}:                 false,
		{Kind: "Node"}:                      false,
		{Group: "apps", Kind: "Deployment"}: true,
		{Group: "rbac.authorization.k8s.io", Kind: "Role"}:                         true,
		{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}:                  false,
		{Group: "storage.k8s.io", Kind: "StorageClass"}:                            false,
		{Group: "admissionregistration.k8s.io", Kind: "ValidatingAdmissionPolicy"}: false,
	} {
		got, found := scopes[gk]
		assert.True(t, found, "%s missing", gk)
		assert.Equal(t, want, got, "%s namespaced", gk)
	}
}

func TestPolicyReportTerminatingNamespace(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
	session.ListedGVRs = map[string]bool{namespacesGVR: true}

	activeNS := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   map[string]any{"name": "team-a"},
	}
	terminatingPhaseNS := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   map[string]any{"name": "stuck-team"},
		"status":     map[string]any{"phase": "Terminating"},
	}
	terminatingTimestampNS := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name":              "deleting-team",
			"deletionTimestamp": "2026-12-30T00:00:00Z",
		},
	}

	session.AllResources["ns-team-a"] = localworkload.NewLocalWorkload(activeNS)
	session.AllResources["ns-stuck"] = localworkload.NewLocalWorkload(terminatingPhaseNS)
	session.AllResources["ns-deleting"] = localworkload.NewLocalWorkload(terminatingTimestampNS)

	const rbac = "rbac.authorization.k8s.io/v1"
	crb := map[string]any{
		"apiVersion": rbac,
		"kind":       "ClusterRoleBinding",
		"metadata":   map[string]any{"name": "deployer"},
	}
	role := map[string]any{
		"apiVersion": rbac,
		"kind":       "ClusterRole",
		"metadata":   map[string]any{"name": "cluster-admin"},
	}

	for _, ns := range []string{"team-a", "stuck-team", "deleting-team"} {
		id := "sa-" + ns
		session.AllResources[id] = objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"kind": "ServiceAccount", "name": "deployer", "namespace": ns,
			"relatedObjects": []any{crb, role},
		})
		session.ResourcesResult[id] = resourcesresults.Result{
			ResourceID: id,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{ControlID: "C-0035", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
			},
		}
	}

	output := filepath.Join(t.TempDir(), "report.yaml")
	pp := NewPolicyReportPrinter()
	require.NoError(t, pp.SetWriter(context.Background(), output))
	require.NoError(t, pp.ActionPrint(context.Background(), session, nil))
	require.NoError(t, pp.CloseWriter())

	content, err := os.ReadFile(output)
	require.NoError(t, err)

	gotBySubjectNS := map[string]string{}
	for _, doc := range strings.Split(string(content), "\n---\n") {
		var report struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Results []struct {
				Resources []struct {
					Namespace string `json:"namespace"`
				} `json:"resources"`
			} `json:"results"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(doc), &report))
		for _, res := range report.Results {
			for _, ref := range res.Resources {
				gotBySubjectNS[ref.Namespace] = report.Metadata.Namespace
			}
		}
	}

	assert.Equal(t, map[string]string{
		"team-a":        "team-a",
		"stuck-team":    "",
		"deleting-team": "",
	}, gotBySubjectNS)
}
