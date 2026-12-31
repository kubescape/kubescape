package resourcehandler

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/rbac-utils/rbacscanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

// A binding can name a ServiceAccount in a deleted namespace. The API server
// rejects a PolicyReport there, so the finding belongs in the report of the
// binding, whatever the controls and the filters of the scan collect. It also
// rejects a new PolicyReport in a terminating namespace, whatever the finding is
// about. A finding in a namespace that exists, or that can exist, must stay there.
func TestPolicyReportOfDeletedNamespace(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	match := func(group, resource string) reporthandling.RuleMatchObjects {
		return reporthandling.RuleMatchObjects{APIGroups: []string{group}, APIVersions: []string{"v1"}, Resources: []string{resource}}
	}
	const rbac = "rbac.authorization.k8s.io"
	clusterRoleBindings, roleBindings, namespaces := match(rbac, "ClusterRoleBinding"), match(rbac, "RoleBinding"), match("", "Namespace")
	list := func(token, apiVersion, kind string, names ...string) *unstructured.UnstructuredList {
		out := &unstructured.UnstructuredList{Object: map[string]any{"metadata": map[string]any{"continue": token}}}
		for _, name := range names {
			out.Items = append(out.Items, unstructured.Unstructured{Object: map[string]any{
				"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "labels": map[string]any{"app": "web"}},
			}})
		}
		return out
	}
	forbidden, timeout := errors.New("forbidden"), errors.New("timeout")
	workload := &objectsenvelopes.ScanObject{ApiVersion: "apps/v1", Kind: "Deployment", Metadata: objectsenvelopes.ScanObjectMetadata{Name: "web", Namespace: "team-a"}}

	tests := []struct {
		name     string
		scanInfo cautils.ScanInfo
		match    []reporthandling.RuleMatchObjects
		page1    error // error of the first page of the namespace list
		page2    error // error of the second page
		later    error // error of every list after the first one
		empty    bool  // the namespace list has no items
		moved    bool  // the findings of the deleted and the terminating namespace are in a report that can be created
		requests int   // requests for namespaces without a label selector
		warning  bool
	}{
		{name: "controls do not read namespaces", match: []reporthandling.RuleMatchObjects{clusterRoleBindings}, moved: true, requests: 2},
		{name: "controls read RoleBindings only", match: []reporthandling.RuleMatchObjects{roleBindings}, moved: true, requests: 2},
		{name: "one of two formats", scanInfo: cautils.ScanInfo{Format: "json,PolicyReport"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings}, moved: true, requests: 2},
		{name: "label selector", scanInfo: cautils.ScanInfo{LabelSelector: "app=web"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings, namespaces}, moved: true, requests: 2},
		{name: "kind filter drops the listed namespaces", scanInfo: cautils.ScanInfo{ExcludeKinds: "Namespace"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings, namespaces}, moved: true, requests: 4},
		{name: "kind filter keeps the listed namespaces", scanInfo: cautils.ScanInfo{ExcludeKinds: "Pod"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings, namespaces}, moved: true, requests: 2},
		{name: "the scan lists all namespaces", match: []reporthandling.RuleMatchObjects{clusterRoleBindings, namespaces}, moved: true, requests: 2},
		{name: "forbidden", match: []reporthandling.RuleMatchObjects{clusterRoleBindings}, page1: forbidden, requests: 1, warning: true},
		{name: "incomplete list", match: []reporthandling.RuleMatchObjects{clusterRoleBindings}, page2: timeout, requests: 2, warning: true},
		{name: "empty list", match: []reporthandling.RuleMatchObjects{clusterRoleBindings}, empty: true, requests: 1, warning: true},
		{name: "kind filter drops the listed namespaces and the second list fails", scanInfo: cautils.ScanInfo{ExcludeKinds: "Namespace"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings, namespaces}, later: timeout, requests: 3, warning: true},
		{name: "hide", scanInfo: cautils.ScanInfo{Hide: true}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings}},
		{name: "encrypt", scanInfo: cautils.ScanInfo{EncryptionEnabled: true}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings}},
		{name: "other format", scanInfo: cautils.ScanInfo{Format: "json"}, match: []reporthandling.RuleMatchObjects{clusterRoleBindings}},
		{name: "single workload", scanInfo: cautils.ScanInfo{ScanObject: workload, IsDeletedScanObject: true}, match: []reporthandling.RuleMatchObjects{match("apps", "Deployment"), clusterRoleBindings}},
		{name: "controls do not read bindings", match: []reporthandling.RuleMatchObjects{match("apps", "Deployment")}, moved: true, requests: 2},
	}
	for _, tt := range tests {
		for _, streaming := range []bool{false, true} {
			name := tt.name + ", eager"
			if streaming {
				name = tt.name + ", streaming"
			}
			t.Run(name, func(t *testing.T) {
				requests, bindingsRead := 0, false
				readsNamespaces := slices.ContainsFunc(tt.match, func(m reporthandling.RuleMatchObjects) bool { return m.Resources[0] == "Namespace" })
				handler := newHandlerWithReactor(t, func(action k8stesting.Action) (bool, runtime.Object, error) {
					switch action.GetResource().Resource {
					case "clusterrolebindings", "rolebindings":
						return true, list("", rbac+"/v1", "ClusterRoleBinding", "deployer"), nil
					case "namespaces":
						if !action.(k8stesting.ListAction).GetListRestrictions().Labels.Empty() {
							return true, list("", "v1", "Namespace", "team-a"), nil
						}
						requests++
						if !readsNamespaces {
							assert.True(t, bindingsRead, "a namespace created after the list would look deleted")
						}
						// The fake client does not pass on the continue token, and it
						// ignores an error that comes with a list.
						switch {
						case requests > 2 && tt.later != nil:
							return true, nil, tt.later
						case tt.empty:
							return true, list("", "v1", "Namespace"), nil
						case requests%2 == 1 && tt.page1 != nil:
							return true, nil, tt.page1
						case requests%2 == 1:
							return true, list("next", "v1", "Namespace", "team-a"), nil
						case tt.page2 != nil:
							return true, nil, tt.page2
						}
						last := list("", "v1", "Namespace", "team-b", "stuck")
						last.Items[1].Object["metadata"].(map[string]any)["deletionTimestamp"] = "2026-01-02T03:04:05Z"
						return true, last, nil
					}
					return true, list("", "v1", "Pod", "web"), nil
				})
				// With --submit, the scan lists the bindings a second time.
				handler.rbacObjectsAPI = cautils.NewRBACObjects(rbacscanner.NewRbacScannerFromK8sAPI(handler.k8s, "", "test-cluster"))
				handler.k8s.KubernetesClient.(*fakeclientset.Clientset).PrependReactor("list", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
					bindingsRead = true
					return false, nil, nil
				})
				logPath := filepath.Join(t.TempDir(), "log")
				logFile, err := os.Create(logPath)
				require.NoError(t, err)
				writer, level := logger.L().GetWriter(), logger.L().GetLevel()
				logger.L().SetWriter(logFile)
				require.NoError(t, logger.L().SetLevel("warning"))
				t.Cleanup(func() {
					logger.L().SetWriter(writer)
					_ = logger.L().SetLevel(level)
					_ = logFile.Close()
				})

				ctx, scanInfo := context.Background(), tt.scanInfo
				if scanInfo.Format == "" {
					scanInfo.Format = "policyreport"
				}
				session := cautils.NewOPASessionObj(ctx, nil, nil, &scanInfo, nil)
				session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
				session.Policies = []reporthandling.Framework{*mockFramework("test", []reporthandling.Control{
					mockControl("test", []reporthandling.PolicyRule{mockRule("test", tt.match, "")}),
				})}
				if streaming {
					session.SingleResourceScan, err = getWorkloadFromScanObject(scanInfo.ScanObject)
					require.NoError(t, err)
					queryable, _ := getQueryableResourceMapFromPolicies(session.Policies, session.SingleResourceScan, reporthandling.ScopeCluster, defaultResourceResolver)
					filterQueryableResourcesByKind(queryable, &scanInfo)
					session.ListedGVRs = queryable.ListedGVRs()
					batches := make(chan *cautils.ResourceBatch, 8)
					require.NoError(t, handler.collectAndStreamBatches(ctx, queryable, &EmptySelector{}, session, &scanInfo, cautils.ExternalResources{}, batches, defaultResourceResolver))
					close(batches)
					for batch := range batches {
						maps.Copy(session.AllResources, batch.AllResources)
					}
				} else {
					_, resources, _, _, err := handler.GetResources(ctx, session, &scanInfo)
					require.NoError(t, err)
					session.AllResources = resources
				}
				if !readsNamespaces {
					for _, resource := range session.AllResources {
						assert.NotEqual(t, "Namespace", resource.GetKind(), "the namespaces are no scan targets")
					}
				}
				assert.Equal(t, tt.requests, requests)
				log, err := os.ReadFile(logPath)
				require.NoError(t, err)
				if tt.warning {
					assert.Contains(t, string(log), "could not list all namespaces")
				} else {
					assert.NotContains(t, string(log), "could not list all namespaces")
				}

				// --hide and --encrypt change the names before the report is printed.
				session.SourcePathsAnonymized = scanInfo.Hide || scanInfo.EncryptionEnabled
				want := map[string]string{}
				for _, namespace := range []string{"team-a", "team-b", "stuck", "deleted"} {
					findings := map[string]workloadinterface.IMetadata{
						"ServiceAccount": objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
							"kind": "ServiceAccount", "name": "deployer", "namespace": namespace,
							"relatedObjects": []any{map[string]any{"apiVersion": rbac + "/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "deployer"}}},
						}),
						"Deployment": workloadinterface.NewWorkloadObj(map[string]any{
							"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": namespace},
						}),
					}
					for kind, resource := range findings {
						id := kind + " in " + namespace
						want[id] = namespace
						session.AllResources[id] = resource
						session.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{
							{ControlID: "C-0035", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
						}}
					}
				}
				if tt.moved {
					want["ServiceAccount in deleted"] = ""
					want["ServiceAccount in stuck"] = ""
					want["Deployment in stuck"] = ""
				}
				assert.Equal(t, want, policyReportNamespaces(t, session, scanInfo.LabelSelector != ""))
			})
		}
	}
}

// policyReportNamespaces prints session as PolicyReports. It returns, for the
// kind and namespace of each result, the namespace of its report ("" is the
// ClusterPolicyReport).
func policyReportNamespaces(t *testing.T, session *cautils.OPASessionObj, labelFiltered bool) map[string]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.yaml")
	printer := printerv2.NewPolicyReportPrinter()
	printer.SetLabelFiltered(labelFiltered)
	require.NoError(t, printer.SetWriter(context.Background(), path))
	require.NoError(t, printer.ActionPrint(context.Background(), session, nil))
	require.NoError(t, printer.CloseWriter())
	content, err := os.ReadFile(path)
	require.NoError(t, err)

	places := map[string]string{}
	for _, document := range bytes.Split(content, []byte("\n---\n")) {
		var report struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Results []struct {
				Resources []struct {
					Kind      string `json:"kind"`
					Namespace string `json:"namespace"`
				} `json:"resources"`
			} `json:"results"`
		}
		require.NoError(t, yaml.Unmarshal(document, &report))
		for _, result := range report.Results {
			for _, resource := range result.Resources {
				places[resource.Kind+" in "+resource.Namespace] = report.Metadata.Namespace
			}
		}
	}
	return places
}
