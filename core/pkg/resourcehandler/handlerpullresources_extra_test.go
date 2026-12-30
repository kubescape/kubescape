package resourcehandler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	reportv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/version"
)

type collectResourcesMock struct {
	k8sResources      cautils.K8SResources
	allResources      map[string]workloadinterface.IMetadata
	externalResources cautils.ExternalResources
	excludedRules     map[string]bool
	err               error
	cloudProvider     string
	apiServerInfo     *version.Info
}

func (m collectResourcesMock) GetResources(context.Context, *cautils.OPASessionObj, *cautils.ScanInfo) (cautils.K8SResources, map[string]workloadinterface.IMetadata, cautils.ExternalResources, map[string]bool, error) {
	return m.k8sResources, m.allResources, m.externalResources, m.excludedRules, m.err
}

func (m collectResourcesMock) GetClusterAPIServerInfo(context.Context) *version.Info {
	return m.apiServerInfo
}

func (m collectResourcesMock) GetCloudProvider() string {
	return m.cloudProvider
}

func (m collectResourcesMock) StreamResourcesBatches(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (<-chan *cautils.ResourceBatch, <-chan error, int, error) {
	return nil, nil, 0, errors.New("not implemented in mock")
}

func (m collectResourcesMock) EstimateClusterSize(ctx context.Context, scanInfo *cautils.ScanInfo) (int, error) {
	return 0, nil
}

func (m collectResourcesMock) Preflight(context.Context, *cautils.OPASessionObj, *cautils.ScanInfo) (*PreflightResult, error) {
	return nil, nil
}

func TestCollectResources(t *testing.T) {
	tests := []struct {
		name       string
		handler    collectResourcesMock
		scanInfo   *cautils.ScanInfo
		wantErr    string
		assertions func(t *testing.T, session *cautils.OPASessionObj)
	}{
		{
			name: "assigns returned resource maps",
			handler: collectResourcesMock{
				k8sResources:  cautils.K8SResources{"apps/v1/deployments": []string{"resource-1"}},
				allResources:  map[string]workloadinterface.IMetadata{"resource-1": nil},
				excludedRules: map[string]bool{"rule-1": true},
				apiServerInfo: &version.Info{GitVersion: "v1.30.0"},
			},
			assertions: func(t *testing.T, session *cautils.OPASessionObj) {
				assert.Equal(t, []string{"resource-1"}, session.K8SResources["apps/v1/deployments"])
				assert.Contains(t, session.AllResources, "resource-1")
				assert.True(t, session.ExcludedRules["rule-1"])
				assert.Equal(t, "v1.30.0", session.Report.ClusterAPIServerInfo.GitVersion)
			},
		},
		{
			name: "returns get resources error after assigning maps",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{"v1/pods": []string{"pod-1"}},
				allResources: map[string]workloadinterface.IMetadata{"pod-1": nil},
				err:          errors.New("pull failed"),
			},
			wantErr: "pull failed",
			assertions: func(t *testing.T, session *cautils.OPASessionObj) {
				assert.Equal(t, []string{"pod-1"}, session.K8SResources["v1/pods"])
				assert.Contains(t, session.AllResources, "pod-1")
			},
		},
		{
			name: "returns no resources error for empty results",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{},
				allResources: map[string]workloadinterface.IMetadata{},
			},
			wantErr: "no resources found to scan",
		},
		{
			name: "names the kind filter that emptied the scan",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{},
				allResources: map[string]workloadinterface.IMetadata{},
			},
			scanInfo: &cautils.ScanInfo{IncludeKinds: "Sandbox", ExcludeKinds: "Job"},
			wantErr:  "kind filter (--include-kinds Sandbox --exclude-kinds Job) left nothing to evaluate",
		},
		{
			name: "names the include-namespaces filter that left nothing to scan",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{"apps/v1/deployments": []string{"web"}},
				allResources: map[string]workloadinterface.IMetadata{"web": testObject("apps/v1", "Deployment", "web", "prod")},
			},
			scanInfo: &cautils.ScanInfo{IncludeNamespaces: "prdo"},
			wantErr:  "no resources found to scan: the namespace filter (--include-namespaces prdo) left nothing to evaluate",
		},
		{
			name: "names the exclude-namespaces filter that left nothing to scan",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{"v1/namespaces": []string{"ns"}, "apps/v1/deployments": []string{"web"}},
				allResources: map[string]workloadinterface.IMetadata{
					"ns":  testObject("v1", "Namespace", "prod", ""),
					"web": testObject("apps/v1", "Deployment", "web", "prod"),
				},
			},
			scanInfo: &cautils.ScanInfo{ExcludedNamespaces: "prod"},
			wantErr:  "no resources found to scan: the namespace filter (--exclude-namespaces prod) left nothing to evaluate",
		},
		{
			name: "keeps a scan whose namespace filter matches a resource",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{"apps/v1/deployments": []string{"web", "api"}},
				allResources: map[string]workloadinterface.IMetadata{
					"web": testObject("apps/v1", "Deployment", "web", "prod"),
					"api": testObject("apps/v1", "Deployment", "api", "dev"),
				},
			},
			scanInfo: &cautils.ScanInfo{IncludeNamespaces: "prod"},
		},
		{
			name: "keeps a scan whose cluster-scoped resources the namespace filter cannot exclude",
			handler: collectResourcesMock{
				k8sResources: cautils.K8SResources{"rbac.authorization.k8s.io/v1/clusterroles": []string{"role"}, "apps/v1/deployments": []string{"web"}},
				allResources: map[string]workloadinterface.IMetadata{
					"role": testObject("rbac.authorization.k8s.io/v1", "ClusterRole", "role", ""),
					"web":  testObject("apps/v1", "Deployment", "web", "prod"),
				},
			},
			scanInfo: &cautils.ScanInfo{IncludeNamespaces: "prdo"},
		},
		{
			name: "ignores unknown cloud provider",
			handler: collectResourcesMock{
				k8sResources:  cautils.K8SResources{"v1/configmaps": []string{"cm-1"}},
				allResources:  map[string]workloadinterface.IMetadata{"cm-1": nil},
				cloudProvider: "unknown",
			},
			assertions: func(t *testing.T, session *cautils.OPASessionObj) {
				assert.Empty(t, session.Report.ClusterCloudProvider)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := &cautils.OPASessionObj{
				Metadata: &reportv2.Metadata{},
				Report:   &reportv2.PostureReport{},
			}

			scanInfo := tt.scanInfo
			if scanInfo == nil {
				scanInfo = &cautils.ScanInfo{}
			}

			err := CollectResources(context.Background(), tt.handler, session, scanInfo)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				if strings.Contains(tt.wantErr, "namespace filter") {
					require.ErrorIs(t, err, ErrNamespaceFilterLeftNothing)
				} else {
					require.NotErrorIs(t, err, ErrNamespaceFilterLeftNothing)
				}
				if strings.Contains(tt.wantErr, "kind filter") {
					require.ErrorIs(t, err, ErrKindFilterLeftNothing)
				} else {
					require.NotErrorIs(t, err, ErrKindFilterLeftNothing)
				}
			} else {
				require.NoError(t, err)
			}
			if tt.assertions != nil {
				tt.assertions(t, session)
			}
		})
	}
}

func TestCollectResources_RequestedControlsScope(t *testing.T) {
	eksControl := reporthandling.Control{ControlID: "C-0225", ScanningScope: &reporthandling.ScanningScope{Matches: []reporthandling.ScanningScopeType{reporthandling.ScopeCloudEKS}}}
	handler := collectResourcesMock{
		k8sResources: cautils.K8SResources{"v1/pods": []string{"pod-1"}},
		allResources: map[string]workloadinterface.IMetadata{"pod-1": nil},
	}
	newSession := func(controls ...reporthandling.Control) *cautils.OPASessionObj {
		return &cautils.OPASessionObj{
			Metadata: &reportv2.Metadata{ContextMetadata: reportv2.ContextMetadata{ClusterContextMetadata: &reportv2.ClusterMetadata{}}},
			Report:   &reportv2.PostureReport{},
			Policies: []reporthandling.Framework{{Controls: controls}},
		}
	}

	t.Run("stops before collecting when no requested control applies", func(t *testing.T) {
		session := newSession(eksControl)
		err := CollectResources(context.Background(), handler, session, &cautils.ScanInfo{})
		require.ErrorContains(t, err, "none of the requested controls apply")
		require.ErrorContains(t, err, "C-0225 (EKS)")
		assert.Empty(t, session.AllResources)
	})

	t.Run("collects when one requested control applies", func(t *testing.T) {
		session := newSession(eksControl, reporthandling.Control{ControlID: "C-0016"})
		require.NoError(t, CollectResources(context.Background(), handler, session, &cautils.ScanInfo{}))
		assert.Contains(t, session.AllResources, "pod-1")
	})

	t.Run("uses the detected cloud provider", func(t *testing.T) {
		eksHandler := handler
		eksHandler.cloudProvider = "eks"
		session := newSession(eksControl)
		session.Metadata.ContextMetadata.ClusterContextMetadata.ContextName = "arn:aws:eks:us-east-1:123456789012:cluster/production"
		require.NoError(t, CollectResources(context.Background(), eksHandler, session, &cautils.ScanInfo{}))
	})
}

func testObject(apiVersion, kind, name, namespace string) workloadinterface.IMetadata {
	metadata := map[string]any{"name": name}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	return workloadinterface.NewWorkloadObj(map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata})
}

// A file scan applies the namespace filters only while evaluating, so a filter
// that matches no manifest must be rejected here, as on the eager path, instead
// of reporting every control as passed.
func TestFileResourceHandlerStreamRejectsNamespaceFilterThatLeavesNothing(t *testing.T) {
	manifestPath := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  containers:\n  - name: web\n    image: nginx:1.27\n"), 0o600))

	for _, tc := range []struct {
		name, include string
		wantErr       bool
	}{
		{name: "no namespace matches", include: "prdo", wantErr: true},
		{name: "namespace matches", include: "prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{manifestPath}, IncludeNamespaces: tc.include}
			framework := *mockFramework("test-framework", []reporthandling.Control{
				mockControl("test-control", []reporthandling.PolicyRule{
					mockRule("test-rule", []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}}}, ""),
				}),
			})
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
			batchChan, errChan, _, err := NewFileResourceHandler().StreamResourcesBatches(context.Background(), session, scanInfo)
			batches, streamErrs := drainFileResourceStream(batchChan, errChan, err)
			if tc.wantErr {
				require.ErrorContains(t, err, "the namespace filter (--include-namespaces prdo) left nothing to evaluate")
				require.ErrorIs(t, err, ErrNamespaceFilterLeftNothing)
				assert.Empty(t, batches)
				return
			}
			require.Empty(t, streamErrs)
			require.Len(t, batches, 1)
			assert.Len(t, batches[0].AllResources, 1)
		})
	}
}

// A streamed file scan must reject an input that leaves nothing to scan, as the
// eager path does, instead of reporting every control as passed.
func TestFileResourceHandlerStreamRejectsEmptyScan(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  containers:\n  - name: web\n    image: nginx:1.27\n"
	const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: config\n  namespace: prod\n"

	for _, tc := range []struct {
		name, manifest string
		include        string
		exclude        string
		wantErr        string
	}{
		{name: "no included kind matches", manifest: pod, include: "Service", wantErr: "no resources found to scan: the kind filter (--include-kinds Service) left nothing to evaluate"},
		{name: "every kind is excluded", manifest: pod, exclude: "Pod", wantErr: "no resources found to scan: the kind filter (--exclude-kinds Pod) left nothing to evaluate"},
		{name: "no resource a control reads", manifest: configMap, wantErr: "no resources found to scan"},
		{name: "included kind matches", manifest: pod, include: "Pod"},
		{name: "no filter", manifest: pod},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifestPath := filepath.Join(t.TempDir(), "manifest.yaml")
			require.NoError(t, os.WriteFile(manifestPath, []byte(tc.manifest), 0o600))
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{manifestPath}, IncludeKinds: tc.include, ExcludeKinds: tc.exclude}
			newSession := func() *cautils.OPASessionObj {
				framework := *mockFramework("test-framework", []reporthandling.Control{
					mockControl("test-control", []reporthandling.PolicyRule{
						mockRule("test-rule", []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}}}, ""),
					}),
				})
				return cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
			}

			eagerErr := CollectResources(context.Background(), NewFileResourceHandler(), newSession(), scanInfo)
			batchChan, errChan, _, err := NewFileResourceHandler().StreamResourcesBatches(context.Background(), newSession(), scanInfo)
			batches, streamErrs := drainFileResourceStream(batchChan, errChan, err)

			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				require.EqualError(t, eagerErr, tc.wantErr, "both paths reject the same input")
				assert.Equal(t, tc.include+tc.exclude != "", errors.Is(err, ErrKindFilterLeftNothing))
				assert.Equal(t, tc.include+tc.exclude == "", errors.Is(err, ErrNoScanTargets))
				assert.Empty(t, batches)
				return
			}
			require.NoError(t, eagerErr)
			require.Empty(t, streamErrs)
			require.Len(t, batches, 1)
			assert.Len(t, batches[0].AllResources, 1)
		})
	}
}
