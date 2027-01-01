package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clusterResource builds a resource the way a live-cluster scan records one: a
// plain Kubernetes object, with none of the localworkload path wrapping a file
// scan adds.
func clusterResource(kind, name string) *reporthandling.Resource {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":            name,
			"namespace":       "default",
			"resourceVersion": "4242",
		},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":            name,
							"image":           "nginx:latest",
							"securityContext": map[string]any{"privileged": true},
						},
					},
				},
			},
		},
		"status": map[string]any{"replicas": int64(1)},
	}
	return &reporthandling.Resource{
		ResourceID: "/apps/v1/default/" + kind + "/" + name,
		Object:     obj,
	}
}

// regoVectorResource is a rule finding spanning several related objects, as the
// RBAC and cloud controls produce. It is not one addressable manifest.
func regoVectorResource(t *testing.T) *reporthandling.Resource {
	t.Helper()
	// IsTypeRegoResponseVector keys off top-level "kind", "name" and
	// "relatedObjects" — note name at the root, not under metadata.
	obj := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"name":       "binding",
		objectsenvelopes.RelatedObjectsKey: []any{
			map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "sa"}},
		},
	}
	require.True(t, objectsenvelopes.IsTypeRegoResponseVector(obj),
		"fixture must actually be a rego response vector, or the test proves nothing")
	return &reporthandling.Resource{ResourceID: "regovector-1", Object: obj}
}

func newClusterHandler(results []resourcesresults.Result, resources []reporthandling.Resource) *FixHandler {
	return &FixHandler{
		fixInfo: &metav1.FixInfo{},
		reportObj: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{
					ScanningTarget:   reporthandlingv2.Cluster,
					KubescapeVersion: "v4.0.24",
				},
				// Required, not decoration: Cluster is the zero enum value, so
				// the context is what distinguishes a real cluster scan from a
				// report that lost its scanningTarget.
				ContextMetadata: reporthandlingv2.ContextMetadata{
					ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{ContextName: "kind-kind"},
				},
			},
			Results:   results,
			Resources: resources,
		},
	}
}

// --- report acceptance ----------------------------------------------------

// TestNewFixHandler_AcceptsClusterReport covers the whole load path, not just
// isSupportedScanningTarget: a cluster report has no local root, so the
// getLocalPath/os.Stat step had to be skipped too or loading would still fail.
func TestNewFixHandler_AcceptsClusterReport(t *testing.T) {
	report := reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Cluster,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{ContextName: "kind-kind"},
			},
		},
		Resources: []reporthandling.Resource{*clusterResource("Deployment", "nginx")},
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "cluster.json")
	require.NoError(t, os.WriteFile(path, raw, 0600))

	handler, err := NewFixHandler(&metav1.FixInfo{ReportFile: path})
	require.NoError(t, err, "a cluster report must load")
	require.NotNil(t, handler)
	assert.True(t, handler.isClusterReport())
}

func TestIsSupportedScanningTarget(t *testing.T) {
	targetReport := func(target reporthandlingv2.ScanningTarget, clusterCtx bool) *reporthandlingv2.PostureReport {
		report := &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: target},
			},
		}
		if clusterCtx {
			report.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{ContextName: "dev"}
		}
		return report
	}

	t.Run("file-based targets are supported", func(t *testing.T) {
		for _, target := range []reporthandlingv2.ScanningTarget{
			reporthandlingv2.File,
			reporthandlingv2.Directory,
			reporthandlingv2.GitLocal,
		} {
			assert.NoErrorf(t, isSupportedScanningTarget(targetReport(target, false)),
				"target %d should be supported", target)
		}
	})

	t.Run("a cluster scan with its context is supported", func(t *testing.T) {
		assert.NoError(t, isSupportedScanningTarget(targetReport(reporthandlingv2.Cluster, true)))
	})

	t.Run("a bare zero target is not a cluster scan", func(t *testing.T) {
		// Cluster is the zero enum value, so this is indistinguishable from a
		// report that lost its scanningTarget. Accepting it would turn every
		// malformed report into an empty cluster scan.
		assert.Error(t, isSupportedScanningTarget(targetReport(reporthandlingv2.Cluster, false)))
	})

	t.Run("a remote repo scan is not supported", func(t *testing.T) {
		// Neither files nor live objects to work from.
		assert.Error(t, isSupportedScanningTarget(targetReport(reporthandlingv2.Repo, false)))
	})
}

// --- source resolution ----------------------------------------------------

func TestResolveResourceSource_Cluster(t *testing.T) {
	h := newClusterHandler(nil, nil)

	t.Run("a live workload is patched in memory", func(t *testing.T) {
		src := h.resolveResourceSource(context.Background(), clusterResource("Deployment", "nginx"))
		assert.True(t, src.inMemory)
		assert.Empty(t, src.skipReason)
		assert.Empty(t, src.filePath, "a cluster resource has no file to write")
		assert.Zero(t, src.documentIndex, "a rendered resource is always a single document")
	})

	t.Run("a rego response vector is skipped", func(t *testing.T) {
		src := h.resolveResourceSource(context.Background(), regoVectorResource(t))
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "not a single patchable workload")
	})

	t.Run("an owned workload is skipped", func(t *testing.T) {
		// A static control-plane pod: owned by the Node, rendered by the kubelet
		// from a file on that node. The API server rejects nearly every spec
		// change to an existing Pod, so an emitted manifest could not be applied
		// — verified against a real kind cluster, where kubectl refused it with
		// "pod updates may not change fields other than spec.containers[*].image".
		res := clusterResource("Pod", "etcd-kind-control-plane")
		res.Object.(map[string]any)["metadata"].(map[string]any)["ownerReferences"] = []any{
			map[string]any{"apiVersion": "v1", "kind": "Node", "name": "kind-control-plane", "controller": true},
		}

		src := h.resolveResourceSource(context.Background(), res)
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "fix its owner instead")
	})

	t.Run("a workload with container env is skipped", func(t *testing.T) {
		// The scan replaces every env value with "XXXXXX" and drops valueFrom,
		// so a rendered manifest would overwrite the user's real configuration.
		// Observed on a real cluster: local-path-provisioner's CONFIG_MOUNT_PATH
		// ("/etc/config/") and POD_NAMESPACE (a fieldRef) both came back as
		// "XXXXXX", and the resulting manifest applied *cleanly* — silently
		// destroying both.
		res := clusterResource("Deployment", "local-path-provisioner")
		containers := res.Object.(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
		containers[0].(map[string]any)["env"] = []any{
			map[string]any{"name": "CONFIG_MOUNT_PATH", "value": "XXXXXX"},
		}

		src := h.resolveResourceSource(context.Background(), res)
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "redact container environment variables")
	})

	t.Run("a workload whose only configuration was envFrom is skipped", func(t *testing.T) {
		// The scan removes envFrom and, with no env on the container, nothing
		// else shows it was there. It leaves one entry with only the
		// placeholder prefix, so the fix is declined instead of a manifest that
		// drops the live envFrom when applied over a client-side apply.
		res := clusterResource("Deployment", "envfrom-only")
		containers := res.Object.(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
		containers[0].(map[string]any)["envFrom"] = []any{
			map[string]any{"prefix": "XXXXXX"},
		}

		src := h.resolveResourceSource(context.Background(), res)
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "redact container environment variables")
	})

	t.Run("a Secret is skipped", func(t *testing.T) {
		res := &reporthandling.Resource{
			ResourceID: "/v1/default/Secret/creds",
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "creds", "namespace": "default"},
				"data":       map[string]any{"password": "XXXXXX"},
			},
		}
		src := h.resolveResourceSource(context.Background(), res)
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "redact this resource's data")
	})

	t.Run("a workload with a redacted value outside env is skipped", func(t *testing.T) {
		// The scan also masks secret-looking args, annotations, probe headers
		// and URL passwords, often as part of a longer string. Observed on a
		// kind cluster: after `fix | kubectl apply`, the real value of a
		// Deployment's --db-password flag was replaced with XXXXXX and the
		// app crash-looped with "login failed".
		tests := []struct {
			name   string
			redact func(obj map[string]any)
		}{
			{
				name: "secret flag in args",
				redact: func(obj map[string]any) {
					containers := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
					containers[0].(map[string]any)["args"] = []any{"--db-password=XXXXXX"}
				},
			},
			{
				name: "secret annotation on the pod template",
				redact: func(obj map[string]any) {
					template := obj["spec"].(map[string]any)["template"].(map[string]any)
					template["metadata"] = map[string]any{
						"annotations": map[string]any{"vault.hashicorp.com/agent-inject-secret-db": "XXXXXX"},
					}
				},
			},
			{
				name: "password in the middle of a URL arg",
				redact: func(obj map[string]any) {
					containers := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
					containers[0].(map[string]any)["args"] = []any{"postgres://web:XXXXXX@db:5432/web"}
				},
			},
			{
				name: "secret probe header",
				redact: func(obj map[string]any) {
					containers := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
					containers[0].(map[string]any)["readinessProbe"] = map[string]any{
						"httpGet": map[string]any{
							"path": "/",
							"port": int64(80),
							"httpHeaders": []any{
								map[string]any{"name": "Authorization", "value": "XXXXXX"},
							},
						},
					}
				},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				res := clusterResource("Deployment", "app")
				tt.redact(res.Object.(map[string]any))

				src := h.resolveResourceSource(context.Background(), res)
				assert.False(t, src.inMemory)
				assert.Contains(t, src.skipReason, "scanner-redacted values")
			})
		}
	})

	t.Run("a workload without env is still patchable", func(t *testing.T) {
		// The counterpart: nothing in this resource is redacted, so its
		// recorded copy is faithful and safe to render.
		src := h.resolveResourceSource(context.Background(), clusterResource("Deployment", "nginx"))
		assert.True(t, src.inMemory)
		assert.Empty(t, src.skipReason)
	})

	t.Run("an incomplete object is skipped", func(t *testing.T) {
		res := &reporthandling.Resource{
			ResourceID: "broken",
			Object:     map[string]any{"metadata": map[string]any{"name": "x"}},
		}
		src := h.resolveResourceSource(context.Background(), res)
		assert.False(t, src.inMemory)
		assert.Contains(t, src.skipReason, "not a complete Kubernetes object")
	})
}

// --- preparation and rendering --------------------------------------------

func clusterResultFor(res *reporthandling.Resource, controls ...resourcesresults.ResourceAssociatedControl) resourcesresults.Result {
	return resourcesresults.Result{
		ResourceID:         res.GetID(),
		RawResource:        res,
		AssociatedControls: controls,
	}
}

func TestPrepareResourcesToFix_ClusterMarksInMemory(t *testing.T) {
	res := clusterResource("Deployment", "nginx")
	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0057", "Privileged container",
			failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
		)),
	}
	h := newClusterHandler(results, []reporthandling.Resource{*res})

	toFix := h.PrepareResourcesToFix(context.Background())
	require.Len(t, toFix, 1)
	assert.True(t, toFix[0].inMemory)
	assert.Empty(t, toFix[0].FilePath)
	assert.NotEmpty(t, toFix[0].YamlExpressions)
}

func TestRenderFixes_ProducesPatchedManifest(t *testing.T) {
	res := clusterResource("Deployment", "nginx")
	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0057", "Privileged container",
			failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
		)),
	}
	h := newClusterHandler(results, []reporthandling.Resource{*res})

	toFix := h.PrepareResourcesToFix(context.Background())
	rendered, errs := h.RenderFixes(context.Background(), toFix)

	assert.Empty(t, errs)
	require.Len(t, rendered, 1)
	assert.Contains(t, rendered[0].Manifest, "privileged: false")
	assert.NotContains(t, rendered[0].Manifest, "privileged: true")
	assert.NotContains(t, rendered[0].Manifest, "resourceVersion", "server-managed fields must not survive")
	assert.NotContains(t, rendered[0].Manifest, "status:")
	require.NotNil(t, rendered[0].Resource)
	assert.Equal(t, res.GetID(), rendered[0].Resource.GetID())
}

func TestRenderFixes_SkipsFileBackedResources(t *testing.T) {
	// RenderFixes and ApplyChanges must partition the same slice, so neither
	// acts twice on one resource.
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, err := filepath.Rel(dir, manifest)
	require.NoError(t, err)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0057", "Privileged container",
			failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
		)),
	}
	h := newHandlerForResources(dir, results, []reporthandling.Resource{*res}, false)

	toFix := h.PrepareResourcesToFix(context.Background())
	require.NotEmpty(t, toFix)

	rendered, errs := h.RenderFixes(context.Background(), toFix)
	assert.Empty(t, errs)
	assert.Empty(t, rendered, "a file-backed resource belongs to ApplyChanges, not RenderFixes")
}

// TestApplyChanges_SkipsInMemoryResources is the counterpart guard: an empty
// FilePath must never reach the writer, or every cluster resource would be
// grouped under one nonexistent file.
func TestApplyChanges_SkipsInMemoryResources(t *testing.T) {
	res := clusterResource("Deployment", "nginx")
	h := newClusterHandler(nil, []reporthandling.Resource{*res})

	toFix := []ResourceFixInfo{{
		Resource:        res,
		inMemory:        true,
		YamlExpressions: map[string]armotypes.FixPath{"select(di==0).spec.a |= true": {}},
	}}

	updated, errs := h.ApplyChanges(context.Background(), toFix)
	assert.Zero(t, updated, "nothing on disk should have been touched")
	assert.Empty(t, errs)
}

// TestPrepareResourcesToFix_ClusterUnfixedLocation pins the location shown for
// a cluster resource that has no automatic fix. Left empty it renders as
// "<unknown>", which reads as the fixer having lost the resource rather than
// the resource simply having no file.
func TestPrepareResourcesToFix_ClusterUnfixedLocation(t *testing.T) {
	res := clusterResource("Deployment", "nginx")
	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0041", "HostNetwork access", failedRuleNoFix())),
	}
	h := newClusterHandler(results, []reporthandling.Resource{*res})

	h.PrepareResourcesToFix(context.Background())

	unfixed := h.UnfixedControls()
	require.NotEmpty(t, unfixed)
	assert.Equal(t, clusterResourceLocation, unfixed[0].FilePath)
}

// TestPrepareResourcesToFix_SkippedClusterLocation covers the other branch, and
// it is the one that matters most: skips are the common cluster case (Secrets,
// ConfigMaps, owned pods, env-bearing workloads), so an empty location here
// would make most of this command's output read as if the fixer lost track of
// the resources.
func TestPrepareResourcesToFix_SkippedClusterLocation(t *testing.T) {
	res := clusterResource("Deployment", "local-path-provisioner")
	containers := res.Object.(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
	containers[0].(map[string]any)["env"] = []any{
		map[string]any{"name": "CONFIG_MOUNT_PATH", "value": "XXXXXX"},
	}

	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0057", "Privileged container",
			failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
		)),
	}
	h := newClusterHandler(results, []reporthandling.Resource{*res})

	toFix := h.PrepareResourcesToFix(context.Background())
	assert.Empty(t, toFix, "an env-bearing workload must be declined")

	unfixed := h.UnfixedControls()
	require.NotEmpty(t, unfixed)
	assert.Equal(t, clusterResourceLocation, unfixed[0].FilePath,
		"a skipped cluster resource must not render as <unknown>")
	assert.Contains(t, unfixed[0].Reason, "redact container environment variables")
}

// --- regression guard -----------------------------------------------------

// TestPrepareResourcesToFix_FileScanUnchanged pins that the cluster branch did
// not alter the file path this package already supported.
func TestPrepareResourcesToFix_FileScanUnchanged(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, err := filepath.Rel(dir, manifest)
	require.NoError(t, err)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		clusterResultFor(res, failedControl("C-0057", "Privileged container",
			failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
		)),
	}
	h := newHandlerForResources(dir, results, []reporthandling.Resource{*res}, false)

	toFix := h.PrepareResourcesToFix(context.Background())
	require.Len(t, toFix, 1)
	assert.False(t, toFix[0].inMemory)
	assert.Equal(t, manifest, toFix[0].FilePath, "the resolved manifest path must be unchanged")
}

func TestResolveClusterResourceSource_LegacyEnvFromReport(t *testing.T) {
	// An envFrom-only workload as an old scan recorded it: no envFrom, no marker.
	for _, version := range []string{"", "unknown", "v4.0.9", "v4.0.23"} {
		t.Run(version, func(t *testing.T) {
			handler := newClusterHandler(nil, nil)
			handler.reportObj.Metadata.ScanMetadata.KubescapeVersion = version

			src := handler.resolveClusterResourceSource(clusterResource("Deployment", "envfrom-only"))

			assert.False(t, src.inMemory)
			assert.Equal(t, envFromUnknown, src.skipReason)
		})
	}
}

func TestResolveClusterResourceSource_MarkedReport(t *testing.T) {
	for _, version := range []string{"v4.0.24", "v4.0.24-rc.1", "v4.1.0"} {
		t.Run(version, func(t *testing.T) {
			handler := newClusterHandler(nil, nil)
			handler.reportObj.Metadata.ScanMetadata.KubescapeVersion = version

			src := handler.resolveClusterResourceSource(clusterResource("Deployment", "app"))

			assert.True(t, src.inMemory, src.skipReason)
		})
	}
}

func TestEnvFromMayBeMissing_NoContainers(t *testing.T) {
	assert.False(t, envFromMayBeMissing(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": "r"},
	}, ""))
}

// A PodTemplate keeps its containers at template.spec, not spec.template.spec.
func TestPodTemplateContainersAreRead(t *testing.T) {
	template := func(container map[string]any) map[string]any {
		return map[string]any{
			"apiVersion": "v1",
			"kind":       "PodTemplate",
			"metadata":   map[string]any{"name": "t", "namespace": "default"},
			"template":   map[string]any{"spec": map[string]any{"containers": []any{container}}},
		}
	}

	assert.True(t, envFromMayBeMissing(template(map[string]any{"name": "c"}), "v4.0.23"))
	assert.NotEmpty(t, redactedContentReason(template(map[string]any{
		"name": "c",
		"env":  []any{map[string]any{"name": "A", "value": "b"}},
	})))
}
