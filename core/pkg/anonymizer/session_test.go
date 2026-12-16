package anonymizer

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingTransformer struct{}

func (f *failingTransformer) Transform(prefix string, value string) (string, error) {
	return "", errors.New("transform failed")
}

type metadataOnly struct{}

func (m *metadataOnly) SetNamespace(string)        {}
func (m *metadataOnly) SetName(string)             {}
func (m *metadataOnly) SetKind(string)             {}
func (m *metadataOnly) SetWorkload(map[string]any) {}
func (m *metadataOnly) SetObject(map[string]any)   {}
func (m *metadataOnly) SetApiVersion(string)       {}

func (m *metadataOnly) GetNamespace() string        { return "" }
func (m *metadataOnly) GetName() string             { return "" }
func (m *metadataOnly) GetKind() string             { return "" }
func (m *metadataOnly) GetApiVersion() string       { return "" }
func (m *metadataOnly) GetWorkload() map[string]any { return nil }
func (m *metadataOnly) GetObject() map[string]any   { return nil }
func (m *metadataOnly) GetID() string               { return "metadata-only" }

func (m *metadataOnly) GetObjectType() workloadinterface.ObjectType {
	return workloadinterface.ObjectType("metadataOnly")
}

func TestResolveMappedID(t *testing.T) {
	tests := []struct {
		name      string
		idMapping map[string]string
		original  string
		validate  func(t *testing.T, result string)
	}{
		{
			name:      "known id should return mapped value",
			idMapping: map[string]string{"old-id": "new-id"},
			original:  "old-id",
			validate: func(t *testing.T, result string) {
				assert.Equal(t, "new-id", result)
			},
		},
		{
			name:      "unknown id should fall back to generated mapping",
			idMapping: map[string]string{},
			original:  "unknown-id",
			validate: func(t *testing.T, result string) {
				assert.NotEqual(t, "unknown-id", result)
				assert.Contains(t, result, "ref-")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := resolveMappedID(NewMappingTransformer(), test.idMapping, test.original, "ref")
			require.NoError(t, err)
			test.validate(t, result)
		})
	}
}

func TestResolveMappedIDEncryptionFallbackIsReversible(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	original := "apps/v1/production/Deployment/payments-api"
	idMapping := map[string]string{}
	transformed, err := resolveMappedID(
		NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)),
		idMapping,
		original,
		"ref",
	)
	require.NoError(t, err)
	assert.Contains(t, transformed, "ENC[AES256_GCM,")
	assert.NotContains(t, transformed, "ref-")

	restored, err := reportcrypto.DecryptString(transformed, dek)
	require.NoError(t, err)
	assert.Equal(t, original, restored)

	repeated, err := resolveMappedID(NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)), idMapping, original, "ref")
	require.NoError(t, err)
	assert.Equal(t, transformed, repeated)
}

func TestResolveMappedIDReturnsFallbackTransformationError(t *testing.T) {
	_, err := resolveMappedID(&failingTransformer{}, map[string]string{}, "unknown-id", "ref")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "transform failed")
}

func TestTransformSession_NilSession(t *testing.T) {
	require.NoError(
		t,
		transformSession(nil, NewMapping(), NewMappingTransformer()),
	)
}

func TestTransformSession_NamesAndNamespacesReplaced(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "my-secret-pod",
			"namespace": "my-secret-ns",
		},
	})

	oldID := pod.GetID()

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{oldID: pod},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	for _, resource := range session.AllResources {
		assert.NotEqual(t, "my-secret-pod", resource.GetName())
		assert.NotEqual(t, "my-secret-ns", resource.GetNamespace())
		assert.Contains(t, resource.GetName(), "res-")
		assert.Contains(t, resource.GetNamespace(), "ns-")
	}
}

// TestTransformSession_NamespaceSummariesRedacted covers a gap that would
// otherwise leak the real namespace name: --hide/--encrypt transform a
// resource's own namespace field, but NamespaceSummaries is a separate report
// section that must be redacted independently, and it must get the exact
// same pseudonym as the resource it summarizes so the two stay joinable. The
// cluster-scoped bucket is not a real namespace and must survive untouched.
func TestTransformSession_NamespaceSummariesRedacted(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "my-secret-pod",
			"namespace": "my-secret-ns",
		},
	})
	oldID := pod.GetID()

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{oldID: pod},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
		NamespaceSummaries: cautils.NamespaceSummaries{
			{Namespace: "my-secret-ns", ComplianceScore: 80},
			{Namespace: cautils.ClusterScopedNamespace, ComplianceScore: 95},
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	var transformedNs, clusterScoped string
	for _, s := range session.NamespaceSummaries {
		switch s.ComplianceScore {
		case 80:
			transformedNs = s.Namespace
		case 95:
			clusterScoped = s.Namespace
		}
	}

	assert.NotEqual(t, "my-secret-ns", transformedNs)
	assert.Contains(t, transformedNs, "ns-")

	var resourceNs string
	for _, resource := range session.AllResources {
		resourceNs = resource.GetNamespace()
	}
	assert.Equal(t, resourceNs, transformedNs, "the namespace summary must carry the same pseudonym as the resource")

	assert.Equal(t, cautils.ClusterScopedNamespace, clusterScoped, "the cluster-scoped marker must not be pseudonymized")
}

// TestTransformSession_TerraformLocationsRekeyed covers the map printers use
// to resolve a Terraform failing block. It is keyed by resource ID, so
// anonymizing the resources without re-keying it makes every line/column
// lookup miss - SARIF related locations read this map directly instead of
// opening a manifest, so the location data would be lost even though it
// carries no identity that --hide/--encrypt need to remove.
func TestTransformSession_TerraformLocationsRekeyed(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "my-secret-pod",
			"namespace": "my-secret-ns",
		},
	})
	oldID := pod.GetID()
	location := cautils.SourceLocation{Line: 12, Column: 3}

	session := &cautils.OPASessionObj{
		AllResources:             map[string]workloadinterface.IMetadata{oldID: pod},
		ResourcesResult:          make(map[string]resourcesresults.Result),
		ResourceSource:           make(map[string]reporthandling.Source),
		ResourcesPrioritized:     make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks:     make(map[string][]v1alpha1.IAttackTrack),
		TerraformSourceLocations: map[string]cautils.SourceLocation{oldID: location},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	catalog := session.GetCatalog()
	require.NotNil(t, catalog)

	var newID string
	catalog.ForEach(func(id string, _ workloadinterface.IMetadata) bool {
		newID = id
		return false
	})
	require.NotEmpty(t, newID)
	assert.NotEqual(t, oldID, newID)

	require.Len(t, session.TerraformSourceLocations, 1)

	transformed, ok := session.TerraformSourceLocations[newID]
	require.True(t, ok, "terraform location must follow the anonymized resource ID")
	assert.Equal(t, location.Line, transformed.Line)
	assert.Equal(t, location.Column, transformed.Column)
	assert.NotContains(t, session.TerraformSourceLocations, oldID)
}

// TestTransformSession_PaddedNamespaceMatchesNamespaceSummary tests that a resource
// with padded namespace (" prod ") gets the same pseudonym as the trimmed namespace
// summary ("prod"), preserving the join contract.
func TestTransformSession_PaddedNamespaceMatchesNamespaceSummary(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "padded-pod",
			"namespace": " prod ",
		},
	})
	oldID := pod.GetID()

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{oldID: pod},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
		NamespaceSummaries: cautils.NamespaceSummaries{
			{Namespace: "prod", ComplianceScore: 80},
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	require.Len(t, session.NamespaceSummaries, 1)
	summaryNs := session.NamespaceSummaries[0].Namespace

	var resourceNs string
	for _, resource := range session.AllResources {
		resourceNs = resource.GetNamespace()
	}

	assert.Equal(t, summaryNs, resourceNs, "padded resource namespace must produce the same pseudonym as the trimmed summary namespace")
	assert.Contains(t, summaryNs, "ns-")
}

// TestTransformSession_CollidingNamesKeepDistinctResources covers what a
// pseudonym collision costs at session level, which is more than a confusing
// report: transformSession rebuilds AllResources and ResourcesResult keyed by
// the *transformed* ID, so two resources whose names hash to the same
// pseudonym overwrite each other and one disappears from the output
// entirely - a scanned, failing workload that the report never mentions.
//
// collidingNameA and collidingNameB (mapping_test.go) collide in the first 32
// bits of their SHA-256 digests, so this test fails whenever the pseudonym
// suffix is truncated that short.
func TestTransformSession_CollidingNamesKeepDistinctResources(t *testing.T) {
	newPod := func(name string) workloadinterface.IMetadata {
		return workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "default",
			},
		})
	}

	podA := newPod(collidingNameA)
	podB := newPod(collidingNameB)

	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{
			podA.GetID(): podA,
			podB.GetID(): podB,
		},
		ResourcesResult: map[string]resourcesresults.Result{
			podA.GetID(): {ResourceID: podA.GetID()},
			podB.GetID(): {ResourceID: podB.GetID()},
		},
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	assert.Len(t, session.AllResources, 2,
		"both pods were scanned, so both must still be present after anonymization")
	assert.Len(t, session.ResourcesResult, 2,
		"each pod must keep its own result entry after anonymization")

	names := make(map[string]struct{}, len(session.AllResources))
	for _, resource := range session.AllResources {
		assert.NotContains(t, resource.GetName(), "payments-api",
			"the real name must not survive anonymization")
		names[resource.GetName()] = struct{}{}
	}
	assert.Len(t, names, 2, "the two pods must carry distinct pseudonyms")
}

func TestTransformSession_IDConsistencyAcrossMaps(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "my-pod",
			"namespace": "default",
		},
	})

	oldID := pod.GetID()

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Append(apis.StatusFailed, oldID)

	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{
			oldID: pod,
		},
		ResourcesResult: map[string]resourcesresults.Result{
			oldID: {
				ResourceID: oldID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0001",
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name: "rule-1",
								Paths: []armotypes.PosturePaths{
									{ResourceID: oldID},
								},
								RelatedResourcesIDs: []string{oldID},
							},
						},
					},
				},
			},
		},
		ResourceSource: map[string]reporthandling.Source{
			oldID: {
				Path:             "/home/devjijo/work/acme-platform/manifests/payments/api-deployment.yaml",
				RelativePath:     "clusters/production/payments/api/deployment.yaml",
				HelmPath:         "charts/platform-security",
				FileType:         "Helm Chart",
				HelmChartName:    "payments-service",
				HelmTemplateFile: "templates/api-deployment.yaml",
				HelmValuesPaths: []string{
					"database.connection.url",
					"redis.auth.password",
					"serviceAccount.name",
				},
				HelmTemplateLine:       87,
				KustomizeDirectoryName: "production-overlays",
				LastCommit: reporthandling.LastCommit{
					Hash:           "9f8c7a6b5d4e3f21",
					CommitterName:  "Platform Engineer",
					CommitterEmail: "platform.engineer@example.com",
					Message:        "update deployment configuration",
				},
			},
		},
		ResourcesPrioritized: map[string]prioritization.PrioritizedResource{
			oldID: {ResourceID: oldID},
		},
		ResourceAttackTracks: map[string][]v1alpha1.IAttackTrack{
			oldID: {&v1alpha1.AttackTrack{}},
		},
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{
					"C-0001": {
						ResourceIDs: resourceIDs,
					},
				},
			},
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	var newID string
	for id := range session.AllResources {
		newID = id
	}

	assert.NotEmpty(t, newID)
	assert.NotEqual(t, oldID, newID)

	result, ok := session.ResourcesResult[newID]
	assert.True(t, ok)
	assert.Equal(t, newID, result.ResourceID)

	assert.Equal(
		t,
		newID,
		result.AssociatedControls[0].ResourceAssociatedRules[0].Paths[0].ResourceID,
	)

	assert.Equal(
		t,
		newID,
		result.AssociatedControls[0].ResourceAssociatedRules[0].RelatedResourcesIDs[0],
	)

	source, ok := session.ResourceSource[newID]
	assert.True(t, ok)

	assert.NotEqual(
		t,
		"/home/devjijo/work/acme-platform/manifests/payments/api-deployment.yaml",
		source.Path,
	)

	assert.NotEqual(
		t,
		"clusters/production/payments/api/deployment.yaml",
		source.RelativePath,
	)

	assert.NotEqual(
		t,
		"charts/platform-security",
		source.HelmPath,
	)

	assert.NotEqual(
		t,
		"payments-service",
		source.HelmChartName,
	)

	assert.NotEqual(
		t,
		"templates/api-deployment.yaml",
		source.HelmTemplateFile,
	)

	assert.NotEqual(
		t,
		"production-overlays",
		source.KustomizeDirectoryName,
	)

	assert.NotEqual(
		t,
		"database.connection.url",
		source.HelmValuesPaths[0],
	)

	assert.NotEqual(
		t,
		"redis.auth.password",
		source.HelmValuesPaths[1],
	)

	assert.NotEqual(
		t,
		"serviceAccount.name",
		source.HelmValuesPaths[2],
	)

	assert.NotEqual(
		t,
		"9f8c7a6b5d4e3f21",
		source.LastCommit.Hash,
	)

	assert.NotEqual(
		t,
		"Platform Engineer",
		source.LastCommit.CommitterName,
	)

	assert.NotEqual(
		t,
		"platform.engineer@example.com",
		source.LastCommit.CommitterEmail,
	)

	assert.NotEqual(
		t,
		"update deployment configuration",
		source.LastCommit.Message,
	)

	assert.Equal(t, "Helm Chart", source.FileType)
	assert.Equal(t, 87, source.HelmTemplateLine)

	prioritized, ok := session.ResourcesPrioritized[newID]
	assert.True(t, ok)
	assert.Equal(t, newID, prioritized.ResourceID)

	controlFound := false
	for controlID, control := range session.Report.SummaryDetails.Controls {
		assert.NotEqual(t, "C-0001", controlID)
		assert.NotEqual(t, "C-0001", control.ControlID)
		if _, found := control.ResourceIDs.All()[newID]; found {
			controlFound = true
		}
	}
	assert.True(t, controlFound)

	_, ok = session.ResourceAttackTracks[newID]
	assert.True(t, ok)
}

func TestTransformSession_LabelHandling(t *testing.T) {
	tests := []struct {
		name         string
		labelsToCopy []string
		validate     func(t *testing.T, labels map[string]string)
	}{
		{
			name:         "selected labels should be anonymized",
			labelsToCopy: []string{"team", "env"},
			validate: func(t *testing.T, labels map[string]string) {
				assert.NotEqual(t, "payments", labels["team"])
				assert.NotEqual(t, "production", labels["env"])
				assert.Contains(t, labels["team"], "lbl-")
				assert.Contains(t, labels["env"], "lbl-")
			},
		},
		{
			name:         "empty labelsToCopy should preserve labels",
			labelsToCopy: []string{},
			validate: func(t *testing.T, labels map[string]string) {
				assert.Equal(t, "payments", labels["team"])
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pod := workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"name":      "my-pod",
					"namespace": "default",
					"labels": map[string]any{
						"team": "payments",
						"env":  "production",
					},
				},
			})

			oldID := pod.GetID()

			session := &cautils.OPASessionObj{
				AllResources:         map[string]workloadinterface.IMetadata{oldID: pod},
				ResourcesResult:      make(map[string]resourcesresults.Result),
				ResourceSource:       make(map[string]reporthandling.Source),
				ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
				ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
				LabelsToCopy:         test.labelsToCopy,
			}

			err := transformSession(session, NewMapping(), NewMappingTransformer())
			require.NoError(t, err)

			for _, resource := range session.AllResources {
				workload, ok := resource.(workloadinterface.IWorkload)
				assert.True(t, ok)
				test.validate(t, workload.GetLabels())
			}
		})
	}
}

func TestAnonymizeResourceLabels_Guards(t *testing.T) {
	tests := []struct {
		name     string
		resource workloadinterface.IMetadata
	}{
		{
			name:     "non workload resource should be ignored",
			resource: &metadataOnly{},
		},
		{
			name:     "workload without labels should be ignored",
			resource: workloadinterface.NewWorkloadMock(nil),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			assert.NotPanics(t, func() {
				err := transformResourceLabels(test.resource, []string{"team"}, NewMappingTransformer())
				require.NoError(t, err)
			})
		})
	}
}

func TestTransformSession_Annotations(t *testing.T) {
	tests := []struct {
		name     string
		resource map[string]any
		validate func(t *testing.T, resource workloadinterface.IMetadata)
	}{
		{
			name: "annotation values should be anonymized",
			resource: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"name":      "payment-service",
					"namespace": "production",
					"annotations": map[string]any{
						"iam.amazonaws.com/role":                  "arn:aws:iam::ACCOUNT_ID:role/example-role",
						"vault.hashicorp.com/agent-inject-secret": "example/path/config",
					},
				},
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {
				metadata := resource.GetObject()["metadata"].(map[string]any)
				annotations := metadata["annotations"].(map[string]any)

				assert.NotEqual(t, "arn:aws:iam::ACCOUNT_ID:role/example-role", annotations["iam.amazonaws.com/role"])
				assert.NotEqual(t, "example/path/config", annotations["vault.hashicorp.com/agent-inject-secret"])

				assert.Contains(t, annotations["iam.amazonaws.com/role"], "ann-")
				assert.Contains(t, annotations["vault.hashicorp.com/agent-inject-secret"], "ann-")
			},
		},
		{
			name: "nested template annotation values should be anonymized",
			resource: map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata": map[string]any{
					"name": "analytics-worker",
				},
				"spec": map[string]any{
					"template": map[string]any{
						"metadata": map[string]any{
							"annotations": map[string]any{
								"secret.company.io/runtime-path": "secret/prod/analytics/runtime",
								"team.company.io/owner":          "analytics-platform",
							},
						},
					},
				},
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {
				spec := resource.GetObject()["spec"].(map[string]any)
				template := spec["template"].(map[string]any)
				metadata := template["metadata"].(map[string]any)
				annotations := metadata["annotations"].(map[string]any)

				assert.NotEqual(
					t,
					"secret/prod/analytics/runtime",
					annotations["secret.company.io/runtime-path"],
				)

				assert.NotEqual(
					t,
					"analytics-platform",
					annotations["team.company.io/owner"],
				)

				assert.Contains(
					t,
					annotations["secret.company.io/runtime-path"],
					"ann-",
				)

				assert.Contains(
					t,
					annotations["team.company.io/owner"],
					"ann-",
				)
			},
		},
		{
			name: "identical annotation values should map deterministically",
			resource: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"annotations": map[string]any{
						"annotation-a": "internal.prod.local",
						"annotation-b": "internal.prod.local",
					},
				},
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {
				metadata := resource.GetObject()["metadata"].(map[string]any)
				annotations := metadata["annotations"].(map[string]any)

				assert.Equal(t, annotations["annotation-a"], annotations["annotation-b"])
			},
		},
		{
			name: "missing metadata should not panic",
			resource: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {},
		},
		{
			name: "missing annotations should not panic",
			resource: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"name": "payment",
				},
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {},
		},
		{
			name: "empty annotations should not panic",
			resource: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"annotations": map[string]any{},
				},
			},
			validate: func(t *testing.T, resource workloadinterface.IMetadata) {},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resource := workloadinterface.NewWorkloadObj(test.resource)
			oldID := resource.GetID()

			session := &cautils.OPASessionObj{
				AllResources:         map[string]workloadinterface.IMetadata{oldID: resource},
				ResourcesResult:      make(map[string]resourcesresults.Result),
				ResourceSource:       make(map[string]reporthandling.Source),
				ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
				ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
			}

			assert.NotPanics(t, func() {
				err := transformSession(session, NewMapping(), NewMappingTransformer())
				require.NoError(t, err)
			})

			for _, resource := range session.AllResources {
				test.validate(t, resource)
			}
		})
	}
}

func TestTransformSession_RepoContextMetadata(t *testing.T) {
	repoContext := &reporthandlingv2.RepoContextMetadata{
		Provider:      "github",
		Repo:          "kubescape",
		Owner:         "jijo-OO7",
		Branch:        "feature/private-work",
		DefaultBranch: "main",
		RemoteURL:     "https://github.com/jijo-OO7/kubescape",
		LocalRootPath: "/home/devjijo/work/kubescape",
		LastCommit: reporthandling.LastCommit{
			Hash:           "abcdef123456",
			CommitterName:  "Platform Engineer",
			CommitterEmail: "platform.engineer@example.com",
			Message:        "internal security fixes",
		},
	}

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{
				RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{
					Provider:      repoContext.Provider,
					Repo:          repoContext.Repo,
					Owner:         repoContext.Owner,
					Branch:        repoContext.Branch,
					DefaultBranch: repoContext.DefaultBranch,
					RemoteURL:     repoContext.RemoteURL,
					LocalRootPath: repoContext.LocalRootPath,
					LastCommit:    repoContext.LastCommit,
				},
			},
		},

		Report: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ContextMetadata: reporthandlingv2.ContextMetadata{
					RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{
						Provider:      repoContext.Provider,
						Repo:          repoContext.Repo,
						Owner:         repoContext.Owner,
						Branch:        repoContext.Branch,
						DefaultBranch: repoContext.DefaultBranch,
						RemoteURL:     repoContext.RemoteURL,
						LocalRootPath: repoContext.LocalRootPath,
						LastCommit:    repoContext.LastCommit,
					},
				},
			},
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	for _, repo := range []*reporthandlingv2.RepoContextMetadata{
		session.Metadata.ContextMetadata.RepoContextMetadata,
		session.Report.Metadata.ContextMetadata.RepoContextMetadata,
	} {
		assert.NotNil(t, repo)

		if repo == nil {
			return
		}

		assert.Equal(t, "github", repo.Provider)

		assert.NotEqual(t, "kubescape", repo.Repo)
		assert.NotEqual(t, "jijo-OO7", repo.Owner)
		assert.NotEqual(t, "feature/private-work", repo.Branch)
		assert.NotEqual(t, "main", repo.DefaultBranch)
		assert.NotEqual(t, "https://github.com/jijo-OO7/kubescape", repo.RemoteURL)

		assert.NotEqual(
			t,
			"/home/devjijo/work/kubescape",
			repo.LocalRootPath,
		)

		assert.Contains(
			t,
			repo.LocalRootPath,
			"git-",
		)

		assert.Contains(t, repo.Repo, "git-")
		assert.Contains(t, repo.Owner, "git-")
		assert.Contains(t, repo.Branch, "git-")
		assert.Contains(t, repo.DefaultBranch, "git-")
		assert.Contains(t, repo.RemoteURL, "git-")

		assert.NotEqual(t, "abcdef123456", repo.LastCommit.Hash)
		assert.NotEqual(t, "Platform Engineer", repo.LastCommit.CommitterName)
		assert.NotEqual(t, "platform.engineer@example.com", repo.LastCommit.CommitterEmail)
		assert.NotEqual(t, "internal security fixes", repo.LastCommit.Message)

		assert.Contains(t, repo.LastCommit.Hash, "git-")
		assert.Contains(t, repo.LastCommit.CommitterName, "git-")
		assert.Contains(t, repo.LastCommit.CommitterEmail, "git-")
		assert.Contains(t, repo.LastCommit.Message, "git-")
	}
}

// TestTransformSession_ScanMetadataRedacted covers the scope and policy files
// a report records in scanMetadata. Everywhere else in a hidden report the
// namespaces are pseudonymized and local paths (filePath, basePath) are
// replaced, so scan metadata must not keep either in cleartext. The scan
// contract restates the resolved namespace scope, so it must receive the same
// pseudonyms rather than leaking the originals.
func TestTransformSession_ScanMetadataRedacted(t *testing.T) {
	scanMetadata := func() reporthandlingv2.ScanMetadata {
		return reporthandlingv2.ScanMetadata{
			ControlsInputs:     "/home/devjijo/.kubescape/controls-inputs.json",
			UseExceptions:      "/home/devjijo/reports/exceptions.json",
			IncludeNamespaces:  []string{"payments-prod"},
			ExcludedNamespaces: []string{"kube-system"},
			ScanContract: &reporthandlingv2.ScanContractMetadata{
				Name: "repo-scan",
				Effective: &reporthandlingv2.ScanContractEffectiveSettings{
					Scope: &reporthandlingv2.ScanContractScope{
						IncludeNamespaces: []string{"payments-prod"},
						ExcludeNamespaces: []string{"kube-system"},
					},
				},
			},
		}
	}

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{ScanMetadata: scanMetadata()},
		Report: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{ScanMetadata: scanMetadata()},
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	for _, scan := range []*reporthandlingv2.ScanMetadata{
		&session.Metadata.ScanMetadata,
		&session.Report.Metadata.ScanMetadata,
	} {
		require.Len(t, scan.IncludeNamespaces, 1)
		require.Len(t, scan.ExcludedNamespaces, 1)

		assert.NotEqual(t, "payments-prod", scan.IncludeNamespaces[0])
		assert.NotEqual(t, "kube-system", scan.ExcludedNamespaces[0])
		assert.Contains(t, scan.IncludeNamespaces[0], "ns-")
		assert.Contains(t, scan.ExcludedNamespaces[0], "ns-")

		assert.NotEqual(t, "/home/devjijo/.kubescape/controls-inputs.json", scan.ControlsInputs)
		assert.NotEqual(t, "/home/devjijo/reports/exceptions.json", scan.UseExceptions)
		assert.Contains(t, scan.ControlsInputs, "file-")
		assert.Contains(t, scan.UseExceptions, "file-")

		require.NotNil(t, scan.ScanContract)
		require.NotNil(t, scan.ScanContract.Effective)
		require.NotNil(t, scan.ScanContract.Effective.Scope)

		assert.Equal(t, scan.IncludeNamespaces, scan.ScanContract.Effective.Scope.IncludeNamespaces)
		assert.Equal(t, scan.ExcludedNamespaces, scan.ScanContract.Effective.Scope.ExcludeNamespaces)
		assert.Equal(t, "repo-scan", scan.ScanContract.Name)
	}
}

func TestTransformRepoContextMetadata(t *testing.T) {
	repo := &reporthandlingv2.RepoContextMetadata{
		Provider:      "github",
		Repo:          "demo-repository",
		Owner:         "demo-owner",
		Branch:        "feature/demo-work",
		DefaultBranch: "main",
		RemoteURL:     "https://github.com/demo-owner/demo-repository",
		LocalRootPath: "/workspace/demo-repository",
		LastCommit: reporthandling.LastCommit{
			Hash:           "demo-commit-hash",
			CommitterName:  "Demo User",
			CommitterEmail: "demo@example.com",
			Message:        "demo commit message",
		},
	}

	err := transformRepoContextMetadata(
		repo,
		NewMappingTransformer(),
	)
	require.NoError(t, err)

	assert.NotEqual(t, "demo-repository", repo.Repo)
	assert.NotEqual(t, "demo-owner", repo.Owner)
	assert.NotEqual(t, "feature/demo-work", repo.Branch)
	assert.NotEqual(t, "main", repo.DefaultBranch)
	assert.NotEqual(t, "https://github.com/demo-owner/demo-repository", repo.RemoteURL)
	assert.NotEqual(t, "/workspace/demo-repository", repo.LocalRootPath)

	assert.Contains(t, repo.Repo, "git-")
	assert.Contains(t, repo.Owner, "git-")
	assert.Contains(t, repo.Branch, "git-")
	assert.Contains(t, repo.DefaultBranch, "git-")
	assert.Contains(t, repo.RemoteURL, "git-")
	assert.Contains(t, repo.LocalRootPath, "git-")

	assert.NotEqual(t, "demo-commit-hash", repo.LastCommit.Hash)
	assert.NotEqual(t, "Demo User", repo.LastCommit.CommitterName)
	assert.NotEqual(t, "demo@example.com", repo.LastCommit.CommitterEmail)
	assert.NotEqual(t, "demo commit message", repo.LastCommit.Message)

	assert.Contains(t, repo.LastCommit.Hash, "git-")
	assert.Contains(t, repo.LastCommit.CommitterName, "git-")
	assert.Contains(t, repo.LastCommit.CommitterEmail, "git-")
	assert.Contains(t, repo.LastCommit.Message, "git-")
}

func TestTransformRepoContextMetadata_EncryptionTransformer(
	t *testing.T,
) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	repo := &reporthandlingv2.RepoContextMetadata{
		Provider:      "github",
		Repo:          "demo-repository",
		Owner:         "demo-owner",
		Branch:        "feature/demo-work",
		DefaultBranch: "main",
		RemoteURL:     "https://github.com/demo-owner/demo-repository",
		LocalRootPath: "/workspace/demo-repository",
		LastCommit: reporthandling.LastCommit{
			Hash:           "demo-commit-hash",
			CommitterName:  "Demo User",
			CommitterEmail: "demo@example.com",
			Message:        "demo commit message",
		},
	}

	err = transformRepoContextMetadata(
		repo,
		transformer,
	)
	require.NoError(t, err)

	assert.Contains(t, repo.Repo, "ENC[AES256_GCM,")
	assert.Contains(t, repo.Owner, "ENC[AES256_GCM,")
	assert.Contains(t, repo.Branch, "ENC[AES256_GCM,")
	assert.Contains(t, repo.DefaultBranch, "ENC[AES256_GCM,")
	assert.Contains(t, repo.RemoteURL, "ENC[AES256_GCM,")
	assert.Contains(t, repo.LocalRootPath, "ENC[AES256_GCM,")

	assert.Contains(t, repo.LastCommit.Hash, "ENC[AES256_GCM,")
	assert.Contains(t, repo.LastCommit.CommitterName, "ENC[AES256_GCM,")
	assert.Contains(t, repo.LastCommit.CommitterEmail, "ENC[AES256_GCM,")
	assert.Contains(t, repo.LastCommit.Message, "ENC[AES256_GCM,")

	decryptedRepo, err := reportcrypto.DecryptString(
		repo.Repo,
		dek,
	)
	require.NoError(t, err)

	assert.Equal(
		t,
		"demo-repository",
		decryptedRepo,
	)
}

func TestTransformRepoContextMetadata_Error(
	t *testing.T,
) {
	repo := &reporthandlingv2.RepoContextMetadata{
		Repo:          "demo-repository",
		Owner:         "demo-owner",
		Branch:        "feature/demo-work",
		DefaultBranch: "main",
		RemoteURL:     "https://github.com/demo-owner/demo-repository",
		LocalRootPath: "/workspace/demo-repository",
	}

	err := transformRepoContextMetadata(
		repo,
		&failingTransformer{},
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "transform failed")
	assert.Equal(t, "demo-repository", repo.Repo)
	assert.Equal(t, "demo-owner", repo.Owner)
	assert.Equal(t, "feature/demo-work", repo.Branch)
	assert.Equal(t, "main", repo.DefaultBranch)
	assert.Equal(
		t,
		"https://github.com/demo-owner/demo-repository",
		repo.RemoteURL,
	)
	assert.Equal(
		t,
		"/workspace/demo-repository",
		repo.LocalRootPath,
	)
}

func TestTransformResourceSource(t *testing.T) {
	source := &reporthandling.Source{
		Path:             "/workspace/private/app.yaml",
		RelativePath:     "services/payments/app.yaml",
		HelmPath:         "charts/internal",
		HelmChartName:    "payments-service",
		HelmTemplateFile: "templates/deployment.yaml",
		HelmValuesPaths: []string{
			"database.password",
			"redis.password",
		},
		KustomizeDirectoryName: "prod-overlay",
		LastCommit: reporthandling.LastCommit{
			Hash:           "abc123",
			CommitterName:  "John Doe",
			CommitterEmail: "john@example.com",
			Message:        "internal change",
		},
	}

	err := transformResourceSource(
		source,
		NewMappingTransformer(),
	)
	require.NoError(t, err)

	assert.Contains(t, source.Path, "src-")
	assert.Contains(t, source.RelativePath, "src-")
	assert.Contains(t, source.HelmPath, "src-")
	assert.Contains(t, source.HelmChartName, "src-")
	assert.Contains(t, source.HelmTemplateFile, "src-")
	assert.Contains(t, source.KustomizeDirectoryName, "src-")

	assert.Contains(t, source.LastCommit.Hash, "git-")
	assert.Contains(t, source.LastCommit.CommitterName, "git-")
	assert.Contains(t, source.LastCommit.CommitterEmail, "git-")
	assert.Contains(t, source.LastCommit.Message, "git-")

	assert.Len(t, source.HelmValuesPaths, 2)

	assert.Contains(t, source.HelmValuesPaths[0], "src-")
	assert.Contains(t, source.HelmValuesPaths[1], "src-")

	assert.NotEqual(t, "database.password", source.HelmValuesPaths[0])
	assert.NotEqual(t, "redis.password", source.HelmValuesPaths[1])
}

func TestTransformResourceSource_EncryptionTransformer(
	t *testing.T,
) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	source := &reporthandling.Source{
		Path: "/workspace/private/app.yaml",
		LastCommit: reporthandling.LastCommit{
			Hash: "abc123",
		},
	}

	err = transformResourceSource(
		source,
		transformer,
	)
	require.NoError(t, err)

	assert.Contains(t, source.Path, "ENC[AES256_GCM,")
	assert.Contains(t, source.LastCommit.Hash, "ENC[AES256_GCM,")

	decrypted, err := reportcrypto.DecryptString(
		source.Path,
		dek,
	)

	require.NoError(t, err)

	assert.Equal(
		t,
		"/workspace/private/app.yaml",
		decrypted,
	)
}

func TestTransformResourceSource_Error(
	t *testing.T,
) {
	source := &reporthandling.Source{
		Path: "/workspace/private/app.yaml",
	}

	err := transformResourceSource(
		source,
		&failingTransformer{},
	)

	require.Error(t, err)

	assert.Equal(t, "/workspace/private/app.yaml", source.Path)
}

func TestTransformSession_ResourceSourceEncryption(
	t *testing.T,
) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "payment-api",
			"namespace": "production",
		},
	})

	oldID := pod.GetID()

	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{
			oldID: pod,
		},

		ResourceSource: map[string]reporthandling.Source{
			oldID: {
				Path:         "/workspace/private/app.yaml",
				RelativePath: "services/payments/app.yaml",
				LastCommit: reporthandling.LastCommit{
					Hash:           "abc123",
					CommitterName:  "John Doe",
					CommitterEmail: "john@example.com",
					Message:        "internal change",
				},
			},
		},

		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
	}

	err = transformSession(
		session,
		NewMapping(),
		NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)),
	)
	require.NoError(t, err)

	var source reporthandling.Source

	for _, s := range session.ResourceSource {
		source = s
		break
	}

	assert.Contains(t, source.Path, "ENC[AES256_GCM,")
	assert.Contains(t, source.RelativePath, "ENC[AES256_GCM,")
	assert.Contains(t, source.LastCommit.Hash, "ENC[AES256_GCM,")

	decryptedPath, err := reportcrypto.DecryptString(
		source.Path,
		dek,
	)
	require.NoError(t, err)

	assert.Equal(t, "/workspace/private/app.yaml", decryptedPath)

	decryptedHash, err := reportcrypto.DecryptString(
		source.LastCommit.Hash,
		dek,
	)
	require.NoError(t, err)

	assert.Equal(t, "abc123", decryptedHash)
}

func TestTransformResourceMetadata_EncryptionTransformer(
	t *testing.T,
) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "payment-api",
			"namespace": "production",
		},
	})

	err = transformResourceMetadata(
		resource,
		transformer,
	)
	require.NoError(t, err)

	assert.Contains(
		t,
		resource.GetName(),
		"ENC[AES256_GCM,",
	)

	assert.Contains(
		t,
		resource.GetNamespace(),
		"ENC[AES256_GCM,",
	)

	decryptedName, err := reportcrypto.DecryptString(
		resource.GetName(),
		dek,
	)
	require.NoError(t, err)

	assert.Equal(
		t,
		"payment-api",
		decryptedName,
	)

	decryptedNamespace, err := reportcrypto.DecryptString(
		resource.GetNamespace(),
		dek,
	)
	require.NoError(t, err)

	assert.Equal(
		t,
		"production",
		decryptedNamespace,
	)
}

func TestTransformResourceMetadata_Error(
	t *testing.T,
) {
	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "payment-api",
			"namespace": "production",
		},
	})

	err := transformResourceMetadata(
		resource,
		&failingTransformer{},
	)

	require.Error(t, err)

	assert.Equal(
		t,
		"payment-api",
		resource.GetName(),
	)

	assert.Equal(
		t,
		"production",
		resource.GetNamespace(),
	)
}

func TestTransformResourceLabels_EncryptionTransformer(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"labels": map[string]any{
				"team": "payments",
				"env":  "production",
			},
		},
	})

	err = transformResourceLabels(
		resource,
		[]string{"team", "env"},
		NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)),
	)
	require.NoError(t, err)

	labels := resource.GetLabels()

	assert.Contains(t, labels["team"], "ENC[AES256_GCM,")
	assert.Contains(t, labels["env"], "ENC[AES256_GCM,")

	team, err := reportcrypto.DecryptString(labels["team"], dek)
	require.NoError(t, err)

	env, err := reportcrypto.DecryptString(labels["env"], dek)
	require.NoError(t, err)

	assert.Equal(t, "payments", team)
	assert.Equal(t, "production", env)
}

func TestTransformResourceAnnotations_EncryptionTransformer(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"annotations": map[string]any{
				"vault.hashicorp.com/path": "secret/prod/payment",
				"example.com/token":        "my-secret-token",
			},
		},
	})

	err = transformResourceAnnotations(
		resource,
		NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)),
	)
	require.NoError(t, err)

	metadata := resource.GetObject()["metadata"].(map[string]any)
	annotations := metadata["annotations"].(map[string]any)

	value1 := annotations["vault.hashicorp.com/path"].(string)
	value2 := annotations["example.com/token"].(string)

	assert.Contains(t, value1, "ENC[AES256_GCM,")
	assert.Contains(t, value2, "ENC[AES256_GCM,")

	decrypted1, err := reportcrypto.DecryptString(value1, dek)
	require.NoError(t, err)

	decrypted2, err := reportcrypto.DecryptString(value2, dek)
	require.NoError(t, err)

	assert.Equal(t, "secret/prod/payment", decrypted1)
	assert.Equal(t, "my-secret-token", decrypted2)
}

func TestTransformResourceObjectSourcePath_EncryptionTransformer(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"sourcePath": "/workspace/manifests/payment.yaml:42",
	})

	err = transformResourceObjectSourcePath(
		resource,
		NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek)),
	)
	require.NoError(t, err)

	sourcePath := resource.GetObject()["sourcePath"].(string)

	assert.Contains(t, sourcePath, "ENC[AES256_GCM,")
	assert.True(t, len(sourcePath) > 3)
	assert.Equal(t, ":42", sourcePath[len(sourcePath)-3:])

	encryptedPath := sourcePath[:len(sourcePath)-3]

	decrypted, err := reportcrypto.DecryptString(encryptedPath, dek)
	require.NoError(t, err)

	assert.Equal(t, "/workspace/manifests/payment.yaml", decrypted)
}

func TestTransformSourcePath_EncryptionTransformer(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	transformed, err := transformSourcePath(
		"/workspace/manifests/payment.yaml:42",
		transformer,
	)
	require.NoError(t, err)

	lastColon := strings.LastIndex(transformed, ":")
	require.NotEqual(t, -1, lastColon)

	encryptedPath := transformed[:lastColon]
	linePart := transformed[lastColon:]

	assert.Contains(t, encryptedPath, "ENC[AES256_GCM,")
	assert.Equal(t, ":42", linePart)

	decryptedPath, err := reportcrypto.DecryptString(
		encryptedPath,
		dek,
	)
	require.NoError(t, err)

	assert.Equal(
		t,
		"/workspace/manifests/payment.yaml",
		decryptedPath,
	)
}

func TestTransformSourcePath_WindowsDriveLetterNoLineSuffix(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	// A bare Windows path has no trailing ":<index>" suffix, so its only
	// colon is the drive letter's. That colon must not be mistaken for a
	// line-number separator, or everything past "C" leaks in cleartext.
	transformed, err := transformSourcePath(
		`C:\Users\alice\manifests\payment.yaml`,
		transformer,
	)
	require.NoError(t, err)

	assert.NotContains(t, transformed, `Users\alice`)
	assert.Contains(t, transformed, "ENC[AES256_GCM,")

	decryptedPath, err := reportcrypto.DecryptString(transformed, dek)
	require.NoError(t, err)

	assert.Equal(t, `C:\Users\alice\manifests\payment.yaml`, decryptedPath)
}

func TestTransformSourcePath_WindowsDriveLetterWithLineSuffix(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))

	transformed, err := transformSourcePath(
		`C:\Users\alice\manifests\payment.yaml:7`,
		transformer,
	)
	require.NoError(t, err)

	assert.NotContains(t, transformed, `Users\alice`)

	lastColon := strings.LastIndex(transformed, ":")
	require.NotEqual(t, -1, lastColon)

	encryptedPath := transformed[:lastColon]
	linePart := transformed[lastColon:]

	assert.Contains(t, encryptedPath, "ENC[AES256_GCM,")
	assert.Equal(t, ":7", linePart)

	decryptedPath, err := reportcrypto.DecryptString(encryptedPath, dek)
	require.NoError(t, err)

	assert.Equal(t, `C:\Users\alice\manifests\payment.yaml`, decryptedPath)
}

func TestTransformSession_DirectoryContextMetadata(t *testing.T) {
	const (
		basePath = "/home/devjijo/work/internal-platform"
		hostName = "build-agent-07.corp.internal"
	)

	directoryContext := func() *reporthandlingv2.DirectoryContextMetadata {
		return &reporthandlingv2.DirectoryContextMetadata{BasePath: basePath, HostName: hostName}
	}

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{DirectoryContextMetadata: directoryContext()},
		},
		Report: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ContextMetadata: reporthandlingv2.ContextMetadata{DirectoryContextMetadata: directoryContext()},
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	for _, directory := range []*reporthandlingv2.DirectoryContextMetadata{
		session.Metadata.ContextMetadata.DirectoryContextMetadata,
		session.Report.Metadata.ContextMetadata.DirectoryContextMetadata,
	} {
		require.NotNil(t, directory)
		assert.NotEqual(t, basePath, directory.BasePath, "the scanned directory names the account it ran under")
		assert.NotEqual(t, hostName, directory.HostName, "the host names the machine the scan ran on")
		assert.NotEmpty(t, directory.BasePath)
		assert.NotEmpty(t, directory.HostName)
	}

	assert.Equal(t,
		session.Metadata.ContextMetadata.DirectoryContextMetadata.BasePath,
		session.Report.Metadata.ContextMetadata.DirectoryContextMetadata.BasePath,
		"both copies must map to the same pseudonym")
}

func TestTransformSession_FileContextMetadata(t *testing.T) {
	const (
		filePath = "/home/devjijo/work/internal-platform/deploy.yaml"
		hostName = "build-agent-07.corp.internal"
	)

	fileContext := func() *reporthandlingv2.FileContextMetadata {
		return &reporthandlingv2.FileContextMetadata{FilePath: filePath, HostName: hostName}
	}

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{FileContextMetadata: fileContext()},
		},
		Report: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ContextMetadata: reporthandlingv2.ContextMetadata{FileContextMetadata: fileContext()},
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	for _, file := range []*reporthandlingv2.FileContextMetadata{
		session.Metadata.ContextMetadata.FileContextMetadata,
		session.Report.Metadata.ContextMetadata.FileContextMetadata,
	} {
		require.NotNil(t, file)
		assert.NotEqual(t, filePath, file.FilePath, "the scanned file names the account it ran under")
		assert.NotEqual(t, hostName, file.HostName)
		assert.NotEmpty(t, file.FilePath)
		assert.NotEmpty(t, file.HostName)
	}
}

// TestTransformSession_HostNameSharedAcrossContexts keeps the pseudonym stable:
// a directory scan and a file scan of the same machine must read alike.
func TestTransformSession_HostNameSharedAcrossContexts(t *testing.T) {
	const hostName = "build-agent-07.corp.internal"

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: "/tmp/a", HostName: hostName},
				FileContextMetadata:      &reporthandlingv2.FileContextMetadata{FilePath: "/tmp/a/deploy.yaml", HostName: hostName},
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	assert.Equal(t,
		session.Metadata.ContextMetadata.DirectoryContextMetadata.HostName,
		session.Metadata.ContextMetadata.FileContextMetadata.HostName)
}

func TestTransformSession_NoDirectoryContextMetadata(t *testing.T) {
	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
		Metadata:             &reporthandlingv2.Metadata{},
		Report:               &reporthandlingv2.PostureReport{},
	}

	assert.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))
}

func TestTransformSession_ClusterContextMetadata(t *testing.T) {
	const (
		contextName = "gke_acme-prod-1234_us-central1_payments"
		fullName    = "gke_acme-prod-1234_us-central1_payments"
		shortName   = "payments"
		prefixName  = "gke_acme-prod-1234_us-central1"
	)

	clusterContext := func() *reporthandlingv2.ClusterMetadata {
		return &reporthandlingv2.ClusterMetadata{
			ContextName:         contextName,
			NumberOfWorkerNodes: 12,
			CloudProvider:       "gke",
			CloudMetadata: &reporthandlingv2.CloudMetadata{
				CloudProvider: "gke",
				FullName:      fullName,
				ShortName:     shortName,
				PrefixName:    prefixName,
			},
			MapNamespaceToNumberOfResources: map[string]int{
				"kube-system":   41,
				"acme-payments": 17,
				"":              3,
			},
		}
	}

	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{ClusterContextMetadata: clusterContext()},
			ClusterMetadata: *clusterContext(),
		},
		Report: &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ContextMetadata: reporthandlingv2.ContextMetadata{ClusterContextMetadata: clusterContext()},
				ClusterMetadata: *clusterContext(),
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	for _, cluster := range []*reporthandlingv2.ClusterMetadata{
		session.Metadata.ContextMetadata.ClusterContextMetadata,
		&session.Metadata.ClusterMetadata,
		session.Report.Metadata.ContextMetadata.ClusterContextMetadata,
		&session.Report.Metadata.ClusterMetadata,
	} {
		require.NotEqual(t, contextName, cluster.ContextName)
		require.True(t, strings.HasPrefix(cluster.ContextName, "cluster-"))

		require.NotEqual(t, fullName, cluster.CloudMetadata.FullName)
		require.NotEqual(t, shortName, cluster.CloudMetadata.ShortName)
		require.NotEqual(t, prefixName, cluster.CloudMetadata.PrefixName)

		require.Equal(t, "gke", string(cluster.CloudMetadata.CloudProvider))
		require.Equal(t, "gke", cluster.CloudProvider)
		require.Equal(t, 12, cluster.NumberOfWorkerNodes)

		require.Len(t, cluster.MapNamespaceToNumberOfResources, 3)
		require.NotContains(t, cluster.MapNamespaceToNumberOfResources, "kube-system")
		require.NotContains(t, cluster.MapNamespaceToNumberOfResources, "acme-payments")

		total := 0
		for namespace, count := range cluster.MapNamespaceToNumberOfResources {
			if namespace != "" {
				require.True(t, strings.HasPrefix(namespace, "ns-"))
			}
			total += count
		}
		require.Equal(t, 61, total)
	}
}

func TestTransformSession_ClusterNamespaceCountsStayJoinable(t *testing.T) {
	const namespace = "acme-payments"

	resource := workloadinterface.NewWorkloadObj(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]interface{}{"name": "api", "namespace": namespace},
	})

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{resource.GetID(): resource},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{
					MapNamespaceToNumberOfResources: map[string]int{namespace: 1},
				},
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	var transformedNamespace string
	for _, transformed := range session.AllResources {
		transformedNamespace = transformed.GetNamespace()
	}

	require.NotEqual(t, namespace, transformedNamespace)
	require.Contains(
		t,
		session.Metadata.ContextMetadata.ClusterContextMetadata.MapNamespaceToNumberOfResources,
		transformedNamespace,
	)
}

func TestTransformSession_NoClusterContextMetadata(t *testing.T) {
	session := &cautils.OPASessionObj{
		AllResources:         make(map[string]workloadinterface.IMetadata),
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{},
		Report:   &reporthandlingv2.PostureReport{},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))
	require.Nil(t, session.Metadata.ContextMetadata.ClusterContextMetadata)
	require.Nil(t, session.Metadata.ClusterMetadata.MapNamespaceToNumberOfResources)
	require.Nil(t, session.Metadata.ClusterMetadata.CloudMetadata)
}

func TestTransformSession_ClusterNamespaceCountsJoinAfterDecryption(t *testing.T) {
	const namespace = "acme-payments"

	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	reportKey := reportcrypto.UnboundReportKey(dek)

	resource := workloadinterface.NewWorkloadObj(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]interface{}{"name": "api", "namespace": namespace},
	})

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{resource.GetID(): resource},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),

		Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{
					MapNamespaceToNumberOfResources: map[string]int{namespace: 1},
				},
			},
		},
	}

	require.NoError(t, transformSession(session, NewMapping(), NewEncryptionTransformer(reportKey)))

	clusterMetadata := session.Metadata.ContextMetadata.ClusterContextMetadata
	require.NotContains(t, clusterMetadata.MapNamespaceToNumberOfResources, namespace)

	var transformedNamespace string
	for _, transformed := range session.AllResources {
		transformedNamespace = transformed.GetNamespace()
		require.NoError(t, reportcrypto.DecryptResourceMetadata(transformed, reportKey))
	}

	require.NotContains(t, clusterMetadata.MapNamespaceToNumberOfResources, transformedNamespace)

	decryptedCounts := make(map[string]int, len(clusterMetadata.MapNamespaceToNumberOfResources))
	for encryptedNamespace, count := range clusterMetadata.MapNamespaceToNumberOfResources {
		decryptedNamespace, decryptErr := reportKey.DecryptString(encryptedNamespace)
		require.NoError(t, decryptErr)
		decryptedCounts[decryptedNamespace] += count
	}

	for _, decrypted := range session.AllResources {
		require.Equal(t, namespace, decrypted.GetNamespace())
		require.Contains(t, decryptedCounts, decrypted.GetNamespace())
	}
}

// TestTransformSession_MarksSourcePathsAnonymized pins the flag readers rely on
// to know a source path can no longer be opened.
func TestTransformSession_MarksSourcePathsAnonymized(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.ResourceSource = map[string]reporthandling.Source{
		"apps/v1/default/Deployment/demo": {RelativePath: "deploy.yaml", Path: "/repo"},
	}
	require.False(t, session.SourcePathsAnonymized)

	require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))

	assert.True(t, session.SourcePathsAnonymized)
	for _, source := range session.ResourceSource {
		assert.NotEqual(t, "deploy.yaml", source.RelativePath, "path should be a pseudonym")
	}
}

func TestTransformSession_ReportClusterName(t *testing.T) {
	const rawContext = "arn:aws:eks:us-east-1:123456789012:cluster/payments-prod"

	t.Run("hide preserves raw context pseudonym across report and metadata", func(t *testing.T) {
		session := cautils.NewOPASessionObjMock()
		session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
		session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{
			ContextName: rawContext,
		}

		require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))
		assert.True(t, strings.HasPrefix(session.Report.ClusterName, "cluster-"), "got %q", session.Report.ClusterName)
		assert.NotContains(t, session.Report.ClusterName, "payments-prod")
		assert.Equal(t, session.Metadata.ContextMetadata.ClusterContextMetadata.ContextName, session.Report.ClusterName)
	})

	t.Run("hide preserves raw context pseudonym when metadata lives only on report", func(t *testing.T) {
		session := cautils.NewOPASessionObjMock()
		session.Metadata = nil
		session.Report.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{
			ContextName: rawContext,
		}

		require.NoError(t, transformSession(session, NewMapping(), NewMappingTransformer()))
		assert.True(t, strings.HasPrefix(session.Report.ClusterName, "cluster-"), "got %q", session.Report.ClusterName)
		assert.Equal(t, session.Report.Metadata.ContextMetadata.ClusterContextMetadata.ContextName, session.Report.ClusterName)
	})

	t.Run("encrypt adopts context name before encrypting", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		reportKey := reportcrypto.UnboundReportKey(dek)

		session := cautils.NewOPASessionObjMock()
		session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
		session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{
			ContextName: rawContext,
		}

		require.NoError(t, transformSession(session, NewMapping(), NewEncryptionTransformer(reportKey)))
		assert.True(t, strings.HasPrefix(session.Report.ClusterName, "ENC[AES256_GCM,"), "got %q", session.Report.ClusterName)
		decrypted, err := reportKey.DecryptString(session.Report.ClusterName)
		require.NoError(t, err)
		assert.Equal(t, cautils.AdoptClusterName(rawContext), decrypted)
	})

	t.Run("encrypts pre-populated Report.ClusterName", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		reportKey := reportcrypto.UnboundReportKey(dek)

		session := cautils.NewOPASessionObjMock()
		session.Report.ClusterName = "custom-cluster"

		require.NoError(t, transformSession(session, NewMapping(), NewEncryptionTransformer(reportKey)))
		decrypted, err := reportKey.DecryptString(session.Report.ClusterName)
		require.NoError(t, err)
		assert.Equal(t, "custom-cluster", decrypted)
	})

	t.Run("leaves empty on non-cluster scan without cluster metadata", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		reportKey := reportcrypto.UnboundReportKey(dek)

		session := cautils.NewOPASessionObjMock()
		session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.File

		require.NoError(t, transformSession(session, NewMapping(), NewEncryptionTransformer(reportKey)))
		assert.Empty(t, session.Report.ClusterName)
	})
}
func TestTransformSession_ScanCoverageDoesNotExposeOriginalResourceIdentities(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "my-secret-pod",
			"namespace": "my-secret-ns",
		},
	})

	oldID := pod.GetID()

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{oldID: pod},
		ResourcesResult:      make(map[string]resourcesresults.Result),
		ResourceSource:       make(map[string]reporthandling.Source),
		ResourcesPrioritized: make(map[string]prioritization.PrioritizedResource),
		ResourceAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
	}

	session.ScanCoverage.PartialGVRPulls = []cautils.PartialGVRPull{
		{
			GVR:      "v1/pods",
			Selector: "metadata.name=my-secret-pod,metadata.namespace=my-secret-ns",
			Error:    "failed to collect my-secret-pod from namespace my-secret-ns",
		},
	}

	session.ScanCoverage.FailedGVRPulls = []cautils.FailedGVRPull{
		{
			GVR:   "v1/pods",
			Error: "unable to collect my-secret-pod from namespace my-secret-ns",
		},
	}

	err := transformSession(session, NewMapping(), NewMappingTransformer())
	require.NoError(t, err)

	output, err := json.Marshal(session)
	require.NoError(t, err)

	assert.NotContains(t, string(output), "my-secret-pod")
	assert.NotContains(t, string(output), "my-secret-ns")
}
