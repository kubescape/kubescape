package printer

import (
	"reflect"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// TestIsSensitivePathNestedUnderCredential checks the ancestor check in
// hasSecretShapedFieldName and its reference-block exceptions.
func TestIsSensitivePathNestedUnderCredential(t *testing.T) {
	cases := []struct {
		name string
		kind string
		path string
		want bool
	}{
		// A value under a credential-shaped key is sensitive whatever its own name.
		{name: "CRD value under credentials", kind: "DatabaseConfig", path: "spec.credentials.raw", want: true},
		{name: "CRD value under auth.token", kind: "MyCustomResource", path: "spec.auth.token.value", want: true},
		{name: "list element under a credential key", kind: "MyCustomResource", path: "spec.apiKeys[0].value", want: true},
		{name: "bracketed key under a credential key", kind: "ConfigMap", path: "data['db-password']['raw']", want: true},
		{name: "secret block off the PodSpec schema", kind: "Deployment", path: "spec.extension.secret.value", want: true},
		{name: "secret volume not indexed is off-schema", kind: "Pod", path: "spec.volumes.secret.defaultMode", want: true},
		{name: "secretKeyRef outside env valueFrom", kind: "MyCustomResource", path: "spec.secretKeyRef.value", want: true},
		{name: "CRD value nested under envFrom secretRef", kind: "MyCustomResource", path: "spec.envFrom[0].secretRef.raw", want: true},
		{name: "CRD value nested under env secretKeyRef", kind: "MyCustomResource", path: "spec.env[0].valueFrom.secretKeyRef.raw", want: true},
		{name: "secretKeyRef off a Deployment's PodSpec", kind: "Deployment", path: "spec.containers[0].env[0].valueFrom.secretKeyRef.name", want: true},
		{name: "secretRef under a custom containers list", kind: "MyCustomResource", path: "spec.template.spec.containers[0].envFrom[0].secretRef.raw", want: true},
		{name: "ServiceAccount secrets on another kind", kind: "MyCustomResource", path: "secrets[0].name", want: true},

		// Reference blocks name a Secret and are not credentials themselves.
		{name: "secretKeyRef key", kind: "Deployment", path: "spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.key", want: false},
		{name: "initContainer secretKeyRef name", kind: "Pod", path: "spec.initContainers[1].env[2].valueFrom.secretKeyRef.name", want: false},
		{name: "envFrom secretRef name", kind: "Deployment", path: "spec.template.spec.containers[0].envFrom[0].secretRef.name", want: false},
		{name: "ephemeralContainer secretKeyRef key", kind: "Pod", path: "spec.ephemeralContainers[0].env[0].valueFrom.secretKeyRef.key", want: false},
		{name: "StatefulSet envFrom secretRef name", kind: "StatefulSet", path: "spec.template.spec.initContainers[0].envFrom[1].secretRef.name", want: false},
		{name: "secret volume defaultMode", kind: "Deployment", path: "spec.template.spec.volumes[0].secret.defaultMode", want: false},
		{name: "projected secret items", kind: "Pod", path: "spec.volumes[0].projected.sources[1].secret.items[0].key", want: false},
		{name: "imagePullSecrets name", kind: "CronJob", path: "spec.jobTemplate.spec.template.spec.imagePullSecrets[0].name", want: false},
		{name: "ServiceAccount imagePullSecrets name", kind: "ServiceAccount", path: "imagePullSecrets[0].name", want: false},
		{name: "ServiceAccount secrets name", kind: "ServiceAccount", path: "secrets[0].name", want: false},
		{name: "projected serviceAccountToken audience", kind: "Pod", path: "spec.volumes[0].projected.sources[0].serviceAccountToken.audience", want: false},

		// Only the name and namespace inside a volume's reference are shown, and
		// only at the field's own place on a built-in kind.
		{name: "CSI nodePublishSecretRef name", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.name", want: false},
		{name: "cephfs secretRef name of a Deployment", kind: "Deployment", path: "spec.template.spec.volumes[1].cephfs.secretRef.name", want: false},
		{name: "PersistentVolume secretRef namespace", kind: "PersistentVolume", path: "spec.csi.nodeStageSecretRef.namespace", want: false},
		{name: "other field inside a volume secretRef", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.raw", want: true},
		{name: "value below a volume secretRef's name", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.name.raw", want: true},
		{name: "volume secretRef name written as a list", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.name[0]", want: true},
		{name: "namespace is not part of a Pod's reference", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.namespace", want: true},
		{name: "volume secretRef written as a list", kind: "Pod", path: "spec.volumes[0].rbd.secretRef[0].name", want: true},
		{name: "volume secretRef in another spelling", kind: "Pod", path: "spec.volumes[0].csi.node_publish_secret_ref.name", want: true},
		{name: "volume secretRef in another case", kind: "PersistentVolume", path: "spec.rbd.secretref.name", want: true},
		{name: "volume source in another case", kind: "Pod", path: "spec.volumes[0].CSI.nodePublishSecretRef.name", want: true},
		{name: "PersistentVolume source in another case", kind: "PersistentVolume", path: "spec.flexvolume.secretRef.name", want: true},
		{name: "volumes written as an object", kind: "Pod", path: "spec.volumes.rbd.secretRef.name", want: true},
		{name: "secretRef of a volume type without one", kind: "Pod", path: "spec.volumes[0].nfs.secretRef.name", want: true},
		{name: "PersistentVolume reference on a Pod volume", kind: "Pod", path: "spec.volumes[0].csi.nodeStageSecretRef.name", want: true},
		{name: "Pod path of a Deployment", kind: "Deployment", path: "spec.volumes[0].csi.nodePublishSecretRef.name", want: true},
		{name: "volume secretRef on a custom resource", kind: "MyCustomResource", path: "spec.volumes[0].csi.nodePublishSecretRef.name", want: true},
		{name: "PersistentVolume path on a custom resource", kind: "MyCustomResource", path: "spec.csi.nodeStageSecretRef.name", want: true},

		// A reference block selected as the field itself is classified as
		// before this change: its own name is credential-shaped, so a
		// look-alike field holding a credential is not shown.
		{name: "CRD envFrom secretRef string", kind: "MyCustomResource", path: "spec.envFrom[0].secretRef", want: true},
		{name: "CRD env secretKeyRef string", kind: "MyCustomResource", path: "spec.env[0].valueFrom.secretKeyRef", want: true},
		{name: "secret volume source itself", kind: "Pod", path: "spec.volumes[0].secret", want: true},
		{name: "secret volume written as a list", kind: "Pod", path: "spec.volumes[0].secret[0]", want: true},
		{name: "field under a list-shaped secret", kind: "Pod", path: "spec.volumes[0].secret[0].name", want: true},
		{name: "imagePullSecrets entry itself", kind: "Pod", path: "spec.imagePullSecrets[0]", want: true},
		{name: "imagePullSecrets written as an object", kind: "Pod", path: "spec.imagePullSecrets.name", want: true},
		{name: "volume secretRef itself", kind: "Pod", path: "spec.volumes[0].cephfs.secretRef", want: true},
		{name: "PersistentVolume secretRef itself", kind: "PersistentVolume", path: "spec.csi.nodeStageSecretRef", want: true},

		// Leaves inside a reference block are still checked on their own name.
		{name: "credential-named leaf inside a reference", kind: "Pod", path: "spec.containers[0].env[0].valueFrom.secretKeyRef.password", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isSensitivePath(tc.kind, tc.path))
		})
	}
}

// secretReferences returns the JSON path of every Secret reference in the
// volume sources of t, with its type: "csi.nodePublishSecretRef".
func secretReferences(t reflect.Type) map[string]reflect.Type {
	refs := map[string]reflect.Type{}
	jsonName := func(f reflect.StructField) string {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		return name
	}
	for _, source := range reflect.VisibleFields(t) {
		if source.Type.Kind() != reflect.Pointer || source.Type.Elem().Kind() != reflect.Struct {
			continue
		}
		for _, field := range reflect.VisibleFields(source.Type.Elem()) {
			if strings.HasSuffix(field.Name, "SecretRef") {
				refs[jsonName(source)+"."+jsonName(field)] = field.Type.Elem()
			}
		}
	}
	return refs
}

// TestVolumeSecretReferencesAreShown reads the references from the Kubernetes
// API types, so that one added by a later version cannot be forgotten.
func TestVolumeSecretReferencesAreShown(t *testing.T) {
	check := func(kind, prefix string, source reflect.Type, want int) {
		refs := secretReferences(source)
		require.Len(t, refs, want, "the Secret references of %s changed: update referenceBlockRules", source)
		for ref, refType := range refs {
			path := prefix + "." + ref
			assert.False(t, isSensitivePath(kind, path+".name"), "%s %s.name", kind, path)
			_, hasNamespace := refType.FieldByName("Namespace")
			assert.Equal(t, !hasNamespace, isSensitivePath(kind, path+".namespace"), "%s %s.namespace", kind, path)
			assert.True(t, isSensitivePath(kind, path+".raw"), "%s %s.raw", kind, path)
		}
	}
	podSpecs := map[string]string{
		"Pod": "spec", "Deployment": "spec.template.spec", "StatefulSet": "spec.template.spec",
		"DaemonSet": "spec.template.spec", "ReplicaSet": "spec.template.spec", "ReplicationController": "spec.template.spec",
		"Job": "spec.template.spec", "CronJob": "spec.jobTemplate.spec.template.spec",
	}
	for kind, prefix := range podSpecs {
		check(kind, prefix+".volumes[0]", reflect.TypeOf(corev1.VolumeSource{}), 8)
	}
	check("PersistentVolume", "spec", reflect.TypeOf(corev1.PersistentVolumeSource{}), 12)
}

func TestAssistedRemediationRedactsNestedSecret(t *testing.T) {
	crd := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "example.com/v1", "kind": "DatabaseConfig", "metadata": map[string]any{"name": "prod-db"},
		"spec": map[string]any{"credentials": map[string]any{"raw": "test-nested-credential-value"}},
	})
	ctrl := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Paths: []armotypes.PosturePaths{{ReviewPath: "spec.credentials.raw"}},
		}},
	}

	hidden := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, crd, false)
	assert.Equal(t, []string{"spec.credentials.raw (current: " + redactedValue + ")"}, hidden)
	assert.NotContains(t, strings.Join(hidden, "\n"), "test-nested-credential-value")

	shown := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, crd, true)
	assert.Contains(t, strings.Join(shown, "\n"), "test-nested-credential-value", "--show-secrets still shows the value")
}
