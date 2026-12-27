package printer

import (
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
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
		{name: "CSI nodePublishSecretRef name stays hidden", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.name", want: true},

		// Leaves inside a reference block are still checked on their own name.
		{name: "credential-named leaf inside a reference", kind: "Pod", path: "spec.containers[0].env[0].valueFrom.secretKeyRef.password", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isSensitivePath(tc.kind, tc.path))
		})
	}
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
