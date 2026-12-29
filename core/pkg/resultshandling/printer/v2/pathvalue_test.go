package printer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitPath(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []pathSegment
	}{
		{
			name:  "simple key",
			input: "apiVersion",
			want:  []pathSegment{{Key: "apiVersion", Index: -1}},
		},
		{
			name:  "dotted path",
			input: "spec.securityContext.runAsNonRoot",
			want: []pathSegment{
				{Key: "spec", Index: -1},
				{Key: "securityContext", Index: -1},
				{Key: "runAsNonRoot", Index: -1},
			},
		},
		{
			name:  "array index",
			input: "spec.containers[0].image",
			want: []pathSegment{
				{Key: "spec", Index: -1},
				{Key: "containers", Index: 0},
				{Key: "image", Index: -1},
			},
		},
		{
			name:  "second array element",
			input: "spec.containers[2].securityContext.privileged",
			want: []pathSegment{
				{Key: "spec", Index: -1},
				{Key: "containers", Index: 2},
				{Key: "securityContext", Index: -1},
				{Key: "privileged", Index: -1},
			},
		},
		{
			name:  "strip leading dot",
			input: ".spec.nodeName",
			want: []pathSegment{
				{Key: "spec", Index: -1},
				{Key: "nodeName", Index: -1},
			},
		},
		{
			name:  "strip = suffix (failed path format)",
			input: "spec.containers[0].securityContext.privileged=true",
			want: []pathSegment{
				{Key: "spec", Index: -1},
				{Key: "containers", Index: 0},
				{Key: "securityContext", Index: -1},
				{Key: "privileged", Index: -1},
			},
		},
		{
			name:  "empty path",
			input: "",
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := pathparse.ParsePath(tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAnyToString(t *testing.T) {
	cases := []struct {
		name   string
		input  any
		want   string
		wantOK bool
	}{
		{name: "nil", input: nil, want: "null", wantOK: true},
		{name: "true", input: true, want: "true", wantOK: true},
		{name: "false", input: false, want: "false", wantOK: true},
		{name: "non-empty string", input: "nginx:latest", want: "nginx:latest", wantOK: true},
		{name: "empty string", input: "", want: `""`, wantOK: true},
		{name: "integer float64", input: float64(8080), want: "8080", wantOK: true},
		{name: "fractional float64", input: float64(3.14), want: "3.14", wantOK: true},
		{name: "int", input: int(42), want: "42", wantOK: true},
		{name: "int32", input: int32(1000), want: "1000", wantOK: true},
		{name: "int64", input: int64(99), want: "99", wantOK: true},
		{name: "uint", input: uint(7), want: "7", wantOK: true},
		{name: "uint32", input: uint32(8080), want: "8080", wantOK: true},
		{name: "uint64", input: uint64(65535), want: "65535", wantOK: true},
		{name: "json.Number integer", input: json.Number("3"), want: "3", wantOK: true},
		{name: "json.Number float", input: json.Number("1.5"), want: "1.5", wantOK: true},
		{name: "map renders as compact JSON", input: map[string]any{"k": "v"}, want: `{"k":"v"}`, wantOK: true},
		{name: "map with multiple keys is sorted", input: map[string]any{"b": 1, "a": 2}, want: `{"a":2,"b":1}`, wantOK: true},
		{name: "empty map renders as {}", input: map[string]any{}, want: "{}", wantOK: true},
		{name: "slice renders as compact JSON", input: []any{"a"}, want: `["a"]`, wantOK: true},
		{name: "slice of maps", input: []any{map[string]any{"name": "x"}}, want: `[{"name":"x"}]`, wantOK: true},
		{name: "empty slice renders as []", input: []any{}, want: "[]", wantOK: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := anyToString(tc.input)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestExtractValueAtPath(t *testing.T) {
	deploymentObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "nginx",
			"namespace": "default",
		},
		"spec": map[string]any{
			"securityContext": map[string]any{
				"runAsNonRoot": true,
			},
			"containers": []any{
				map[string]any{
					"name":  "main",
					"image": "nginx:latest",
					"securityContext": map[string]any{
						"privileged":               true,
						"allowPrivilegeEscalation": false,
					},
					"resources": map[string]any{
						"limits": map[string]any{
							"memory": "128Mi",
							"cpu":    float64(500),
						},
					},
					"ports": []any{
						map[string]any{"containerPort": float64(8080)},
						map[string]any{"containerPort": float64(9090)},
					},
				},
				map[string]any{
					"name":  "sidecar",
					"image": "envoy:v1",
					"securityContext": map[string]any{
						"privileged": false,
					},
				},
			},
		},
	}

	mapSliceObj := map[string]any{
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name":  "main",
					"image": "nginx:latest",
					"securityContext": map[string]any{
						"privileged": true,
					},
				},
				{
					"name":  "sidecar",
					"image": "envoy:v1",
				},
			},
		},
	}

	cases := []struct {
		name   string
		obj    map[string]any
		path   string
		want   string
		wantOK bool
	}{
		{
			name:   "top-level key",
			path:   "apiVersion",
			want:   "apps/v1",
			wantOK: true,
		},
		{
			name:   "nested key",
			path:   "metadata.name",
			want:   "nginx",
			wantOK: true,
		},
		{
			name:   "bool true",
			path:   "spec.securityContext.runAsNonRoot",
			want:   "true",
			wantOK: true,
		},
		{
			name:   "bool false",
			path:   "spec.containers[1].securityContext.privileged",
			want:   "false",
			wantOK: true,
		},
		{
			name:   "array index string",
			path:   "spec.containers[0].image",
			want:   "nginx:latest",
			wantOK: true,
		},
		{
			name:   "second array element",
			path:   "spec.containers[1].image",
			want:   "envoy:v1",
			wantOK: true,
		},
		{
			name:   "deeply nested string",
			path:   "spec.containers[0].resources.limits.memory",
			want:   "128Mi",
			wantOK: true,
		},
		{
			name:   "integer-valued float",
			path:   "spec.containers[0].resources.limits.cpu",
			want:   "500",
			wantOK: true,
		},
		{
			name:   "missing top-level key",
			path:   "status",
			want:   "",
			wantOK: false,
		},
		{
			name:   "missing nested key",
			path:   "spec.containers[0].securityContext.readOnlyRootFilesystem",
			want:   "",
			wantOK: false,
		},
		{
			name:   "out-of-range array index",
			path:   "spec.containers[9].image",
			want:   "",
			wantOK: false,
		},
		{
			name:   "path with = suffix stripped",
			path:   "spec.containers[0].securityContext.privileged=false",
			want:   "true",
			wantOK: true,
		},
		{
			name:   "path with leading dot",
			path:   ".metadata.namespace",
			want:   "default",
			wantOK: true,
		},
		{
			name:   "map value renders as compact JSON",
			path:   "spec.securityContext",
			want:   `{"runAsNonRoot":true}`,
			wantOK: true,
		},
		{
			name:   "nested map value renders as compact JSON",
			path:   "spec.containers[0].securityContext",
			want:   `{"allowPrivilegeEscalation":false,"privileged":true}`,
			wantOK: true,
		},
		{
			name:   "slice value renders as compact JSON",
			path:   "spec.containers[0].ports",
			want:   `[{"containerPort":8080},{"containerPort":9090}]`,
			wantOK: true,
		},
		{
			name:   "empty path",
			path:   "",
			want:   "",
			wantOK: false,
		},
		{
			name:   "empty object",
			obj:    map[string]any{},
			path:   "spec.containers[0].image",
			want:   "",
			wantOK: false,
		},
		{
			name:   "indexed path into []map[string]any",
			obj:    mapSliceObj,
			path:   "spec.containers[0].image",
			want:   "nginx:latest",
			wantOK: true,
		},
		{
			name:   "second index into []map[string]any",
			obj:    mapSliceObj,
			path:   "spec.containers[1].image",
			want:   "envoy:v1",
			wantOK: true,
		},
		{
			name:   "nested key after indexing []map[string]any",
			obj:    mapSliceObj,
			path:   "spec.containers[0].securityContext.privileged",
			want:   "true",
			wantOK: true,
		},
		{
			name:   "out-of-range index into []map[string]any",
			obj:    mapSliceObj,
			path:   "spec.containers[5].image",
			want:   "",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := deploymentObj
			if tc.obj != nil {
				obj = tc.obj
			}
			got, ok := extractValueAtPath(obj, tc.path)
			assert.Equal(t, tc.wantOK, ok, "ok mismatch")
			assert.Equal(t, tc.want, got, "value mismatch")
		})
	}
}

func TestIsSensitivePath(t *testing.T) {
	cases := []struct {
		name string
		kind string
		path string
		want bool
	}{
		{name: "Secret data key", kind: "Secret", path: "data.password", want: true},
		{name: "Secret data root", kind: "Secret", path: "data", want: true},
		{name: "Secret stringData key", kind: "Secret", path: "stringData.token", want: true},
		{name: "Secret stringData root", kind: "Secret", path: "stringData", want: true},
		{name: "Secret data with = suffix", kind: "Secret", path: "data.password=changed", want: true},
		{name: "Secret data with leading dot", kind: "Secret", path: ".data.password", want: true},
		{name: "Secret data with two leading dots", kind: "Secret", path: "..data.password", want: true},
		{name: "Secret stringData with three leading dots", kind: "Secret", path: "...stringData.token", want: true},
		{name: "Secret non-sensitive field", kind: "Secret", path: "metadata.name", want: false},
		{name: "Deployment data field", kind: "Deployment", path: "data.key", want: false},
		{name: "ConfigMap data field", kind: "ConfigMap", path: "data.config", want: false},
		{name: "empty kind", kind: "", path: "data.key", want: false},
		{name: "container env value", kind: "Deployment", path: "spec.template.spec.containers[0].env[1].value", want: true},
		{name: "initContainer env value", kind: "Pod", path: "spec.initContainers[0].env[0].value", want: true},
		{name: "container env name is not sensitive", kind: "Deployment", path: "spec.template.spec.containers[0].env[1].name", want: false},
		{name: "container env valueFrom is not a literal", kind: "Deployment", path: "spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.name", want: false},
		{name: "container envFrom secretRef is not a literal", kind: "Deployment", path: "spec.template.spec.containers[0].envFrom[0].secretRef.name", want: false},
		{name: "imagePullSecrets reference is not sensitive", kind: "Pod", path: "spec.imagePullSecrets[0].name", want: false},
		{name: "SecretVolumeSource settings are not sensitive", kind: "Pod", path: "spec.volumes[0].secret.defaultMode", want: false},
		{name: "CSI volume secret reference is not sensitive", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef.name", want: false},
		{name: "PersistentVolume CSI controller publish reference is visible", kind: "PersistentVolume", path: "spec.csi.controllerPublishSecretRef.name", want: false},
		{name: "PersistentVolume CSI node stage reference namespace is visible", kind: "PersistentVolume", path: "spec.csi.nodeStageSecretRef.namespace", want: false},
		{name: "PersistentVolume CSI node publish reference is visible", kind: "PersistentVolume", path: "spec.csi.nodePublishSecretRef.name", want: false},
		{name: "PersistentVolume CSI node publish reference namespace is visible", kind: "PersistentVolume", path: "spec.csi.nodePublishSecretRef.namespace", want: false},
		{name: "PersistentVolume CSI controller expand reference is visible", kind: "PersistentVolume", path: "spec.csi.controllerExpandSecretRef.name", want: false},
		{name: "PersistentVolume CSI node expand reference namespace is visible", kind: "PersistentVolume", path: "spec.csi.nodeExpandSecretRef.namespace", want: false},
		{name: "custom resource reusing a PersistentVolume CSI reference is redacted", kind: "MyCustomResource", path: "spec.csi.nodePublishSecretRef.name", want: true},
		{name: "off-schema PersistentVolume CSI reference is redacted", kind: "PersistentVolume", path: "spec.extension.csi.nodePublishSecretRef.name", want: true},
		{name: "PersistentVolume CSI reference field itself is redacted", kind: "PersistentVolume", path: "spec.csi.nodePublishSecretRef", want: true},
		{name: "PersistentVolume iSCSI secret reference name is visible", kind: "PersistentVolume", path: "spec.iscsi.secretRef.name", want: false},
		{name: "PersistentVolume iSCSI secret reference namespace is visible", kind: "PersistentVolume", path: "spec.iscsi.secretRef.namespace", want: false},
		{name: "PersistentVolume RBD secret reference name is visible", kind: "PersistentVolume", path: "spec.rbd.secretRef.name", want: false},
		{name: "PersistentVolume CephFS secret reference name is visible", kind: "PersistentVolume", path: "spec.cephfs.secretRef.name", want: false},
		{name: "PersistentVolume Cinder secret reference name is visible", kind: "PersistentVolume", path: "spec.cinder.secretRef.name", want: false},
		{name: "PersistentVolume FlexVolume secret reference name is visible", kind: "PersistentVolume", path: "spec.flexVolume.secretRef.name", want: false},
		{name: "PersistentVolume ScaleIO secret reference name is visible", kind: "PersistentVolume", path: "spec.scaleIO.secretRef.name", want: false},
		{name: "PersistentVolume StorageOS secret reference name is visible", kind: "PersistentVolume", path: "spec.storageos.secretRef.name", want: false},
		{name: "custom resource reusing PersistentVolume secretRef is redacted", kind: "MyCustomResource", path: "spec.iscsi.secretRef.name", want: true},
		{name: "off-schema PersistentVolume secretRef is redacted", kind: "PersistentVolume", path: "spec.extension.iscsi.secretRef.name", want: true},
		{name: "scalar at PersistentVolume secretRef is redacted", kind: "PersistentVolume", path: "spec.iscsi.secretRef", want: true},
		{name: "credential child inside PersistentVolume secretRef is redacted", kind: "PersistentVolume", path: "spec.iscsi.secretRef.password", want: true},
		// A malformed manifest can put a scalar credential where the schema
		// expects a reference object. These exemptions only excuse reference
		// paths, never a value stored directly at the field.
		{name: "scalar at SecretVolumeSource reference field is redacted", kind: "Pod", path: "spec.volumes[0].secret", want: true},
		{name: "credential child inside SecretVolumeSource is redacted", kind: "Pod", path: "spec.volumes[0].secret.password", want: true},
		{name: "scalar at projected secret source is redacted", kind: "Pod", path: "spec.volumes[0].projected.sources[0].secret", want: true},
		{name: "scalar at secretKeyRef reference is redacted", kind: "Deployment", path: "spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef", want: true},
		{name: "scalar at envFrom secretRef is redacted", kind: "Deployment", path: "spec.template.spec.containers[0].envFrom[0].secretRef", want: true},
		{name: "scalar at CSI volume reference is redacted", kind: "Pod", path: "spec.volumes[0].csi.nodePublishSecretRef", want: true},
		{name: "scalar at imagePullSecrets list entry is redacted", kind: "Pod", path: "spec.imagePullSecrets[0]", want: true},
		{name: "ConfigMap field literally named apiKey is caught", kind: "ConfigMap", path: "data.apiKey", want: true},
		{name: "Deployment field named password is caught regardless of kind", kind: "Deployment", path: "spec.auth.password", want: true},
		{name: "custom resource token field is caught", kind: "MyCustomResource", path: "spec.auth.token", want: true},
		{name: "snake_case db_password is caught after separator normalization", kind: "Deployment", path: "spec.env.db_password", want: true},
		{name: "uppercase API_KEY is caught case-insensitively", kind: "Deployment", path: "spec.API_KEY", want: true},
		{name: "clientSecret is caught", kind: "OAuthClient", path: "spec.clientSecret", want: true},
		{name: "nested credentials object is caught", kind: "DatabaseConfig", path: "spec.credentials.raw", want: true},
		{name: "nested token value under auth is caught", kind: "MyCustomResource", path: "spec.auth.token.value", want: true},
		{name: "custom resource reusing secretRef is still redacted", kind: "MyCustomResource", path: "spec.secretRef.name", want: true},
		{name: "ordinary field name is unaffected", kind: "Deployment", path: "spec.replicas", want: false},
		{name: "keyword is not a false positive for key/apikey", kind: "Deployment", path: "spec.keyword", want: false},
		// Regression: automountServiceAccountToken is a boolean toggle, not a
		// token value - "Token" is a genuine word in it, so it previously
		// matched the "token" pattern as a plain substring.
		{name: "automountServiceAccountToken boolean is not a token value", kind: "Pod", path: "spec.automountServiceAccountToken", want: false},
		{name: "automountServiceAccountToken is unaffected by case/separators", kind: "Pod", path: "spec.automount_service_account_token", want: false},
		{name: "serviceAccountToken projected volume source is not a token value", kind: "Pod", path: "spec.volumes[0].projected.sources[0].serviceAccountToken", want: false},
		{name: "secretName is a reference to a Secret object, not its value", kind: "Pod", path: "spec.volumes[0].secret.secretName", want: false},
		{name: "a field that is actually named token is still caught", kind: "MyCustomResource", path: "spec.auth.token", want: true},
		// Regression: the exceptions above are exceptions for specific
		// Kubernetes API fields, not for their names. A custom resource
		// reusing one of those names is free to store a real credential under
		// it, so it stays redacted - the exception is scoped to the kinds
		// whose schema defines the field and to the path it lives at.
		{name: "custom resource reusing serviceAccountToken is still redacted", kind: "MyCustomResource", path: "spec.serviceAccountToken", want: true},
		{name: "custom resource reusing secretName is still redacted", kind: "MyCustomResource", path: "spec.secretName", want: true},
		{name: "custom resource reusing automountServiceAccountToken is still redacted", kind: "MyCustomResource", path: "spec.automountServiceAccountToken", want: true},
		{name: "custom resource is not excused by borrowing the core path shape", kind: "MyCustomResource", path: "spec.volumes[0].projected.sources[0].serviceAccountToken", want: true},
		{name: "core kind is not excused off its documented path", kind: "Pod", path: "spec.serviceAccountToken", want: true},
		{name: "core kind is not excused for secretName outside a volume", kind: "Pod", path: "spec.containers[0].secretName", want: true},
		// The exceptions still hold where the schemas define them, and a
		// PodSpec field keeps its exception through pod-template nesting.
		{name: "automountServiceAccountToken through a pod template", kind: "Deployment", path: "spec.template.spec.automountServiceAccountToken", want: false},
		{name: "automountServiceAccountToken through a CronJob job template", kind: "CronJob", path: "spec.jobTemplate.spec.template.spec.automountServiceAccountToken", want: false},
		{name: "automountServiceAccountToken at the ServiceAccount root", kind: "ServiceAccount", path: "automountServiceAccountToken", want: false},
		{name: "tokenExpirationSeconds is a lifetime, not a token", kind: "Pod", path: "spec.volumes[0].projected.sources[0].serviceAccountToken.tokenExpirationSeconds", want: false},
		{name: "Ingress TLS secretName references a Secret by name", kind: "Ingress", path: "spec.tls[0].secretName", want: false},
		{name: "a field that is actually named secret is still caught", kind: "OAuthClient", path: "spec.secret", want: true},
		// Regression: an exception is pinned to the field's full canonical
		// parent path, not to a trailing fragment of it. The scanner reads
		// manifests without API schema admission, so a built-in kind can carry
		// a field at a path its schema never defines; matching the parents as a
		// suffix excused those, since the tail still read as PodSpec. They must
		// fail closed - this is a redaction boundary.
		{name: "off-schema PodSpec-shaped tail on a built-in kind is redacted", kind: "Pod", path: "spec.extension.spec.automountServiceAccountToken", want: true},
		{name: "off-schema projected-source tail on a built-in kind is redacted", kind: "Pod", path: "spec.extension.projected.sources[0].serviceAccountToken", want: true},
		{name: "off-schema secret-volume tail on a built-in kind is redacted", kind: "Pod", path: "spec.extension.volumes[0].secret.secretName", want: true},
		{name: "off-schema tokenExpirationSeconds on a built-in kind is redacted", kind: "Pod", path: "spec.extension.sources[0].serviceAccountToken.tokenExpirationSeconds", want: true},
		{name: "pod-template path on a kind without a pod template is redacted", kind: "Pod", path: "spec.template.spec.automountServiceAccountToken", want: true},
		{name: "Pod-shaped path on a workload kind is redacted", kind: "Deployment", path: "spec.automountServiceAccountToken", want: true},
		{name: "off-schema Ingress TLS tail is redacted", kind: "Ingress", path: "spec.extension.tls[0].secretName", want: true},
		{name: "ServiceAccount exception does not extend below the root", kind: "ServiceAccount", path: "spec.automountServiceAccountToken", want: true},
		// Regression: the schema makes volumes, sources and tls lists, so an
		// exception written for them only covers an indexed path. An
		// object-shaped path is a different field that extractValueAtPath
		// resolves perfectly well against a manifest carrying a map there, so
		// matching on keys alone handed it the list's exception.
		{name: "object-shaped volumes is not SecretVolumeSource", kind: "Pod", path: "spec.volumes.secret.secretName", want: true},
		{name: "object-shaped volumes and sources is not a projected token", kind: "Pod", path: "spec.volumes.projected.sources.serviceAccountToken", want: true},
		{name: "object-shaped sources is not a projected token", kind: "Pod", path: "spec.volumes[0].projected.sources.serviceAccountToken", want: true},
		{name: "object-shaped volumes is not a projected token", kind: "Pod", path: "spec.volumes.projected.sources[0].serviceAccountToken", want: true},
		{name: "object-shaped tokenExpirationSeconds parents are redacted", kind: "Pod", path: "spec.volumes.projected.sources.serviceAccountToken.tokenExpirationSeconds", want: true},
		{name: "object-shaped Ingress tls is not IngressTLS", kind: "Ingress", path: "spec.tls.secretName", want: true},
		{name: "object-shaped volumes through a pod template is redacted", kind: "Deployment", path: "spec.template.spec.volumes.secret.secretName", want: true},
		// The mirror of the above: a schema map reached with an index is just
		// as far off-schema as a schema list reached without one.
		{name: "indexed secret map is not SecretVolumeSource", kind: "Pod", path: "spec.volumes[0].secret[0].secretName", want: true},
		{name: "indexed projected map is not a projected token", kind: "Pod", path: "spec.volumes[0].projected[0].sources[0].serviceAccountToken", want: true},
		// An unsubstituted rule placeholder leaves pathparse.ParsePath with no index, so
		// it reads as unindexed and is redacted rather than excused.
		{name: "unresolved list placeholder is redacted", kind: "Pod", path: "spec.volumes[volume_ndx].secret.secretName", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isSensitivePath(tc.kind, tc.path))
		})
	}
}

func TestPersistentVolumeCSISecretReferenceVisibility(t *testing.T) {
	obj := map[string]any{
		"spec": map[string]any{
			"csi": map[string]any{
				"nodePublishSecretRef": map[string]any{
					"name":      "csi-secret",
					"namespace": "storage",
				},
			},
		},
	}
	resource := &mockResource{kind: "PersistentVolume", obj: obj}

	controlWith := func(path string) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{FailedPath: path}}},
			},
		}
	}
	for _, tc := range []struct{ path, want string }{
		{"spec.csi.nodePublishSecretRef.name", "csi-secret"},
		{"spec.csi.nodePublishSecretRef.namespace", "storage"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, " (current: "+tc.want+")", currentValueSuffix("PersistentVolume", obj, tc.path, false, nil))
			got := failedPathValues(controlWith(tc.path), resource)
			require.Len(t, got, 1)
			assert.Equal(t, tc.want, got[0].Value)
		})
	}
}

func TestScalarAtSecretReferenceLocationIsRedacted(t *testing.T) {
	scalarValue := "malformed-scalar-value"
	obj := map[string]any{
		"spec": map[string]any{
			"volumes": []any{
				map[string]any{"secret": scalarValue},
			},
		},
	}
	resource := &mockResource{kind: "Pod", obj: obj}
	control := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{{FailedPath: "spec.volumes[0].secret"}}},
		},
	}

	assert.Equal(t, " (current: "+redactedValue+")", currentValueSuffix("Pod", obj, "spec.volumes[0].secret", false, nil))
	got := failedPathValues(control, resource)
	assert.Empty(t, got, "a scalar at a reference-object location must not reach evidence")
}

func TestReferenceObjectAtSecretReferenceLocationIsShown(t *testing.T) {
	const (
		referencedName = "fixture-referenced-name"
		nestedValue    = "fixture-nested-value"
		registryName   = "fixture-registry-name"
	)
	obj := map[string]any{
		"spec": map[string]any{
			"volumes": []any{
				map[string]any{
					"secret": map[string]any{
						"secretName": referencedName,
						"password":   nestedValue,
					},
				},
			},
			"imagePullSecrets": []any{
				map[string]any{"name": registryName},
			},
		},
	}

	t.Run("object shows reference name and redacts credential child", func(t *testing.T) {
		got := currentValueSuffix("Pod", obj, "spec.volumes[0].secret", false, nil)
		assert.Contains(t, got, `"secretName":"`+referencedName+`"`)
		assert.Contains(t, got, `"password":"`+redactedValue+`"`)
		assert.NotContains(t, got, nestedValue)
	})

	t.Run("failedPathValues reports redacted object", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", obj: obj}
		control := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{FailedPath: "spec.volumes[0].secret"}}},
			},
		}
		got := failedPathValues(control, resource)
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Value, `"secretName":"`+referencedName+`"`)
		assert.Contains(t, got[0].Value, `"password":"`+redactedValue+`"`)
		assert.NotContains(t, got[0].Value, nestedValue)
	})

	t.Run("list of reference objects shows names", func(t *testing.T) {
		got := currentValueSuffix("Pod", obj, "spec.imagePullSecrets", false, nil)
		assert.Equal(t, ` (current: [{"name":"`+registryName+`"}])`, got)
	})
}

// TestMalformedReferenceValueIsRedacted covers manifests the API schema would
// reject at a reference location. The printer still reads them, so the
// whole-reference exemption must not print what the shape does not cover.
func TestMalformedReferenceValueIsRedacted(t *testing.T) {
	const malformed = "fixture-malformed-credential"
	podWith := func(secret any) *mockResource {
		return &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				"volumes": []any{map[string]any{"secret": secret}},
			},
		}}
	}
	control := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{{FailedPath: "spec.volumes[0].secret"}}},
		},
	}

	t.Run("map with an unexpected field redacts its value", func(t *testing.T) {
		obj := podWith(map[string]any{"raw": malformed}).obj
		got := currentValueSuffix("Pod", obj, "spec.volumes[0].secret", false, nil)
		assert.Contains(t, got, `"raw":"`+redactedValue+`"`)
		assert.NotContains(t, got, malformed)
		gotValues := failedPathValues(control, podWith(map[string]any{"raw": malformed}))
		require.Len(t, gotValues, 1)
		assert.NotContains(t, gotValues[0].Value, malformed)
	})

	t.Run("off-schema list is redacted", func(t *testing.T) {
		obj := podWith([]any{malformed}).obj
		assert.Equal(t, " (current: "+redactedValue+")", currentValueSuffix("Pod", obj, "spec.volumes[0].secret", false, nil))
		assert.Empty(t, failedPathValues(control, podWith([]any{malformed})))
	})

	t.Run("reference list element with an unexpected field redacts its value", func(t *testing.T) {
		obj := map[string]any{
			"spec": map[string]any{
				"imagePullSecrets": []any{map[string]any{"name": "fixture-registry-name", "raw": malformed}},
			},
		}
		got := currentValueSuffix("Pod", obj, "spec.imagePullSecrets", false, nil)
		assert.Contains(t, got, `"name":"fixture-registry-name"`)
		assert.Contains(t, got, `"raw":"`+redactedValue+`"`)
		assert.NotContains(t, got, malformed)
	})

	t.Run("secret volume source items are shown", func(t *testing.T) {
		obj := podWith(map[string]any{
			"secretName": "fixture-secret-name",
			"items":      []any{map[string]any{"key": "fixture-key", "path": "fixtures/fixture-key"}},
		}).obj
		got := currentValueSuffix("Pod", obj, "spec.volumes[0].secret", false, nil)
		assert.Contains(t, got, `"secretName":"fixture-secret-name"`)
		assert.Contains(t, got, `"key":"fixture-key"`)
		assert.NotContains(t, got, redactedValue)
	})
}

func TestPersistentVolumeNonCSISecretReferenceVisibility(t *testing.T) {
	const (
		referencedName = "fixture-pv-name"
		namespace      = "fixture-storage"
	)
	obj := map[string]any{
		"spec": map[string]any{
			"iscsi": map[string]any{
				"secretRef": map[string]any{
					"name":      referencedName,
					"namespace": namespace,
				},
			},
		},
	}
	resource := &mockResource{kind: "PersistentVolume", obj: obj}
	controlWith := func(path string) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{FailedPath: path}}},
			},
		}
	}

	for _, tc := range []struct{ path, want string }{
		{"spec.iscsi.secretRef.name", referencedName},
		{"spec.iscsi.secretRef.namespace", namespace},
	} {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, " (current: "+tc.want+")", currentValueSuffix("PersistentVolume", obj, tc.path, false, nil))
			got := failedPathValues(controlWith(tc.path), resource)
			require.Len(t, got, 1)
			assert.Equal(t, tc.want, got[0].Value)
		})
	}

	t.Run("scalar at PersistentVolume secretRef stays redacted", func(t *testing.T) {
		scalarValue := "fixture-malformed-scalar"
		scalarObj := map[string]any{
			"spec": map[string]any{
				"iscsi": map[string]any{"secretRef": scalarValue},
			},
		}
		scalarResource := &mockResource{kind: "PersistentVolume", obj: scalarObj}
		assert.Equal(t, " (current: "+redactedValue+")", currentValueSuffix("PersistentVolume", scalarObj, "spec.iscsi.secretRef", false, nil))
		assert.Empty(t, failedPathValues(controlWith("spec.iscsi.secretRef"), scalarResource))
	})
}

func TestEnrichedPathsForField(t *testing.T) {
	deploymentResource := &mockResource{
		kind: "Deployment",
		obj: map[string]any{
			"spec": map[string]any{
				"hostIPC": true,
			},
		},
	}
	ctrl := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Paths: []armotypes.PosturePaths{
					{ReviewPath: "spec.hostIPC"},
				},
			},
		},
	}

	t.Run("getPath selects ReviewPath", func(t *testing.T) {
		got := enrichedPathsForField(ctrl, deploymentResource, func(p armotypes.PosturePaths) string { return p.ReviewPath })
		require.Len(t, got, 1)
		assert.Equal(t, "spec.hostIPC (current: true)", got[0])
	})

	t.Run("empty obj produces bare path", func(t *testing.T) {
		emptyResource := &mockResource{kind: "Deployment", obj: map[string]any{}}
		got := enrichedPathsForField(ctrl, emptyResource, func(p armotypes.PosturePaths) string { return p.ReviewPath })
		require.Len(t, got, 1)
		assert.Equal(t, "spec.hostIPC", got[0])
	})

	t.Run("Secret data path is suppressed", func(t *testing.T) {
		secretResource := &mockResource{
			kind: "Secret",
			obj: map[string]any{
				"data": map[string]any{
					"password": "XXXXXX",
				},
			},
		}
		secretCtrl := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{ReviewPath: "data.password"}}},
			},
		}
		got := enrichedPathsForField(secretCtrl, secretResource, func(p armotypes.PosturePaths) string { return p.ReviewPath })
		require.Len(t, got, 1)
		assert.Equal(t, "data.password", got[0])
	})
}

func makeControlWithPaths(failedPaths, reviewPaths []string) *resourcesresults.ResourceAssociatedControl {
	var posturePaths []armotypes.PosturePaths
	for _, fp := range failedPaths {
		posturePaths = append(posturePaths, armotypes.PosturePaths{ReviewPath: fp})
	}
	for _, rp := range reviewPaths {
		posturePaths = append(posturePaths, armotypes.PosturePaths{ReviewPath: rp})
	}
	return &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: posturePaths},
		},
	}
}

type mockResource struct {
	kind      string
	name      string
	namespace string
	id        string
	obj       map[string]any
}

func (m *mockResource) GetObject() map[string]any   { return m.obj }
func (m *mockResource) GetApiVersion() string       { return "" }
func (m *mockResource) GetKind() string             { return m.kind }
func (m *mockResource) GetName() string             { return m.name }
func (m *mockResource) GetNamespace() string        { return m.namespace }
func (m *mockResource) GetID() string               { return m.id }
func (m *mockResource) GetWorkload() map[string]any { return m.obj }
func (m *mockResource) GetObjectType() workloadinterface.ObjectType {
	return workloadinterface.TypeUnknown
}

func (m *mockResource) SetNamespace(ns string)             { m.namespace = ns }
func (m *mockResource) SetName(name string)                { m.name = name }
func (m *mockResource) SetKind(kind string)                { m.kind = kind }
func (m *mockResource) SetWorkload(map[string]interface{}) {}
func (m *mockResource) SetObject(map[string]interface{})   {}
func (m *mockResource) SetApiVersion(string)               {}

func TestReviewPathsWithCurrentValues(t *testing.T) {
	obj := map[string]any{
		"spec": map[string]any{
			"automountServiceAccountToken": true,
		},
	}
	resource := &mockResource{kind: "Pod", obj: obj}

	t.Run("value extracted", func(t *testing.T) {
		ctrl := makeControlWithPaths(nil, []string{"spec.automountServiceAccountToken"})
		got := reviewPathsWithCurrentValues(ctrl, resource)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.automountServiceAccountToken (current: true)", got[0])
	})

	t.Run("missing path falls back", func(t *testing.T) {
		ctrl := makeControlWithPaths(nil, []string{"spec.serviceAccountName"})
		got := reviewPathsWithCurrentValues(ctrl, resource)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.serviceAccountName", got[0])
	})
}

func TestAssistedRemediationPathsWithCurrentValues(t *testing.T) {
	obj := map[string]any{
		"spec": map[string]any{
			"hostPID": true,
		},
	}
	resource := &mockResource{obj: obj}

	t.Run("failed path annotated, fix path unchanged", func(t *testing.T) {
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{
					Paths: []armotypes.PosturePaths{
						{ReviewPath: "spec.hostPID"},
						{FixPath: armotypes.FixPath{Path: "spec.hostPID", Value: "false"}},
					},
				},
			},
		}
		got := AssistedRemediationPathsWithCurrentValues(ctrl, resource)
		assert.Contains(t, got, "spec.hostPID=false")
		assert.Contains(t, got, "spec.hostPID (current: true)")
		assert.Len(t, got, 2)
	})

	t.Run("path shared by delete and review path is printed once", func(t *testing.T) {
		// reproduces rules such as C-0012 that assign the same path to both
		// DeletePath and FailedPath - the enriched failed path must not duplicate
		// the bare delete path for the same field
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{
					Paths: []armotypes.PosturePaths{
						{ReviewPath: "spec.hostPID", DeletePath: "spec.hostPID"},
					},
				},
			},
		}
		got := AssistedRemediationPathsWithCurrentValues(ctrl, resource)
		assert.Equal(t, []string{"spec.hostPID"}, got)
	})
}

func TestAssistedRemediationPathsWithCurrentValuesRedacts(t *testing.T) {
	pod := &mockResource{kind: "Pod", name: "app", obj: map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app"},
		"spec": map[string]any{"containers": []any{map[string]any{
			"name": "app", "args": []any{"--password=super-secret-cli-pass"},
		}}},
	}}
	secret := &mockResource{kind: "Secret", name: "db-creds", obj: map[string]any{
		"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "db-creds"},
		"data": map[string]any{"password": "test-secret-data-value"},
	}}

	t.Run("credential in a command-line argument", func(t *testing.T) {
		ctrl := makeControlWithPaths(nil, []string{"spec.containers[0].args[0]"})
		got := AssistedRemediationPathsWithCurrentValues(ctrl, pod)
		require.NotEmpty(t, got)
		assert.Equal(t, AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, pod, false), got)
		assert.Equal(t, []string{"spec.containers[0].args[0] (current: --password=" + redactedValue + ")"}, got)
	})

	t.Run("fix value on a Secret's data", func(t *testing.T) {
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Paths: []armotypes.PosturePaths{
					{FixPath: armotypes.FixPath{Path: "data.password", Value: "new-plaintext-password"}},
					{ReviewPath: "data.password"},
				},
			}},
		}
		got := AssistedRemediationPathsWithCurrentValues(ctrl, secret)
		require.NotEmpty(t, got)
		assert.Equal(t, AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, secret, false), got)
		assert.Contains(t, got, "data.password="+redactedValue)
		joined := strings.Join(got, "\n")
		assert.NotContains(t, joined, "new-plaintext-password")
		assert.NotContains(t, joined, "test-secret-data-value")
	})

	t.Run("nil control or resource", func(t *testing.T) {
		ctrl := makeControlWithPaths(nil, []string{"spec.hostPID"})
		assert.Nil(t, AssistedRemediationPathsWithCurrentValues(nil, pod))
		assert.NotPanics(t, func() {
			assert.Equal(t, []string{"spec.hostPID"}, AssistedRemediationPathsWithCurrentValues(ctrl, nil))
		})
	})

	t.Run("nil resource hides every fix value", func(t *testing.T) {
		// Without the resource its kind is unknown, so data.password cannot be
		// told apart from a Secret's data.
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Paths: []armotypes.PosturePaths{
					{FixPath: armotypes.FixPath{Path: "data.password", Value: "new-plaintext-password"}},
					{FixPath: armotypes.FixPath{Path: "spec.hostPID", Value: "false"}},
					{ReviewPath: "spec.hostNetwork"},
				},
			}},
		}
		assert.Equal(t, []string{
			"data.password=" + redactedValue,
			"spec.hostPID=" + redactedValue,
			"spec.hostNetwork",
		}, AssistedRemediationPathsWithCurrentValues(ctrl, nil))
		assert.Contains(t, AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, nil, true),
			"data.password=new-plaintext-password", "--show-secrets still shows the value")
	})

	t.Run("credential in a command-line fix value", func(t *testing.T) {
		withArgs := &mockResource{kind: "Pod", name: "app", obj: map[string]any{
			"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app"},
			"spec": map[string]any{"containers": []any{map[string]any{
				"name": "app", "args": []any{"--password", "old-value", "--verbose"},
			}}},
		}}
		fix := func(path, value string) *resourcesresults.ResourceAssociatedControl {
			return &resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{Path: path, Value: value}}},
				}},
			}
		}
		cases := []struct {
			name, path, value, want string
		}{
			{"flag and value in one element", "spec.containers[0].args[2]", "--password=new-secret-value",
				"spec.containers[0].args[2]=--password=" + redactedValue},
			{"value after a bare credential flag", "spec.containers[0].args[1]", "new-secret-value",
				"spec.containers[0].args[1]=" + redactedValue},
			{"value appended after the list", "spec.containers[0].args[3]", "--token=new-secret-value",
				"spec.containers[0].args[3]=--token=" + redactedValue},
			{"list not in the resource", "spec.initContainers[0].args[0]", "--api-key=new-secret-value",
				"spec.initContainers[0].args[0]=--api-key=" + redactedValue},
			{"ordinary argument is kept", "spec.containers[0].args[2]", "--log-level=debug",
				"spec.containers[0].args[2]=--log-level=debug"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := AssistedRemediationPathsWithCurrentValues(fix(tc.path, tc.value), withArgs)
				assert.Equal(t, []string{tc.want}, got)
				shown := AssistedRemediationPathsWithCurrentValuesFiltered(fix(tc.path, tc.value), withArgs, true)
				assert.Equal(t, []string{tc.path + "=" + tc.value}, shown, "--show-secrets still shows the value")
			})
		}
	})
}

func TestAssistedRemediationPathsWithCurrentValuesFiltered(t *testing.T) {
	secretObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"data": map[string]any{
			"password": "test-value-for-testing",
		},
	}
	normalObj := map[string]any{
		"spec": map[string]any{
			"hostPID": true,
			"containers": []any{
				map[string]any{
					"securityContext": map[string]any{
						"privileged": true,
					},
				},
			},
		},
	}

	t.Run("non-secret path with showSecrets=false shows value", func(t *testing.T) {
		resource := &mockResource{obj: normalObj, kind: "Pod"}
		ctrl := makeControlWithPaths([]string{"spec.hostPID"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.hostPID (current: true)", got[0])
	})

	t.Run("secret path with showSecrets=false is redacted", func(t *testing.T) {
		resource := &mockResource{obj: secretObj, kind: "Secret"}
		ctrl := makeControlWithPaths([]string{"data.password"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
		require.Len(t, got, 1)
		assert.Equal(t, "data.password (current: "+redactedValue+")", got[0])
		assert.NotContains(t, got[0], "test-value-for-testing")
	})

	t.Run("secret path with showSecrets=true shows actual value", func(t *testing.T) {
		resource := &mockResource{obj: secretObj, kind: "Secret"}
		ctrl := makeControlWithPaths([]string{"data.password"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, true)
		require.Len(t, got, 1)
		assert.Equal(t, "data.password (current: test-value-for-testing)", got[0])
	})

	t.Run("showSecrets=true extracts non-secret values same as unfiltered", func(t *testing.T) {
		// for non-secret paths, showSecrets=true and the unfiltered variant
		// both extract the current value — result must be identical
		resource := &mockResource{obj: normalObj, kind: "Pod"}
		ctrl := makeControlWithPaths([]string{"spec.containers[0].securityContext.privileged"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, true)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.containers[0].securityContext.privileged (current: true)", got[0])
	})

	t.Run("container env value with showSecrets=false is redacted", func(t *testing.T) {
		resource := &mockResource{
			kind: "Deployment",
			obj: map[string]any{
				"spec": map[string]any{
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{
									"env": []any{
										map[string]any{"name": "LOG_LEVEL", "value": "debug"},
										map[string]any{"name": "DB_PASSWORD", "value": "s3cret"},
									},
								},
							},
						},
					},
				},
			},
		}
		ctrl := makeControlWithPaths([]string{"spec.template.spec.containers[0].env[1].value"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.template.spec.containers[0].env[1].value (current: "+redactedValue+")", got[0])
		assert.NotContains(t, got[0], "s3cret")
	})

	t.Run("nested credential ancestor with showSecrets=false is redacted", func(t *testing.T) {
		resource := &mockResource{
			kind: "DatabaseConfig",
			obj: map[string]any{
				"spec": map[string]any{
					"credentials": map[string]any{"raw": "top-secret-db-token-999"},
				},
			},
		}
		ctrl := makeControlWithPaths([]string{"spec.credentials.raw"}, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.credentials.raw (current: "+redactedValue+")", got[0])
		assert.NotContains(t, got[0], "top-secret-db-token-999")
	})

	t.Run("empty paths returns nil", func(t *testing.T) {
		resource := &mockResource{obj: normalObj, kind: "Pod"}
		ctrl := makeControlWithPaths(nil, nil)
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
		assert.Nil(t, got)
	})
}

// TestFailedPathValuesObjectShapedSafeFields pins the output boundary the
// safe-field exceptions sit behind. isSensitivePath deciding a path is safe is
// only half the story: failedPathValues then resolves that path and publishes
// the value as Evidence. extractValueAtPath walks an unindexed segment straight
// through a map, so an off-schema object where the schema defines a list
// resolves perfectly well - and if the exception written for the list-shaped
// field covered it too, the value would reach output unredacted.
func TestFailedPathValuesObjectShapedSafeFields(t *testing.T) {
	// Fixture values are named rather than inlined into the objects below.
	// Every fixture here is deliberately built around a credential-shaped key,
	// which is exactly the shape gosec's G101 reports when the value beside it
	// is a string literal. These are test data standing in for a value, not
	// credentials, and naming them keeps that legible without a nolint.
	const (
		offSchemaValue = "fixture-value-that-must-not-be-published"
		onSchemaValue  = "fixture-referenced-object-name"
	)

	controlWithFailedPath := func(path string) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{FailedPath: path}}},
			},
		}
	}

	t.Run("object-shaped volumes does not reach Evidence", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				// PodSpec.volumes is a list; this manifest carries a map, so
				// this is not SecretVolumeSource.secretName at all.
				"volumes": map[string]any{
					"secret": map[string]any{"secretName": offSchemaValue},
				},
			},
		}}
		got := failedPathValues(controlWithFailedPath("spec.volumes.secret.secretName"), resource)
		assert.Empty(t, got, "an off-schema object-shaped path must be redacted, not published as Evidence")
	})

	t.Run("object-shaped projected sources does not reach Evidence", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				"volumes": map[string]any{
					"projected": map[string]any{
						"sources": map[string]any{"serviceAccountToken": offSchemaValue},
					},
				},
			},
		}}
		got := failedPathValues(controlWithFailedPath("spec.volumes.projected.sources.serviceAccountToken"), resource)
		assert.Empty(t, got, "an off-schema object-shaped path must be redacted, not published as Evidence")
	})

	t.Run("object-shaped Ingress tls does not reach Evidence", func(t *testing.T) {
		resource := &mockResource{kind: "Ingress", obj: map[string]any{
			"spec": map[string]any{
				"tls": map[string]any{"secretName": offSchemaValue},
			},
		}}
		got := failedPathValues(controlWithFailedPath("spec.tls.secretName"), resource)
		assert.Empty(t, got, "an off-schema object-shaped path must be redacted, not published as Evidence")
	})

	// The exception still has to work where the schema actually defines it,
	// or this would be a fix by way of redacting everything.
	t.Run("canonical indexed SecretVolumeSource still resolves", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				"volumes": []any{
					map[string]any{"secret": map[string]any{"secretName": onSchemaValue}},
				},
			},
		}}
		got := failedPathValues(controlWithFailedPath("spec.volumes[0].secret.secretName"), resource)
		require.Len(t, got, 1)
		assert.Equal(t, onSchemaValue, got[0].Value)
	})
}

// Evidence must report an integer exactly as the captured object holds it.
// Normalizing the object through encoding/json's default decoding turns every
// number into a float64, which cannot represent integers above 2^53.
func TestFailedPathValuesPreservesLargeIntegers(t *testing.T) {
	const generation = int64(9007199254740993) // 2^53 + 1
	newResource := func() *mockResource {
		return &mockResource{kind: "Deployment", obj: map[string]any{
			"metadata": map[string]any{"generation": generation},
		}}
	}
	for name, entry := range map[string]armotypes.PosturePaths{
		"FailedPath": {FailedPath: "metadata.generation"},
		"DeletePath": {DeletePath: "metadata.generation"},
		"ReviewPath": {ReviewPath: "metadata.generation"},
	} {
		t.Run(name, func(t *testing.T) {
			control := &resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Paths: []armotypes.PosturePaths{entry}},
				},
			}
			got := failedPathValues(control, newResource())
			assert.Equal(t, []PathValue{{Path: "metadata.generation", Value: "9007199254740993"}}, got)
		})
	}

	t.Run("inside an aggregate", func(t *testing.T) {
		control := &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{ReviewPath: "metadata"}}},
			},
		}
		got := failedPathValues(control, newResource())
		assert.Equal(t, []PathValue{{Path: "metadata", Value: `{"generation":9007199254740993}`}}, got)
	})
}

// A rule can point at a whole object or list (regolibrary's
// alert-any-hostpath reports the whole volume, spec.volumes[N]). Evidence then
// serializes everything below that path, so a credential-shaped descendant
// must be redacted even though the path the rule named is not itself
// sensitive.
func TestFailedPathValuesRedactsSensitiveDescendants(t *testing.T) {
	const placeholder = "review-placeholder"

	controlWith := func(entry armotypes.PosturePaths) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{entry}},
			},
		}
	}
	podWithVolume := func() *mockResource {
		return &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				"volumes": []any{
					map[string]any{
						"name":     "host",
						"hostPath": map[string]any{"path": "/tmp"},
						"apiKey":   placeholder,
					},
				},
			},
		}}
	}

	for name, entry := range map[string]armotypes.PosturePaths{
		"DeletePath": {DeletePath: "spec.volumes[0]"},
		"ReviewPath": {ReviewPath: "spec.volumes[0]"},
		"FailedPath": {FailedPath: "spec.volumes[0]"},
		"unindexed":  {DeletePath: "spec.volumes"},
		"ancestor":   {DeletePath: "spec"},
	} {
		t.Run(name, func(t *testing.T) {
			got := failedPathValues(controlWith(entry), podWithVolume())
			require.Len(t, got, 1)
			assert.NotContains(t, got[0].Value, placeholder)
			assert.Contains(t, got[0].Value, `"apiKey":"[redacted]"`)
			// the rest of the volume is still reported
			assert.Contains(t, got[0].Value, `"hostPath":{"path":"/tmp"}`)
		})
	}

	t.Run("container env value under a container path", func(t *testing.T) {
		resource := &mockResource{kind: "Deployment", obj: map[string]any{
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
				"containers": []any{map[string]any{
					"name": "app",
					"env":  []any{map[string]any{"name": "PLAIN", "value": placeholder}},
				}},
			}}},
		}}
		got := failedPathValues(controlWith(armotypes.PosturePaths{ReviewPath: "spec.template.spec.containers[0]"}), resource)
		require.Len(t, got, 1)
		assert.NotContains(t, got[0].Value, placeholder)
		assert.Contains(t, got[0].Value, `"name":"PLAIN"`)
	})

	t.Run("Secret data under the object root", func(t *testing.T) {
		resource := &mockResource{kind: "Secret", obj: map[string]any{
			"data":     map[string]any{"username": placeholder},
			"metadata": map[string]any{"name": "s"},
		}}
		got := failedPathValues(controlWith(armotypes.PosturePaths{ReviewPath: "data"}), resource)
		assert.Empty(t, got, "the data path itself is sensitive")
	})

	// A descendant is classified exactly as the same path named directly
	// would be, so the safe-field exceptions still apply below an aggregate.
	t.Run("safe-field exception still applies below an aggregate", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", obj: map[string]any{
			"spec": map[string]any{
				"automountServiceAccountToken": true,
				"hostPID":                      true,
			},
		}}
		require.False(t, isSensitivePath("Pod", "spec.automountServiceAccountToken"))
		got := failedPathValues(controlWith(armotypes.PosturePaths{ReviewPath: "spec"}), resource)
		require.Len(t, got, 1)
		assert.Equal(t, `{"automountServiceAccountToken":true,"hostPID":true}`, got[0].Value)
	})
}

func TestAssistedRemediationPathsWithCurrentValuesFiltered_LazyNormalization(t *testing.T) {
	t.Run("skips normalization when there are no ReviewPaths", func(t *testing.T) {
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0041",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name: "test-rule",
				Paths: []armotypes.PosturePaths{
					{
						FixPath:    armotypes.FixPath{Path: "spec.template.spec.hostNetwork", Value: "false"},
						DeletePath: "spec.template.spec.hostPID",
					},
				},
			}},
		}

		for _, showSecrets := range []bool{false, true} {
			counted := &countingWorkload{IMetadata: deleteValuesDeployment()}
			got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, counted, showSecrets)
			assert.Equal(t, 0, counted.getObjectCalls, "showSecrets=%v", showSecrets)
			assert.Equal(t, []string{
				"spec.template.spec.hostNetwork=false",
				"spec.template.spec.hostPID",
			}, got)
		}
	})

	t.Run("normalizes once across multiple ReviewPaths", func(t *testing.T) {
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0041",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name: "test-rule",
				Paths: []armotypes.PosturePaths{
					{ReviewPath: "spec.template.spec.hostNetwork"},
					{ReviewPath: "spec.template.spec.containers[0].image"},
					{ReviewPath: "spec.template.spec.nonExistent"},
				},
			}},
		}

		counted := &countingWorkload{IMetadata: deleteValuesDeployment()}
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, counted, false)
		assert.Equal(t, 1, counted.getObjectCalls)
		assert.Equal(t, []string{
			"spec.template.spec.hostNetwork (current: true)",
			"spec.template.spec.containers[0].image (current: nginx:1)",
			"spec.template.spec.nonExistent",
		}, got)
	})

	t.Run("preserves showSecrets and preserved values", func(t *testing.T) {
		ctrl := &resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0012",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name: "test-rule",
				Paths: []armotypes.PosturePaths{
					{ReviewPath: "spec.template.spec.hostNetwork"},
					{ReviewPath: "spec.template.spec.containers[0].env[0].value"},
				},
			}},
		}
		preserved := map[string]string{
			"spec.template.spec.containers[0].env[0].value": "secret-val",
		}

		counted := &countingWorkload{IMetadata: deleteValuesDeployment()}
		got := AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, counted, true, preserved)
		assert.Equal(t, 1, counted.getObjectCalls)
		assert.Equal(t, []string{
			"spec.template.spec.hostNetwork (current: true)",
			"spec.template.spec.containers[0].env[0].value (current: secret-val)",
		}, got)
	})

	t.Run("enrichedPathsForField skips normalization when there are no non-sensitive ReviewPaths", func(t *testing.T) {
		ctrlNoReview := &resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0041",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name:  "test-rule",
				Paths: []armotypes.PosturePaths{{DeletePath: "spec.template.spec.hostPID"}},
			}},
		}
		counted := &countingWorkload{IMetadata: deleteValuesDeployment()}
		assert.Nil(t, reviewPathsWithCurrentValues(ctrlNoReview, counted))
		assert.Equal(t, 0, counted.getObjectCalls)

		ctrlSensitive := &resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0012",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name:  "test-rule",
				Paths: []armotypes.PosturePaths{{ReviewPath: "spec.template.spec.containers[0].env[0].value"}},
			}},
		}
		countedSensitive := &countingWorkload{IMetadata: deleteValuesDeployment()}
		assert.Equal(t, []string{"spec.template.spec.containers[0].env[0].value"}, reviewPathsWithCurrentValues(ctrlSensitive, countedSensitive))
		assert.Equal(t, 0, countedSensitive.getObjectCalls)
	})
}

func BenchmarkAssistedRemediationPathsFiltered_NoReviewPaths(b *testing.B) {
	resource := deleteValuesDeployment()
	ctrl := &resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0041",
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Name: "test-rule",
			Paths: []armotypes.PosturePaths{
				{
					FixPath:    armotypes.FixPath{Path: "spec.template.spec.hostNetwork", Value: "false"},
					DeletePath: "spec.template.spec.hostPID",
				},
			},
		}},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = AssistedRemediationPathsWithCurrentValuesFiltered(ctrl, resource, false)
	}
}

func TestRelatedCommandLineFixes(t *testing.T) {
	const args = "spec.containers[0].args"
	const command = "spec.containers[0].command"
	const other = "spec.containers[1].args"
	pod := &mockResource{kind: "Pod", obj: map[string]any{"spec": map[string]any{"containers": []any{
		map[string]any{"args": []any{"--verbose", "old"}, "command": []any{"--password", "old"}},
		map[string]any{"args": []any{"--verbose", "old"}},
	}}}}
	fix := func(path, value string) armotypes.PosturePaths {
		return armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: path, Value: value}}
	}
	flag := fix(args+"[0]", "--password")
	ordinary := fix(args+"[0]", "--format")
	t.Run("flag and value in one rule", func(t *testing.T) {
		control := &resourcesresults.ResourceAssociatedControl{ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{flag, fix(args+"[1]", "synthetic-secret")}},
		}}
		got := AssistedRemediationPathsWithCurrentValues(control, pod)
		t.Logf("rendered fixes: %q", got)
		assert.Equal(t, []string{args + "[0]=--password", args + "[1]=" + redactedValue}, got)
	})

	for _, tc := range []struct {
		name, path string
		related    []armotypes.PosturePaths
		hide       bool
	}{
		{"new credential flag", args + "[1]", []armotypes.PosturePaths{flag}, true},
		{"ordinary flag", args + "[1]", []armotypes.PosturePaths{ordinary}, false},
		{"conflicting proposals", args + "[1]", []armotypes.PosturePaths{flag, ordinary}, true},
		{"original flag still applies", command + "[1]", []armotypes.PosturePaths{fix(command+"[0]", "--format")}, true},
		{"different container", other + "[1]", []armotypes.PosturePaths{flag}, false},
		{"equivalent path", args + "[1]", []armotypes.PosturePaths{fix("spec.containers[0]['args'][0]", "--token")}, true},
		{"whole list replacement", args + "[1]", []armotypes.PosturePaths{fix(args, `["--token"]`)}, true},
		{"missing predecessor", args + "[4]", nil, true},
		{"appended command pair", command + "[3]", []armotypes.PosturePaths{fix(command+"[2]", "--token")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := &resourcesresults.ResourceAssociatedControl{ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{fix(tc.path, "synthetic-value")}},
				{Paths: tc.related},
			}}
			want := "synthetic-value"
			if tc.hide {
				want = redactedValue
			}
			got := AssistedRemediationPathsWithCurrentValues(control, pod)
			assert.Equal(t, tc.path+"="+want, got[0])
			shown := AssistedRemediationPathsWithCurrentValuesFiltered(control, pod, true)
			assert.Equal(t, tc.path+"=synthetic-value", shown[0])
		})
	}
}
