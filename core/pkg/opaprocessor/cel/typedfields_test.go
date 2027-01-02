package cel

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A policy must read a built-in kind exactly as the apiserver's typed decoding
// leaves it: an empty omitempty field is gone, and a struct is there even when the
// manifest leaves it out.
func TestNormalizeNullFieldsWholeObjectMatchesTypedDecoding(t *testing.T) {
	for name, manifest := range map[string]string{
		"omitted structs": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}]}}`,
		"empty maps and lists": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{},"annotations":{}},
			"spec":{"volumes":[],"nodeSelector":{},"containers":[{"name":"c","image":"i","args":[],"env":[],"resources":{"limits":{},"requests":{}}}]}}`,
		"zero scalars": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":""},
			"spec":{"hostNetwork":false,"hostPID":true,"priority":0,"containers":[{"name":"c","image":"","stdin":false,"ports":[{"containerPort":80,"hostPort":0}]}]}}`,
		"set pointers stay": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},
			"spec":{"automountServiceAccountToken":false,"securityContext":{},"volumes":[{"name":"v","emptyDir":{}}],
			"containers":[{"name":"c","image":"i","securityContext":{"privileged":false,"runAsUser":0,"capabilities":{"drop":[]}}}]}}`,
		"empty map entries stay": `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"k":""}}`,
		"deployment":             `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":0,"selector":{"matchLabels":{}},"template":{"spec":{"containers":[{"name":"c","image":"i"}]}}}}`,
		"network policy":         `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"n"},"spec":{"ingress":[{}],"egress":[]}}`,
		"service":                `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"selector":{},"ports":[{"port":80,"targetPort":80}]}}`,
		"empty rules":            `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r"},"rules":[]}`,
		"daemonset":              `{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"d"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i"}]}}}}`,
		"statefulset": `{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"s"},"spec":{"serviceName":"s","selector":{"matchLabels":{"a":"b"}},
			"template":{"spec":{"containers":[{"name":"c","image":"i"}]}},"volumeClaimTemplates":[{"metadata":{"name":"v"},"spec":{"accessModes":["ReadWriteOnce"]}}]}}`,
		"pod disruption budget": `{"apiVersion":"policy/v1","kind":"PodDisruptionBudget","metadata":{"name":"p"},"spec":{"selector":{"matchLabels":{"a":"b"}}}}`,
		"namespace":             `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"n","labels":{}}}`,
		"empty bytes": `{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingWebhookConfiguration","metadata":{"name":"w"},
			"webhooks":[{"name":"a.b.c","clientConfig":{"url":"https://x","caBundle":""},"sideEffects":"None","admissionReviewVersions":["v1"]}]}`,
		"empty block becomes empty after its nulls go": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":null}}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, typedDecode(t, manifest), normalizeNullFields(rawManifest(t, manifest)))

			// A loader may hold numbers as json.Number.
			wantJSON, err := json.Marshal(typedDecode(t, manifest))
			require.NoError(t, err)
			gotJSON, err := json.Marshal(normalizeNullFields(rawManifestWithNumbers(t, manifest)))
			require.NoError(t, err)
			assert.JSONEq(t, string(wantJSON), string(gotJSON))
		})
	}
}

// The apiserver rejects a Service port without a port number, so the field must
// not read as 0. A left-out targetPort defaults to the port, not to 0.
func TestNormalizeNullFieldsDoesNotInventLeftOutValues(t *testing.T) {
	out := normalizeNullFields(rawManifest(t, `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"ports":[{"name":"web"}]}}`))
	ports, ok := lookup(out, []string{"spec", "ports"})
	require.True(t, ok)
	assert.Equal(t, []any{map[string]any{"name": "web"}}, ports)
}

// The schema of a custom resource decides what an empty block means, so it
// stays as written.
func TestNormalizeNullFieldsKeepsEmptyBlocksOfCustomResources(t *testing.T) {
	manifest := `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"w","labels":{}},"spec":{"limits":{},"on":false}}`
	assert.Equal(t, rawManifest(t, manifest), normalizeNullFields(rawManifest(t, manifest)))
}

func TestNormalizeNullFieldsDoesNotMutateEmptyBlocks(t *testing.T) {
	manifest := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{}},"spec":{"hostNetwork":false,"containers":[{"name":"c","image":"i"}]}}`
	in := rawManifest(t, manifest)
	normalizeNullFields(in)
	assert.Equal(t, rawManifest(t, manifest), in)
}

// The three policies of issue #7966, with the verdicts a cluster gives.
func TestPoliciesSeeEmptyAndOmittedBlocksLikeAdmission(t *testing.T) {
	const (
		limitsRequired = "object.spec.containers.all(c, has(c.resources.limits))"
		labelsRequired = "has(object.metadata.labels)"
		cpuLimitMax    = "object.spec.containers.all(c, !has(c.resources.limits) || !('cpu' in c.resources.limits) || quantity(c.resources.limits.cpu).compareTo(quantity('2')) <= 0)"
	)
	for name, tc := range map[string]struct {
		labels, resources, expr string
		want                    bool
	}{
		"empty limits":               {`{"a":"b"}`, `,"resources":{"limits":{}}`, limitsRequired, false},
		"limits set":                 {`{"a":"b"}`, `,"resources":{"limits":{"cpu":"1"}}`, limitsRequired, true},
		"empty labels":               {`{}`, ``, labelsRequired, false},
		"labels set":                 {`{"a":"b"}`, ``, labelsRequired, true},
		"no resources":               {`{"a":"b"}`, ``, cpuLimitMax, true},
		"limit above the maximum":    {`{"a":"b"}`, `,"resources":{"limits":{"cpu":"3"}}`, cpuLimitMax, false},
		"no resources has no limits": {`{"a":"b"}`, ``, limitsRequired, false},
	} {
		t.Run(name, func(t *testing.T) {
			pod := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"n","labels":`+tc.labels+`},"spec":{"containers":[{"name":"c","image":"i"`+tc.resources+`}]}}`)
			e, err := NewEvaluator()
			require.NoError(t, err)
			results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil, []Validation{{Expression: tc.expr}})
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			assert.Equal(t, tc.want, results[0].Passed)
		})
	}
}

// Path derivation empties the lists it is not testing. Those must stay in the
// object: without spec.initContainers the unguarded concatenation is an error,
// and the failing container would get no path.
func TestViolationPathsKeepEmptiedOptionalLists(t *testing.T) {
	pod := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"n"},"spec":{
		"initContainers":[{"name":"init","image":"i","securityContext":{"privileged":false}}],
		"containers":[{"name":"good","image":"i","securityContext":{"privileged":false}},{"name":"bad","image":"i","securityContext":{"privileged":true}}]}}`)
	e, err := NewEvaluator()
	require.NoError(t, err)
	results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil,
		[]Validation{{Expression: "(object.spec.containers + object.spec.initContainers).all(c, c.securityContext.privileged == false)"}})
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	assert.Equal(t, []PathHint{{Path: "spec.containers[1].securityContext.privileged", Value: "false"}}, results[0].Paths)
}
