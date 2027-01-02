package cel

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/resource"
)

func podWithMemoryLimit(memory string) string {
	return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"memory":` + strconv.Quote(memory) + `}}}]}}`
}

func memoryLimit(t *testing.T, obj map[string]any) any {
	t.Helper()
	v, ok := valueAt(obj, []any{"spec", "containers", 0, "resources", "limits", "memory"})
	require.True(t, ok)
	return v
}

// A policy that compares the text of a quantity must agree with admission,
// which only ever sees the canonical string.
func TestDirectStringComparisonOfQuantitiesMatchesAdmission(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)
	for _, tc := range []struct{ written, admitted string }{
		{"1000m", "1"},
		{"1024Mi", "1Gi"},
		{"0.5", "500m"},
		{"1.5Gi", "1536Mi"},
		{"1000M", "1G"},
		{"1000e3", "1e6"},
		{"0.5E", "500P"},
		{"0.5Ei", "512Pi"},
		{" 1 ", "1"},
		{"500m", "500m"},
	} {
		t.Run(tc.written, func(t *testing.T) {
			manifest := podWithMemoryLimit(tc.written)
			require.Equal(t, tc.admitted, memoryLimit(t, typedDecode(t, manifest)), "what admission sees")
			results, err := e.EvaluateOnObject(context.Background(), rawManifest(t, manifest), nil, nil, nil, []Validation{
				{Expression: fmt.Sprintf("object.spec.containers[0].resources.limits.memory == %q", tc.admitted)},
			})
			require.NoError(t, err)
			require.Len(t, results, 1)
			assert.NoError(t, results[0].Err)
			assert.Truef(t, results[0].Passed, "written as %q, admission compares %q", tc.written, tc.admitted)
		})
	}
}

// Quantities are found by their Go type, so they are canonical under any
// built-in kind, and a string that only looks like one is not touched.
func TestStringQuantitiesOfBuiltinKindsMatchTypedDecoding(t *testing.T) {
	for name, manifest := range map[string]string{
		"pod": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"cpu":"1000m"},"annotations":{"memory":"1024Mi"}},"spec":{
			"overhead":{"cpu":"1000m"},
			"containers":[{"name":"a","image":"i","args":["1000m"],"env":[{"name":"CPU","value":"1000m"}],"resources":{"limits":{"cpu":"2000m","memory":"2048Mi"},"requests":{"cpu":"0.1"}}}],
			"initContainers":[{"name":"i","image":"i","resources":{"limits":{"cpu":"1000m"}}}],
			"volumes":[{"name":"v","emptyDir":{"sizeLimit":"1024Mi"}}]}}`,
		"deployment":    `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":"1000m"}}}]}}}}`,
		"pvc":           `{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"c"},"spec":{"resources":{"requests":{"storage":"10240Mi"}}}}`,
		"resourcequota": `{"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"q"},"spec":{"hard":{"requests.cpu":"4000m","pods":"10"}}}`,
		"limitrange":    `{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"l"},"spec":{"limits":[{"type":"Container","max":{"cpu":"2000m"},"default":{"memory":"1024Mi"}}]}}`,
		"hpa":           `{"apiVersion":"autoscaling/v2","kind":"HorizontalPodAutoscaler","metadata":{"name":"h"},"spec":{"maxReplicas":5,"scaleTargetRef":{"kind":"Deployment","name":"d"},"metrics":[{"type":"Resource","resource":{"name":"cpu","target":{"type":"AverageValue","averageValue":"1000m"}}}]}}`,
		"configmap":     `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"cpu":"1000m","memory":"1024Mi"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := rawManifest(t, manifest)
			want := typedDecode(t, manifest)
			got := normalizeNullFields(raw)
			var leaves [][]any
			stringLeaves(raw, nil, &leaves)
			require.NotEmpty(t, leaves)
			for _, path := range leaves {
				wantValue, ok := valueAt(want, path)
				require.Truef(t, ok, "%v is missing after typed decoding", path)
				gotValue, ok := valueAt(got, path)
				require.Truef(t, ok, "%v is missing after normalizing", path)
				assert.Equalf(t, wantValue, gotValue, "%v", path)
			}
			assert.Equal(t, rawManifest(t, manifest), raw, "the input must not be mutated")
		})
	}
}

func stringLeaves(v any, prefix []any, out *[][]any) {
	switch x := v.(type) {
	case string:
		*out = append(*out, append([]any{}, prefix...))
	case map[string]any:
		for k, val := range x {
			stringLeaves(val, append(prefix[:len(prefix):len(prefix)], k), out)
		}
	case []any:
		for i, val := range x {
			stringLeaves(val, append(prefix[:len(prefix):len(prefix)], i), out)
		}
	}
}

// The apiserver keeps the text of a custom resource, so the scan must too.
func TestStringQuantitiesOfCustomResourcesStayAsWritten(t *testing.T) {
	cr := rawManifest(t, `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"w"},"spec":{"containers":[{"resources":{"limits":{"cpu":"1000m","memory":"1024Mi"}}}]}}`)
	e, err := NewEvaluator()
	require.NoError(t, err)
	results, err := e.EvaluateOnObject(context.Background(), cr, nil, nil, nil, []Validation{
		{Expression: "object.spec.containers[0].resources.limits.cpu == '1000m'"},
		{Expression: "object.spec.containers[0].resources.limits.memory == '1024Mi'"},
	})
	require.NoError(t, err)
	require.Len(t, results, 2)
	for _, r := range results {
		assert.NoError(t, r.Err)
		assert.True(t, r.Passed, r.Expression)
	}
}

// Quantity serializes these as "1" or "3", losing the size, so the text is
// kept and quantity() still sees the real value.
func TestStringQuantitiesTooLargeForASuffixKeepTheirValue(t *testing.T) {
	for _, memory := range []string{"1000000000000000000000", "3000000000000000000000000", "1000E"} {
		got, ok := memoryLimit(t, normalizeNullFields(rawManifest(t, podWithMemoryLimit(memory)))).(string)
		require.True(t, ok, memory)
		q, err := resource.ParseQuantity(got)
		require.NoError(t, err, memory)
		assert.Zerof(t, q.Cmp(resource.MustParse(memory)), "%s became %s", memory, got)
	}
}

// Text the apiserver would reject, or that is too slow to parse, reaches the
// policy as written.
func TestStringQuantitiesThatAreNotPlausibleStayAsWritten(t *testing.T) {
	for _, memory := range []string{"", "lots", "1000m\n", "\t1000m", "1e", "1Ex", "1 Gi", "1e-1000000000", "1E99999999999", "1e-1000000000E", "1e-1000000000Ei", "1e101", strings.Repeat("9", 65)} {
		in := rawManifest(t, podWithMemoryLimit(memory))
		done := make(chan map[string]any, 1)
		go func() { done <- normalizeNullFields(in) }()
		select {
		case out := <-done:
			assert.Equal(t, memory, memoryLimit(t, out))
		case <-time.After(5 * time.Second):
			t.Fatalf("normalizing %q did not finish", memory)
		}
	}
}

func TestStringQuantitiesPaddedWithUnicodeSpacesMatchTypedDecoding(t *testing.T) {
	manifest := podWithMemoryLimit("PAD1000mPAD")
	for _, pad := range []string{" ", "\u00a0", "\u3000"} {
		padded := strings.ReplaceAll(manifest, "PAD", pad)
		want := memoryLimit(t, typedDecode(t, padded))
		require.Equal(t, "1", want)
		assert.Equalf(t, want, memoryLimit(t, normalizeNullFields(rawManifest(t, padded))), "padded with %q", pad)
	}
}
