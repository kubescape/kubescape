package cel

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
)

// typedDecode is what the apiserver hands a policy for a built-in kind: the
// manifest decoded into its Go struct and converted back to unstructured.
func typedDecode(t *testing.T, manifest string) map[string]any {
	t.Helper()
	obj, _, err := clientgoscheme.Codecs.UniversalDeserializer().Decode([]byte(manifest), nil, nil)
	require.NoError(t, err)
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	require.NoError(t, err)
	return u
}

// rawManifest is the manifest as the scanner holds it, nulls and all.
func rawManifest(t *testing.T, manifest string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, utiljson.Unmarshal([]byte(manifest), &m))
	return m
}

// nullPaths lists every path in v whose value is null.
func nullPaths(v any, prefix []string, out *[][]string) {
	switch x := v.(type) {
	case nil:
		*out = append(*out, append([]string{}, prefix...))
	case map[string]any:
		for k, val := range x {
			nullPaths(val, append(prefix, k), out)
		}
	case []any:
		for i, val := range x {
			nullPaths(val, append(prefix, fmt.Sprintf("[%d]", i)), out)
		}
	}
}

func lookup(v any, path []string) (any, bool) {
	for _, p := range path {
		switch x := v.(type) {
		case map[string]any:
			next, ok := x[p]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			var i int
			if _, err := fmt.Sscanf(p, "[%d]", &i); err != nil || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// Every null in a built-in kind must come out exactly as the apiserver's typed
// decoding leaves it: gone, a zero value, or a key or index that is kept.
func TestNormalizeNullFieldsMatchesTypedDecoding(t *testing.T) {
	for name, manifest := range map[string]string{ // #nosec G101 -- null-valued Secret fixture, not a hardcoded credential
		"pod": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":null,"annotations":{"kept":null,"other":"x"}},
			"spec":{"hostPID":null,"volumes":null,"initContainers":null,"securityContext":null,
			"containers":[{"name":"c","image":"i","env":null,"args":["x",null],"resources":null,
				"ports":[{"containerPort":null,"hostPort":null}],
				"securityContext":{"privileged":null,"capabilities":null}}, null]}}`,
		"configmap": `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"blocked":null,"ok":"v"},"binaryData":{"b":null}}`,
		"secret":    `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"},"stringData":{"k":null},"data":{"d":null}}`,
		"service":   `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","annotations":null},"spec":{"type":"LoadBalancer","ports":[{"port":443,"targetPort":null,"nodePort":null}]}}`,
		"quantity":  `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":null}}}]}}`,
		"namespace": `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ns","creationTimestamp":null},
			"status":{"conditions":[{"type":"Ready","status":"True","lastTransitionTime":null}]}}`,
		"deployment": `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":null,"strategy":null,
			"selector":{"matchLabels":{"a":"b"}},"template":{"metadata":{"annotations":null},"spec":{"containers":[{"name":"c","image":"i","env":null}]}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := rawManifest(t, manifest)
			want := typedDecode(t, manifest)
			got := normalizeNullFields(raw)

			var paths [][]string
			nullPaths(raw, nil, &paths)
			require.NotEmpty(t, paths)
			sort.Slice(paths, func(i, j int) bool { return strings.Join(paths[i], ".") < strings.Join(paths[j], ".") })
			for _, p := range paths {
				wantVal, wantOK := lookup(want, p)
				gotVal, gotOK := lookup(got, p)
				assert.Equalf(t, wantOK, gotOK, "%s: present after typed decoding = %v", strings.Join(p, "."), wantOK)
				assert.Equalf(t, wantVal, gotVal, "%s", strings.Join(p, "."))
			}
		})
	}
}

func TestNormalizeNullFieldsLeavesInputAlone(t *testing.T) {
	in := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","annotations":null},"spec":{"volumes":null,"containers":[{"name":"c","image":"i"}]}}`)
	normalizeNullFields(in)
	assert.Contains(t, in["metadata"], "annotations", "input must not be mutated")
	assert.Contains(t, in["spec"], "volumes", "input must not be mutated")
}

func TestNormalizeNullFieldsReturnsTheSameMapWithoutNulls(t *testing.T) {
	in := map[string]any{"apiVersion": "v1", "kind": "Pod", "spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}
	out := normalizeNullFields(in)
	assert.Equal(t, reflect.ValueOf(in).Pointer(), reflect.ValueOf(out).Pointer(), "no nulls means no copy")
}

// A custom resource keeps its nulls: the CRD may declare the field nullable,
// and then admission keeps the null as well.
func TestNormalizeNullFieldsLeavesCustomResourcesAlone(t *testing.T) {
	cr := map[string]any{"apiVersion": "example.com/v1", "kind": "Widget", "metadata": map[string]any{"name": "w"}, "spec": map[string]any{"foo": nil}}
	assert.Equal(t, reflect.ValueOf(cr).Pointer(), reflect.ValueOf(normalizeNullFields(cr)).Pointer())

	e, err := NewEvaluator()
	require.NoError(t, err)
	results, err := e.EvaluateOnObject(context.Background(), cr, nil, nil, nil,
		[]Validation{{Expression: "!has(object.spec.foo) || object.spec.foo != null"}})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.NoError(t, results[0].Err)
	assert.False(t, results[0].Passed, "an explicit null on a custom resource is still a null")
}

// A null entry in a map of strings keeps its key, so membership checks see it.
func TestNullMapEntryKeepsItsKey(t *testing.T) {
	cm := rawManifest(t, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c","namespace":"ns"},"data":{"blocked":null}}`)
	e, err := NewEvaluator()
	require.NoError(t, err)
	results, err := e.EvaluateOnObject(context.Background(), cm, nil, nil, nil,
		[]Validation{{Expression: "!('blocked' in object.data)"}, {Expression: "object.data.blocked == ''"}})
	require.NoError(t, err)
	require.Len(t, results, 2)
	for i, r := range results {
		assert.NoErrorf(t, r.Err, "validation %d", i)
	}
	assert.False(t, results[0].Passed, "the key is still there after typed decoding")
	assert.True(t, results[1].Passed, "and its value is the empty string")
}

// An empty manifest block decodes to null. At admission the typed decode drops
// it, so these bundle controls admit the pod; they must not error offline.
func TestBundleTreatsNullFieldsAsUnset(t *testing.T) {
	pod := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"ns"},
		"spec":{"volumes":null,"initContainers":null,"containers":[{"name":"c","image":"nginx:1.25","env":null,"ports":null}]}}`)
	e, err := NewEvaluator()
	require.NoError(t, err)
	for _, id := range []string{"C-0012", "C-0020", "C-0042", "C-0044", "C-0045", "C-0046", "C-0048", "C-0057", "C-0074", "C-0193", "C-0203", "C-0204", "C-0207", "C-0295"} {
		vap, err := loadVAP(id)
		require.NoError(t, err, id)
		params, err := resolveParams(vap)
		require.NoError(t, err, id)
		ev, err := e.EvaluateVAP(context.Background(), vap, pod, nil, params)
		require.NoError(t, err, id)
		require.True(t, ev.Applicable, id)
		for i, r := range ev.Results {
			assert.NoErrorf(t, r.Err, "%s validation %d", id, i)
			assert.Truef(t, r.Passed, "%s validation %d: %s", id, i, r.Message)
		}
	}
}

// C-0231 on a 443 LoadBalancer: with no annotations at all it denies, and with
// the AWS cert annotation present but null it admits, since the key survives
// typed decoding.
func TestC0231NullAnnotations(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)
	vap, err := loadVAP("C-0231")
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		annotations string
		passed      bool
	}{
		"annotations null":      {annotations: `null`, passed: false},
		"cert annotation null":  {annotations: `{"service.beta.kubernetes.io/aws-load-balancer-ssl-cert":null}`, passed: true},
		"unrelated annotations": {annotations: `{"a":"b"}`, passed: false},
	} {
		t.Run(name, func(t *testing.T) {
			svc := rawManifest(t, `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","namespace":"ns","annotations":`+tc.annotations+`},
				"spec":{"type":"LoadBalancer","ports":[{"port":443,"targetPort":8443}]}}`)
			ev, err := e.EvaluateVAP(context.Background(), vap, svc, nil, nil)
			require.NoError(t, err)
			require.True(t, ev.Applicable)
			require.Len(t, ev.Results, 1)
			assert.NoError(t, ev.Results[0].Err)
			assert.Equal(t, tc.passed, ev.Results[0].Passed)
		})
	}
}

// A quantity written as a number reaches CEL as the canonical string admission
// would hand it, whatever Go type the number was decoded into.
func TestNormalizeNullFieldsQuantitiesMatchTypedDecoding(t *testing.T) {
	for name, manifest := range map[string]string{
		"pod": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[
			{"name":"a","image":"i","resources":{"limits":{"cpu":1,"memory":536870912},"requests":{"cpu":0.5,"memory":"128Mi"}}},
			{"name":"b","image":"i","resources":{"limits":{"cpu":"1","ephemeral-storage":2},"requests":{"cpu":0.25}}}]}}`,
		"deployment": `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":3,
			"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":2}}}]}}}}`,
		"resourcequota": `{"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"q"},"spec":{"hard":{"pods":10,"requests.cpu":4,"limits.memory":1073741824}}}`,
		"limitrange":    `{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"l"},"spec":{"limits":[{"type":"Container","max":{"cpu":2},"default":{"memory":268435456}}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			want := typedDecode(t, manifest)
			// The scanner holds numbers as json.Number; the other decodings
			// are what a caller outside the loader may hand over.
			for decoding, raw := range map[string]map[string]any{
				"json.Number": rawManifestWithNumbers(t, manifest),
				"int64/float": rawManifest(t, manifest),
			} {
				got := normalizeNullFields(raw)
				assert.Equalf(t, quantityValues(want), quantityValues(got), "quantities (%s)", decoding)
			}
		})
	}
}

func rawManifestWithNumbers(t *testing.T, manifest string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(manifest))
	dec.UseNumber()
	var m map[string]any
	require.NoError(t, dec.Decode(&m))
	return m
}

// quantityValues collects every value under a limits, requests, hard, max, min,
// default or defaultRequest map, keyed by its path.
func quantityValues(v any) map[string]any {
	out := map[string]any{}
	var walk func(v any, path string, inQuantities bool)
	walk = func(v any, path string, inQuantities bool) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				switch k {
				case "limits", "requests", "hard", "max", "min", "default", "defaultRequest":
					walk(val, path+"."+k, true)
				default:
					walk(val, path+"."+k, inQuantities)
				}
			}
		case []any:
			for i, val := range x {
				walk(val, fmt.Sprintf("%s[%d]", path, i), inQuantities)
			}
		default:
			if inQuantities {
				out[path] = v
			}
		}
	}
	walk(v, "", false)
	return out
}

func TestNormalizeNullFieldsQuantityEdgeCases(t *testing.T) {
	t.Run("a quantity already in its canonical form is left as written", func(t *testing.T) {
		in := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":"500m","memory":"1Gi"}}}]}}`)
		out := normalizeNullFields(in)
		assert.Equal(t, reflect.ValueOf(in).Pointer(), reflect.ValueOf(out).Pointer(), "nothing to change means no copy")
	})

	t.Run("numbers outside a quantity field are left alone", func(t *testing.T) {
		in := rawManifest(t, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":3,"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","ports":[{"containerPort":80}]}]}}}}`)
		out := normalizeNullFields(in)
		assert.Equal(t, reflect.ValueOf(in).Pointer(), reflect.ValueOf(out).Pointer(), "replicas and ports are not quantities")
		assert.Equal(t, in, out)
	})

	t.Run("the input is not mutated", func(t *testing.T) {
		in := rawManifestWithNumbers(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":1}}}]}}`)
		cpu := func(obj map[string]any) any {
			container := obj["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
			return container["resources"].(map[string]any)["limits"].(map[string]any)["cpu"]
		}
		out := normalizeNullFields(in)
		assert.Equal(t, json.Number("1"), cpu(in), "input must not be mutated")
		assert.Equal(t, "1", cpu(out))
	})

	t.Run("a custom resource is left as written", func(t *testing.T) {
		cr := map[string]any{"apiVersion": "example.com/v1", "kind": "Widget", "metadata": map[string]any{"name": "w"},
			"spec": map[string]any{"resources": map[string]any{"limits": map[string]any{"cpu": json.Number("1")}}}}
		out := normalizeNullFields(cr)
		assert.Equal(t, json.Number("1"), out["spec"].(map[string]any)["resources"].(map[string]any)["limits"].(map[string]any)["cpu"])
	})
}

// A policy written the way the Kubernetes documentation writes them must agree
// with admission for a manifest that spells its limits as numbers.
func TestQuantityFunctionAcceptsNumericLimits(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{Expression: "object.spec.containers.all(c, has(c.resources.limits) && 'cpu' in c.resources.limits && quantity(c.resources.limits.cpu).compareTo(quantity('2')) <= 0)"},
		{Expression: "object.spec.containers.all(c, quantity(c.resources.limits.memory).isLessThan(quantity('1Gi')))"},
	}
	for name, limits := range map[string]string{
		"integer cpu and memory": `{"cpu":1,"memory":536870912}`,
		"fractional cpu":         `{"cpu":0.5,"memory":"512Mi"}`,
		"quoted":                 `{"cpu":"1","memory":"512Mi"}`,
	} {
		t.Run(name, func(t *testing.T) {
			for decoding, pod := range map[string]map[string]any{
				"json.Number": rawManifestWithNumbers(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":`+limits+`}}]}}`),
				"int64/float": rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":`+limits+`}}]}}`),
			} {
				results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil, validations)
				require.NoError(t, err, decoding)
				for i, r := range results {
					assert.NoErrorf(t, r.Err, "%s validation %d", decoding, i)
					assert.Truef(t, r.Passed, "%s validation %d", decoding, i)
				}
			}
		})
	}

	t.Run("a limit above the bound still fails", func(t *testing.T) {
		pod := rawManifestWithNumbers(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":4,"memory":2147483648}}}]}}`)
		results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil, validations)
		require.NoError(t, err)
		for i, r := range results {
			require.NoErrorf(t, r.Err, "validation %d", i)
			assert.Falsef(t, r.Passed, "validation %d", i)
		}
	})
}

// numberLeaves lists the path of every number in v.
func numberLeaves(v any, prefix []any, out *[][]any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			numberLeaves(val, append(prefix[:len(prefix):len(prefix)], k), out)
		}
	case []any:
		for i, val := range x {
			numberLeaves(val, append(prefix[:len(prefix):len(prefix)], i), out)
		}
	case json.Number, int64, float64:
		*out = append(*out, append([]any{}, prefix...))
	}
}

func valueAt(v any, path []any) (any, bool) {
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[key]; !ok {
				return nil, false
			}
		case int:
			l, ok := v.([]any)
			if !ok || key >= len(l) {
				return nil, false
			}
			v = l[key]
		}
	}
	return v, true
}

// Every number in a built-in kind ends up as admission would hand it: the
// canonical string where the field is a Quantity, as written everywhere else.
// The check is on every number in the manifest, not on a list of field names,
// so a quantity under any built-in kind is covered.
func TestNormalizeNullFieldsEveryNumberMatchesTypedDecoding(t *testing.T) {
	for name, manifest := range map[string]string{
		"pod containers, init, ephemeral, overhead, volumes": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{
			"overhead":{"cpu":0.25,"memory":134217728},
			"containers":[{"name":"a","image":"i","ports":[{"containerPort":80}],"resources":{"limits":{"cpu":1,"memory":536870912,"hugepages-2Mi":4194304},"requests":{"cpu":0.5,"ephemeral-storage":1000}}}],
			"initContainers":[{"name":"i","image":"i","resources":{"limits":{"cpu":2,"memory":1.5}}}],
			"ephemeralContainers":[{"name":"e","image":"i","resources":{"limits":{"cpu":0.1}}}],
			"volumes":[{"name":"v","emptyDir":{"sizeLimit":1073741824}}]}}`,
		"deployment":    `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":3,"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":2}}}]}}}}`,
		"statefulset":   `{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"s"},"spec":{"replicas":2,"serviceName":"s","selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"requests":{"memory":268435456}}}]}},"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"resources":{"requests":{"storage":10737418240}}}}]}}`,
		"daemonset":     `{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"d"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":0.2}}}]}}}}`,
		"replicaset":    `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"r"},"spec":{"replicas":1,"selector":{"matchLabels":{"a":"b"}},"template":{"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":1}}}]}}}}`,
		"job":           `{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j"},"spec":{"backoffLimit":4,"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":1}}}]}}}}`,
		"cronjob":       `{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"c"},"spec":{"schedule":"* * * * *","jobTemplate":{"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"i","resources":{"limits":{"memory":536870912}}}]}}}}}}`,
		"pvc":           `{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"c"},"spec":{"resources":{"requests":{"storage":5368709120}}}}`,
		"pv":            `{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"v"},"spec":{"capacity":{"storage":10737418240}}}`,
		"node":          `{"apiVersion":"v1","kind":"Node","metadata":{"name":"n"},"status":{"capacity":{"cpu":8,"memory":17179869184,"pods":110},"allocatable":{"cpu":7.5}}}`,
		"resourcequota": `{"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"q"},"spec":{"hard":{"pods":10,"requests.cpu":4,"limits.memory":1073741824}},"status":{"used":{"pods":2,"requests.cpu":0.5}}}`,
		"limitrange":    `{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"l"},"spec":{"limits":[{"type":"Container","max":{"cpu":2},"min":{"cpu":0.1},"default":{"memory":268435456},"defaultRequest":{"memory":134217728},"maxLimitRequestRatio":{"cpu":4}}]}}`,
		"hpa":           `{"apiVersion":"autoscaling/v2","kind":"HorizontalPodAutoscaler","metadata":{"name":"h"},"spec":{"minReplicas":1,"maxReplicas":5,"scaleTargetRef":{"apiVersion":"apps/v1","kind":"Deployment","name":"d"},"metrics":[{"type":"Resource","resource":{"name":"cpu","target":{"type":"AverageValue","averageValue":0.5}}},{"type":"Resource","resource":{"name":"cpu","target":{"type":"Utilization","averageUtilization":80}}}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			want := typedDecode(t, manifest)
			for decoding, raw := range map[string]map[string]any{
				"json.Number": rawManifestWithNumbers(t, manifest),
				"int64/float": rawManifest(t, manifest),
			} {
				var leaves [][]any
				numberLeaves(raw, nil, &leaves)
				require.NotEmpty(t, leaves)
				got := normalizeNullFields(raw)
				for _, path := range leaves {
					wantValue, ok := valueAt(want, path)
					require.Truef(t, ok, "%s: %v is missing after typed decoding", decoding, path)
					gotValue, ok := valueAt(got, path)
					require.Truef(t, ok, "%s: %v is missing after normalizing", decoding, path)
					wantText, isQuantity := wantValue.(string)
					if !isQuantity {
						wantJSON, err := json.Marshal(wantValue)
						require.NoError(t, err)
						gotJSON, err := json.Marshal(gotValue)
						require.NoError(t, err)
						assert.JSONEqf(t, string(wantJSON), string(gotJSON), "%s: %v is not a quantity and stays as written", decoding, path)
						continue
					}
					gotText, ok := gotValue.(string)
					require.Truef(t, ok, "%s: %v is a quantity and must become a string, got %T", decoding, path, gotValue)
					assert.Equalf(t, wantText, gotText, "%s: %v", decoding, path)
				}
			}
		})
	}
}

// A literal such as 2e3 or 0.100 is kept as the apiserver keeps it, which only
// the scanner's json.Number decoding can preserve.
func TestNormalizeNullFieldsQuantityLiteralsMatchTypedDecoding(t *testing.T) {
	manifest := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":2e3,"memory":0.100,"ephemeral-storage":-1}}}]}}`
	want := typedDecode(t, manifest)
	got := normalizeNullFields(rawManifestWithNumbers(t, manifest))
	assert.Equal(t, quantityValues(want), quantityValues(got))
}

func TestCanonicalQuantityLeavesWhatItCannotParse(t *testing.T) {
	for _, v := range []any{json.Number("not-a-number"), "not-a-quantity", "1", nil, true, map[string]any{"a": 1}} {
		out, changed := canonicalQuantity(v)
		assert.False(t, changed, "%v", v)
		assert.Equal(t, v, out)
	}
}

// A float too large for int64 must keep its value. Written out in digits, 1e21
// is rendered by Quantity as "1".
func TestNormalizeNullFieldsLargeFloatQuantitiesKeepTheirValue(t *testing.T) {
	for _, f := range []float64{1e18, 1e19, 1e21, 1.5e25, 1e30, 123456789012345678901234.0} {
		in := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "i",
				"resources": map[string]any{"limits": map[string]any{"memory": f}}}}}}
		out := normalizeNullFields(in)
		limits := out["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["resources"].(map[string]any)["limits"].(map[string]any)
		got, ok := limits["memory"].(string)
		require.Truef(t, ok, "%v: %T", f, limits["memory"])
		q, err := resource.ParseQuantity(got)
		require.NoErrorf(t, err, "%v -> %q", f, got)
		want := resource.MustParse(strconv.FormatFloat(f, 'f', -1, 64))
		assert.Equalf(t, 0, q.Cmp(want), "%v became %q, which is not the same quantity as %s", f, got, want.String())
		assert.Equalf(t, 1, q.Cmp(resource.MustParse("1Gi")), "%v became %q, which is smaller than 1Gi", f, got)
	}
}

// A float and the json.Number it was decoded from must give the same verdict,
// including a float whose plain digits are longer than the literal limit.
func TestNormalizeNullFieldsFloatAndJSONNumberAgree(t *testing.T) {
	limitsOf := func(memory any) any {
		in := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "i",
				"resources": map[string]any{"limits": map[string]any{"memory": memory}}}}}}
		out := normalizeNullFields(in)
		return out["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["resources"].(map[string]any)["limits"].(map[string]any)["memory"]
	}
	for _, f := range []float64{1e-63, 1e-70, 1.5e-80, 1e-100, 1e100} {
		fromFloat := limitsOf(f)
		fromNumber := limitsOf(json.Number(strconv.FormatFloat(f, 'e', -1, 64)))
		assert.Equalf(t, fromNumber, fromFloat, "%v", f)
		_, ok := fromFloat.(string)
		assert.Truef(t, ok, "%v must be normalized to a quantity string, got %T", f, fromFloat)
	}
	// Beyond the exponent bound both forms are left as written.
	for _, f := range []float64{1e-101, 1e101} {
		_, floatChanged := limitsOf(f).(string)
		_, numberChanged := limitsOf(json.Number(strconv.FormatFloat(f, 'e', -1, 64))).(string)
		assert.False(t, floatChanged || numberChanged, "%v", f)
	}
	_, ok := limitsOf(1e-63).(string)
	assert.True(t, ok, "1e-63 must be normalized to a quantity string")
}

func TestQuantityFunctionSeesLargeFloatLimits(t *testing.T) {
	pod := rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"ns"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"memory":1e21}}}]}}`)
	e, err := NewEvaluator()
	require.NoError(t, err)
	results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil, []Validation{
		{Expression: "object.spec.containers.all(c, quantity(c.resources.limits.memory).isLessThan(quantity('1Gi')))"},
	})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.NoError(t, results[0].Err)
	assert.False(t, results[0].Passed, "1e21 bytes is not below 1Gi")
}

// A number written in digits that no quantity suffix covers is rendered as "1"
// by Quantity, for the apiserver as for the scanner. The policy must still see
// the real size.
func TestQuantityFunctionSeesTheSizeOfNumbersTooLargeForASuffix(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)
	validations := []Validation{{Expression: "object.spec.containers.all(c, quantity(c.resources.limits.memory).isLessThan(quantity('1Gi')))"}}
	for _, memory := range []string{
		"1000000000000000000000", "3000000000000000000000000", "1e21", "2e30", "20000000000000000000", "2147483648",
	} {
		for decoding, pod := range map[string]map[string]any{
			"json.Number": rawManifestWithNumbers(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"memory":`+memory+`}}}]}}`),
			"int64/float": rawManifest(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"memory":`+memory+`}}}]}}`),
		} {
			results, err := e.EvaluateOnObject(context.Background(), pod, nil, nil, nil, validations)
			require.NoErrorf(t, err, "%s %s", decoding, memory)
			require.Len(t, results, 1)
			assert.NoErrorf(t, results[0].Err, "%s %s", decoding, memory)
			assert.Falsef(t, results[0].Passed, "%s: memory %s is not below 1Gi", decoding, memory)
		}
	}
}

// resource.ParseQuantity takes minutes on a tiny exponent and wraps a huge one
// around to another value, so numbers like these are left as written.
func TestNormalizeNullFieldsQuantityWithAnAbsurdExponentIsLeftAlone(t *testing.T) {
	for _, literal := range []string{"1e-1000000000", "1e1000000000", "1e99999999999", "1e101", "1e-101", strings.Repeat("9", 65)} {
		in := rawManifestWithNumbers(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":`+literal+`}}}]}}`)
		done := make(chan map[string]any, 1)
		go func() { done <- normalizeNullFields(in) }()
		select {
		case out := <-done:
			limits := out["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["resources"].(map[string]any)["limits"].(map[string]any)
			assert.Equal(t, json.Number(literal), limits["cpu"], literal)
		case <-time.After(5 * time.Second):
			t.Fatalf("normalizing %s did not finish", literal)
		}
	}
}

func TestBuiltinTypeDoesNotRetainUnknownKinds(t *testing.T) {
	// Exercise CEL activation on null-free custom resources across evaluators.
	validations := []Validation{{Expression: "object.spec.enabled == true"}}
	obj := map[string]any{"spec": map[string]any{"enabled": true}}
	for range 2 {
		e, err := NewEvaluator()
		require.NoError(t, err)
		var retained int
		for i := range 256 {
			apiVersion := fmt.Sprintf("group%d.example.com/v%d", i%4, 1+i%3)
			kind := "Widget" + strconv.Itoa(i)
			obj["apiVersion"], obj["kind"] = apiVersion, kind
			results, err := e.EvaluateOnObject(t.Context(), obj, nil, nil, nil, validations)
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			require.True(t, results[0].Passed)
			if _, ok := builtinTypes.Load(schema.FromAPIVersionAndKind(apiVersion, kind)); ok {
				retained++
			}
		}
		assert.Zero(t, retained, "unknown kinds retained by builtinTypes")
	}
	// A custom resource can share its kind name with a built-in.
	obj["kind"] = "Pod"
	_, ok := builtinType(obj)
	assert.False(t, ok)
}

func TestBuiltinTypeCachesRegisteredKinds(t *testing.T) {
	obj := map[string]any{"apiVersion": "v1", "kind": "Pod"}
	typ, ok := builtinType(obj)
	require.True(t, ok)
	cached, ok := builtinTypes.Load(schema.FromAPIVersionAndKind("v1", "Pod"))
	require.True(t, ok)
	assert.Equal(t, typ, cached)
}

func TestBuiltinTypeUnversionedFallback(t *testing.T) {
	const apiVersion = "cache-test.example.com/v1"
	gvk := schema.FromAPIVersionAndKind(apiVersion, "Status")
	obj, err := clientgoscheme.Scheme.New(gvk)
	require.NoError(t, err)
	typ, ok := builtinType(map[string]any{"apiVersion": apiVersion, "kind": "Status"})
	require.True(t, ok)
	assert.Equal(t, reflect.TypeOf(obj), typ)
	_, cached := builtinTypes.Load(gvk)
	assert.False(t, cached)
}

func BenchmarkBuiltinType(b *testing.B) {
	for _, tc := range []struct{ apiVersion, kind string }{
		{"v1", "Pod"},
		{"cert-manager.io/v1", "Certificate"},
		{"example.com/v1", "Deployment"},
		{"argoproj.io/v1alpha1", "Rollout"},
	} {
		b.Run(tc.kind, func(b *testing.B) {
			obj := map[string]any{"apiVersion": tc.apiVersion, "kind": tc.kind}
			builtinType(obj)
			b.ReportAllocs()
			for b.Loop() {
				builtinType(obj)
			}
		})
	}
}

func TestFieldType(t *testing.T) {
	object := func(apiVersion, kind string) map[string]any {
		return map[string]any{"apiVersion": apiVersion, "kind": kind}
	}
	pod := object("v1", "Pod")
	tests := []struct {
		name   string
		object map[string]any
		path   []any
		want   reflect.Type
	}{
		{"field of an embedded struct", pod, []any{"kind"}, reflect.TypeFor[string]()},
		{"value of a map", pod, []any{"metadata", "annotations", "a"}, reflect.TypeFor[string]()},
		{"pointer in a list", pod, []any{"spec", "containers", 0, "securityContext", "runAsUser"}, reflect.TypeFor[int64]()},
		{"quantity", pod, []any{"spec", "containers", 0, "resources", "limits", "memory"}, quantityType},
		{"object", pod, []any{"spec", "securityContext"}, reflect.TypeFor[corev1.PodSecurityContext]()},
		{"the object itself", pod, nil, reflect.TypeFor[corev1.Pod]()},
		{"unknown field", pod, []any{"spec", "nosuchfield"}, nil},
		{"field of a text", pod, []any{"spec", "nodeName", "a"}, nil},
		{"index of an object", pod, []any{"spec", 0}, nil},
		{"custom resource", object("example.com/v1", "Widget"), []any{"spec"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FieldType(tt.object, tt.path))
		})
	}
}
