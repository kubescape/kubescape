package fixhandler

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/stretchr/testify/require"
)

// The Pod still matches the report, but three containers have been removed.
// The escaped solidus makes the in-place editor yield to the JSON fallback.
func TestJSONFallbackRejectsStaleReport(t *testing.T) {
	dir := t.TempDir()
	content := strings.Replace(podWithALargeInteger, `"generation"`, `"annotations":{"note":"a\/b"},"generation"`, 1)
	source := writeManifest(t, dir, "pod.json", content)
	fix := imageFix(source, "pod.json", 0)
	// Keep the valid first edit to check that a later failure is atomic.
	stale := armotypes.FixPath{Path: "spec.containers[3].image", Value: "nginx:1.25"}
	fix.YamlExpressions[FixPathToValidYamlExpression(stale.Path, stale.Value, 0)] = stale
	fixes := []ResourceFixInfo{fix}

	patch, err := patchHandler(dir, "").BuildPatch(t.Context(), fixes)
	require.ErrorContains(t, err, "sequence index 3 out of range")
	require.Nil(t, patch)

	count, errs := outputDirHandler(dir, "").ApplyChanges(t.Context(), fixes)
	require.Zero(t, count)
	require.Len(t, errs, 1)
	require.ErrorContains(t, errs[0], "re-scan")
	require.Equal(t, content, readText(t, source))
}

func TestJSONFallbackIndexedEdits(t *testing.T) {
	for _, tc := range []struct{ name, expression string }{
		{"past end", `.spec.containers[3].image |= "x"`},
		{"removed last container", `.spec.containers[1].image |= "x"`},
		{"missing list", `.spec.initContainers[0].image |= "x"`},
		{"wrong shape", `.spec.containers[0].name[0] |= "x"`},
		{"nested wildcard", `.spec.containers[*].env[2].value |= "x"`},
		{"previous edit shortened list", `.spec.containers = [] | .spec.containers[0].image |= "x"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := applyFixToJSONContent(t.Context(), podWithALargeInteger, tc.expression, nil)
			require.Error(t, err)
			require.Empty(t, got)
		})
	}

	got, err := applyFixToJSONContent(t.Context(), `{"items":[null]}`, `.items[0].name = "x"`, nil)
	require.ErrorContains(t, err, "null list item")
	require.Empty(t, got)

	const source = `{"items":[{"id":1},{"id":2}]}`
	got, err = applyFixToJSONContent(t.Context(), source, `.items[*].drop[0] |= "NET_RAW" | .items[1].drop[1] |= "ALL"`, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"items":[{"id":1,"drop":["NET_RAW"]},{"id":2,"drop":["NET_RAW","ALL"]}]}`, got)
}

func TestJSONFallbackCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{ctx, expired} {
		got, err := applyFixToFileContent(ctx, "pod.json", podWithALargeInteger, []ResourceFixInfo{imageFix("pod.json", "pod.json", 0)})
		require.ErrorIs(t, err, ctx.Err())
		require.Empty(t, got)
	}
}

// Cancel partway through a wildcard, without relying on a particular CPU speed.
type cancelDuringJSONEdit struct {
	context.Context
	cancel context.CancelFunc
	checks atomic.Int32
}

func (c *cancelDuringJSONEdit) Err() error {
	if c.checks.Add(1) == 10 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestJSONFallbackDiscardsCanceledEdits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := `{"items":[` + strings.Repeat(`{},`, 12) + `{}]}`
	got, err := applyFixToJSONContent(&cancelDuringJSONEdit{Context: ctx, cancel: cancel}, source, `.items[*].enabled = true`, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, got)
}

func TestJSONFallbackBoundsWildcardCopies(t *testing.T) {
	t.Setenv(filesizelimit.MaxFileSizeEnvVar, "128")
	expression := `.items[*].name = "` + strings.Repeat("x", 64) + `"`
	_, err := applyFixToJSONContent(t.Context(), `{"items":[{}]}`, expression, nil)
	require.NoError(t, err)
	got, err := applyFixToJSONContent(t.Context(), `{"items":[{},{}]}`, expression, nil)
	require.ErrorContains(t, err, "budget")
	require.Empty(t, got)
}

func TestJSONFallbackRejectsDeepEdit(t *testing.T) {
	expression := strings.Repeat(".a", maxJSONEditDepth+1) + " = true"
	got, err := applyFixToJSONContent(t.Context(), "{}", expression, nil)
	require.ErrorContains(t, err, "path exceeds")
	require.Empty(t, got)
}

func TestJSONFallbackPreservesEditOrder(t *testing.T) {
	const source = `{"items":[1,2],"note":"a\/b"}`
	const edits = `del(.items[0]) | .items += [3,4] | .items[2] = 5 | .labels = {"enabled": true} | del(.labels.enabled)`
	got, err := applyFixToJSONContent(t.Context(), source, edits, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"items":[2,3,5],"note":"a/b","labels":{}}`, got)
}
