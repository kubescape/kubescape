package cel

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostNetworkPod is a Pod that sets hostNetwork, used as a deliberate violation
// of "object.spec.hostNetwork == false".
func hostNetworkPod() map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "nginx",
			"namespace": "production",
		},
		"spec": map[string]any{
			"hostNetwork": true,
			"containers": []any{
				map[string]any{"name": "app", "image": "nginx:1.25"},
				map[string]any{"name": "sidecar", "image": ""},
			},
		},
	}
}

func TestEvaluateOnObjectFailingValidation(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{Expression: "object.spec.hostNetwork == false", Message: "host network is not allowed"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.False(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
	assert.Equal(t, "host network is not allowed", results[0].Message)
}

func TestEvaluateOnObjectPassingValidation(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "nginx", "namespace": "production"},
		"spec":       map[string]any{"hostNetwork": false},
	}

	validations := []Validation{{Expression: "!has(object.spec.hostNetwork) || object.spec.hostNetwork == false"}}

	results, err := e.EvaluateOnObject(context.Background(), obj, nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.True(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
	assert.Empty(t, results[0].Message)
}

// TestEvaluateOnObjectVariables proves variables are evaluated first and bound
// under variables.<name> so a validation can reference them.
func TestEvaluateOnObjectVariables(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	variables := []Variable{
		{Name: "containers", Expression: "object.spec.containers"},
	}
	validations := []Validation{
		{Expression: "variables.containers.all(c, has(c.image))", Message: "every container needs an image"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, variables, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	// The sidecar has an empty image, which admission reads as unset, so the
	// all() is false: a violation.
	assert.False(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
	assert.Equal(t, "every container needs an image", results[0].Message)
}

// TestEvaluateOnObjectVariableChain proves a later variable can read an earlier
// one through the shared variables map.
func TestEvaluateOnObjectVariableChain(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	variables := []Variable{
		{Name: "containers", Expression: "object.spec.containers"},
		{Name: "count", Expression: "size(variables.containers)"},
	}
	validations := []Validation{
		{Expression: "variables.count == 2"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, variables, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.True(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
}

func TestEvaluateOnObjectMessageExpression(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{
			Expression:        "object.spec.hostNetwork == false",
			MessageExpression: "'pod ' + object.metadata.name + ' uses host network'",
		},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.False(t, results[0].Passed)
	assert.Equal(t, "pod nginx uses host network", results[0].Message)
}

// TestEvaluateOnObjectMessageExpressionWinsOverStatic pins the apiserver
// precedence: when both are set and messageExpression succeeds, it is used, not
// the static Message.
func TestEvaluateOnObjectMessageExpressionWinsOverStatic(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{
			Expression:        "object.spec.hostNetwork == false",
			Message:           "static message",
			MessageExpression: "'dynamic ' + object.metadata.name",
		},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.False(t, results[0].Passed)
	assert.Equal(t, "dynamic nginx", results[0].Message)
}

// TestEvaluateOnObjectBrokenMessageExpressionStaysViolation is the key semantic
// guard: a failing messageExpression must NOT turn a real violation into an
// error. messageExpression is tried first (per apiserver precedence), errors,
// and falls back to the static Message while the violation stands.
func TestEvaluateOnObjectBrokenMessageExpressionStaysViolation(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{
			Expression:        "object.spec.hostNetwork == false",
			Message:           "host network is not allowed",
			MessageExpression: "object.spec.thisKeyDoesNotExist.value", // errors at eval
		},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.False(t, results[0].Passed, "still a violation")
	assert.NoError(t, results[0].Err, "broken messageExpression must not become an error")
	assert.Equal(t, "host network is not allowed", results[0].Message)
}

// TestEvaluateOnObjectBrokenMessageExpressionNoStaticFallsToDefault checks the
// final fallback when there is no static Message either.
func TestEvaluateOnObjectBrokenMessageExpressionNoStaticFallsToDefault(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{
			Expression:        "object.spec.hostNetwork == false",
			MessageExpression: "object.spec.thisKeyDoesNotExist.value",
		},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.False(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
	assert.Equal(t, "failed expression: object.spec.hostNetwork == false", results[0].Message)
}

// TestEvaluateOnObjectNonBoolErrors guards that a validation expression that
// does not return bool is reported as Err, never as a silent pass.
func TestEvaluateOnObjectNonBoolErrors(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{{Expression: "object.metadata.name"}} // returns string

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Error(t, results[0].Err)
	assert.False(t, results[0].Passed)
}

// TestEvaluateOnObjectValidationEvalErrorSetsErr guards that an eval failure of
// the validation expression itself becomes Err (unknown verdict), not a pass.
func TestEvaluateOnObjectValidationEvalErrorSetsErr(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{{Expression: "object.spec.thisKeyDoesNotExist.value == 1"}}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Error(t, results[0].Err)
	assert.False(t, results[0].Passed)
}

// TestIsExpressionError pins the classification behind failurePolicy: an error
// the expression itself produced is governed by failurePolicy, while an
// offline-only failure (compile error, budget, cancellation) is not.
func TestIsExpressionError(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	t.Run("runtime eval error", func(t *testing.T) {
		results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil,
			[]Validation{{Expression: "object.spec.thisKeyDoesNotExist.value == 1"}})
		require.NoError(t, err)
		require.Error(t, results[0].Err)
		assert.True(t, IsExpressionError(results[0].Err))
	})

	t.Run("non-bool result", func(t *testing.T) {
		results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil,
			[]Validation{{Expression: "object.metadata.name"}})
		require.NoError(t, err)
		require.Error(t, results[0].Err)
		assert.True(t, IsExpressionError(results[0].Err))
	})

	t.Run("compile error", func(t *testing.T) {
		results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil,
			[]Validation{{Expression: "this is not valid cel {{{"}})
		require.NoError(t, err)
		require.Error(t, results[0].Err)
		assert.False(t, IsExpressionError(results[0].Err),
			"a compile error is an offline-only failure, never a verdict")
	})

	t.Run("plain error", func(t *testing.T) {
		assert.False(t, IsExpressionError(errors.New("something else")))
		assert.False(t, IsExpressionError(nil))
	})
}

// TestEvaluateOnObjectUnreferencedBrokenVariableIsIgnored is a parity guard:
// because variables are lazy, a variable that errors but is never referenced by
// any validation must not affect the object, exactly as at admission where it
// never runs.
func TestEvaluateOnObjectUnreferencedBrokenVariableIsIgnored(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	variables := []Variable{
		{Name: "broken", Expression: "object.spec.thisKeyDoesNotExist.value"},
	}
	validations := []Validation{{Expression: "object.metadata.name == 'nginx'"}}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, variables, validations)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.True(t, results[0].Passed)
	assert.NoError(t, results[0].Err)
}

// TestEvaluateOnObjectBrokenVariableFailsOnlyReferencingValidation is the other
// parity guard: a broken variable referenced by one validation fails only that
// validation; the others still get clean verdicts.
func TestEvaluateOnObjectBrokenVariableFailsOnlyReferencingValidation(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	variables := []Variable{
		{Name: "broken", Expression: "object.spec.thisKeyDoesNotExist.value"},
	}
	validations := []Validation{
		{Expression: "object.metadata.name == 'nginx'"}, // does not touch the variable
		{Expression: "variables.broken == 1"},           // touches the broken variable
		{Expression: "object.metadata.namespace == 'production'"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, variables, validations)
	require.NoError(t, err)
	require.Len(t, results, 3)

	assert.True(t, results[0].Passed)
	assert.NoError(t, results[0].Err)

	assert.Error(t, results[1].Err, "the validation that touched the broken variable errors")
	assert.False(t, results[1].Passed)

	assert.True(t, results[2].Passed)
	assert.NoError(t, results[2].Err)
}

// TestEvaluateOnObjectVariableMemoizedAcrossValidations checks a referenced
// variable resolves and is usable by multiple validations.
func TestEvaluateOnObjectVariableMemoizedAcrossValidations(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	variables := []Variable{
		{Name: "containers", Expression: "object.spec.containers"},
	}
	validations := []Validation{
		{Expression: "size(variables.containers) == 2"},
		{Expression: "variables.containers[0].name == 'app'"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, variables, validations)
	require.NoError(t, err)
	require.Len(t, results, 2)
	assert.True(t, results[0].Passed)
	assert.True(t, results[1].Passed)
}

func TestEvaluateOnObjectResultsAreOneToOne(t *testing.T) {
	e, err := NewEvaluator()
	require.NoError(t, err)

	validations := []Validation{
		{Expression: "object.spec.hostNetwork == false"},
		{Expression: "object.metadata.name == 'nginx'"},
		{Expression: "object.metadata.namespace == 'production'"},
	}

	results, err := e.EvaluateOnObject(context.Background(), hostNetworkPod(), nil, nil, nil, validations)
	require.NoError(t, err)
	require.Len(t, results, 3)

	assert.False(t, results[0].Passed)
	assert.True(t, results[1].Passed)
	assert.True(t, results[2].Passed)
}
