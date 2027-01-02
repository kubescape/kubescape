package cel

import (
	"context"

	"github.com/google/cel-go/common/types/ref"
)

// Rule evaluates one expression against an object.
type Rule func(ctx context.Context, obj map[string]any) (ref.Val, error)

// CompileRule compiles a single expression for trying it against "object" the
// way a scan evaluates it: same environment, null handling, number checks, cost
// limits and variable bindings. The error return is a compile error.
func CompileRule(expr string) (Rule, error) {
	e, err := NewEvaluator()
	if err != nil {
		return nil, err
	}
	if _, err := e.programs.get(expr); err != nil {
		return nil, err
	}
	return func(ctx context.Context, obj map[string]any) (ref.Val, error) {
		budget := newCostBudget(e.budgetLimit())
		return e.evalExpression(ctx, expr, e.activationFor(ctx, obj, nil, nil, nil, budget), budget)
	}, nil
}
