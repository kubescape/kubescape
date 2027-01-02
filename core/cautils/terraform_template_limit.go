package cautils

import (
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// maxTerraformTemplateWork caps what the parts of a template produce while it
// is rendered. Text in nested loops counts once for every loop around it, so
// this is more than the result may have.
const maxTerraformTemplateWork = 8 * maxTerraformFunctionSize

// maxTerraformTemplateFailures is how many parts of a template may fail while it
// is rendered. A loop goes on after a part failed, and "try" hides the failures.
// A failure produces nothing but can take long, as reading a file does.
const maxTerraformTemplateFailures = 500

// terraformTemplateBudget is what is left for one rendering of a template.
type terraformTemplateBudget struct {
	left     int
	failures int
	exceeded bool
}

// limitTerraformTemplate makes the evaluation of template fail once its parts
// have produced more than work bytes, and returns the budget it uses. A small
// template can multiply its text with nested loops, and with a large variable
// that it repeats, so the size of the result is known too late.
func limitTerraformTemplate(template hclsyntax.Expression, work int) *terraformTemplateBudget {
	budget := &terraformTemplateBudget{left: work}
	limited := func(expr hclsyntax.Expression) hclsyntax.Expression {
		if expr == nil {
			return nil
		}
		return limitedTerraformExpr{expr, budget}
	}
	var loops []*hclsyntax.ForExpr
	var texts []*hclsyntax.TemplateExpr
	var splats []*hclsyntax.SplatExpr
	_ = hclsyntax.VisitAll(template, func(node hclsyntax.Node) hcl.Diagnostics {
		switch e := node.(type) {
		case *hclsyntax.ForExpr:
			loops = append(loops, e)
		case *hclsyntax.TemplateExpr:
			texts = append(texts, e)
		case *hclsyntax.SplatExpr:
			splats = append(splats, e)
		}
		return nil
	})
	for _, e := range loops {
		e.KeyExpr, e.ValExpr, e.CondExpr = limited(e.KeyExpr), limited(e.ValExpr), limited(e.CondExpr)
	}
	for _, e := range splats {
		e.Each = limited(e.Each)
	}
	for _, e := range texts {
		for i, part := range e.Parts {
			// HCL looks for a template that is only a literal.
			// A number has to be counted before it is written out in full.
			if literal, ok := part.(*hclsyntax.LiteralValueExpr); !ok || literal.Val.Type() != cty.String {
				e.Parts[i] = limited(part)
			}
		}
	}
	return budget
}

// limitedTerraformExpr takes the size of its value from a budget, and fails
// without evaluating anything once that is used up.
type limitedTerraformExpr struct {
	hclsyntax.Expression
	budget *terraformTemplateBudget
}

func (e limitedTerraformExpr) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	if !e.budget.exceeded {
		val, diags := e.Expression.Value(ctx)
		if diags.HasErrors() {
			e.budget.failures++
			e.budget.exceeded = e.budget.exceeded || e.budget.failures >= maxTerraformTemplateFailures
			return val, diags
		}
		e.budget.left -= terraformElementOverhead + terraformValueSize(val, max(e.budget.left, 0))
		if e.budget.left >= 0 {
			return val, diags
		}
		e.budget.exceeded = true
	}
	subject := e.Range()
	return cty.DynamicVal, hcl.Diagnostics{{Severity: hcl.DiagError, Summary: "Template too large", Detail: "The template produces more than the scan reads.", Subject: &subject}}
}
