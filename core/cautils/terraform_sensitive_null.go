package cautils

import (
	"maps"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

// terraformCertainty finds the values that are sensitive for each content of the sensitive
// variables. Only these can be hidden if they are null.
//
// The marks of terraformSensitivity don't say that. merge skips a null together with its
// marks, and an expression that goes on if a part fails has no mark of that part then. So
// for many expressions, it depends on the content of a sensitive value whether a null has
// a mark, and a report that hides it only then tells more than one that shows it.
//
// So terraformCertainty has marks of its own, which depend on the expressions only, and it
// knows few of these, see isSimple. What it isn't certain about is left to
// terraformSensitivity, whose marks it never changes.
type terraformCertainty struct {
	vars, locals map[string]cty.Value
	// module and contexts are like the ones of terraformSensitivity.
	module   *hcl.EvalContext
	contexts map[*hcl.EvalContext]*hcl.EvalContext
	// marked has the variables and locals with a marked part, such as "var.x", and
	// references caches refersToMarked for them. They can be big.
	marked     map[string]bool
	references map[*hclsyntax.ScopeTraversalExpr]bool
	// expr is the expression that was asked for last, and ctx its context. For its parts,
	// uses, simple and results cache usesMarked, isSimple and conditionResults.
	expr         hclsyntax.Expression
	ctx          *hcl.EvalContext
	uses, simple map[hclsyntax.Expression]bool
	results      map[*hclsyntax.ConditionalExpr][2]hclsyntax.Expression
}

const (
	// terraformCertain marks a value that is sensitive, also if it is null.
	terraformCertain terraformMark = "certain"
	// terraformUncertain marks a value that can be sensitive. It wins over terraformCertain.
	terraformUncertain terraformMark = "uncertain"
	// terraformAnyType marks a value whose type can depend on the content of a sensitive
	// one. The type of a null doesn't say then whether it stands for text.
	terraformAnyType terraformMark = "any type"
)

// terraformIsCertain reports whether val is sensitive for each content.
func terraformIsCertain(val cty.Value) bool {
	return val.HasMark(terraformCertain) && !val.HasMark(terraformUncertain)
}

func newTerraformCertainty(declared map[string]terraformVariable, vars map[string]cty.Value, inputs *terraformModuleInputs) *terraformCertainty {
	c := &terraformCertainty{vars: maps.Clone(vars), locals: map[string]cty.Value{}, marked: map[string]bool{}}
	for name, val := range vars {
		variable := declared[name]
		if variable.sensitive {
			val = val.Mark(terraformCertain)
		} else if inputs == nil {
			continue
		} else if input, ok := inputs.certain[name]; !ok {
			continue
		} else if variable.ty == cty.DynamicPseudoType {
			val = terraformCopyMarks(val, input)
			c.vars[name], c.marked["var."+name] = val, val.ContainsMarked()
			continue
		} else if converted, err := variable.convert(terraformMarkedAsUnknown(input)); err != nil {
			val = val.Mark(terraformUncertain)
		} else {
			// An unknown value keeps the marks of a null for which the type has a default.
			val = terraformCopyMarks(val, converted)
		}
		if variable.ty.HasDynamicTypes() {
			val = val.Mark(terraformAnyType)
		}
		c.vars[name], c.marked["var."+name] = val, val.ContainsMarked()
	}
	return c
}

// terraformMarkedAsUnknown returns val with an unknown value in the place of each one that
// is or can be sensitive. Its type is unknown too, as it can depend on the content, so that
// the elements of a list or a map can have different types. These become a tuple and an
// object. What is noted about the types is left out: val gets the type of a variable.
func terraformMarkedAsUnknown(val cty.Value) cty.Value {
	if val.HasMark(terraformCertain) || val.HasMark(terraformUncertain) {
		_, marks := val.UnmarkDeep()
		delete(marks, terraformAnyType)
		return cty.DynamicVal.WithMarks(marks)
	}
	val, _ = val.Unmark()
	if !val.ContainsMarked() {
		return val
	}
	if ty := val.Type(); ty.IsObjectType() || ty.IsMapType() {
		elems := val.AsValueMap()
		for key, elem := range elems {
			elems[key] = terraformMarkedAsUnknown(elem)
		}
		return cty.ObjectVal(elems)
	}
	elems := val.AsValueSlice()
	for i, elem := range elems {
		elems[i] = terraformMarkedAsUnknown(elem)
	}
	return cty.TupleVal(elems)
}

// terraformCopyMarks returns val with the marks of marked as well, which has the same parts.
// Their types can be other ones, and they can be unknown.
func terraformCopyMarks(val, marked cty.Value) cty.Value {
	val, own := val.Unmark()
	marked, marks := marked.Unmark()
	if !marked.ContainsMarked() || val.IsNull() || !val.IsKnown() {
		return val.WithMarks(own, marks)
	}
	switch ty := val.Type(); {
	case ty.IsObjectType() || ty.IsMapType():
		elems, others := val.AsValueMap(), marked.AsValueMap()
		for key, elem := range elems {
			elems[key] = terraformCopyMarks(elem, others[key])
		}
		if ty.IsMapType() {
			return cty.MapVal(elems).WithMarks(own, marks)
		}
		return cty.ObjectVal(elems).WithMarks(own, marks)
	case ty.IsTupleType() || ty.IsListType():
		elems, others := val.AsValueSlice(), marked.AsValueSlice()
		for i, elem := range elems {
			if i < len(others) {
				elems[i] = terraformCopyMarks(elem, others[i])
			}
		}
		if ty.IsListType() {
			return cty.ListVal(elems).WithMarks(own, marks)
		}
		return cty.TupleVal(elems).WithMarks(own, marks)
	}
	// The elements of a set have no marks of their own.
	_, deep := marked.UnmarkDeep()
	return val.WithMarks(own, marks, deep)
}

func (c *terraformCertainty) bind(ctx *hcl.EvalContext) {
	marked := newTerraformEvalContext(c.vars, c.locals)
	if path, ok := ctx.Variables["path"]; ok {
		marked.Variables["path"] = path
	}
	marked.Functions = ctx.Functions
	c.references, c.expr = map[*hclsyntax.ScopeTraversalExpr]bool{}, nil
	c.module = ctx
	c.contexts = map[*hcl.EvalContext]*hcl.EvalContext{ctx: marked}
}

func (c *terraformCertainty) startBlock() {
	c.contexts = map[*hcl.EvalContext]*hcl.EvalContext{c.module: c.contexts[c.module]}
}

func (c *terraformCertainty) setLocal(name string, expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) {
	val = c.value(expr, ctx, val)
	c.locals[name], c.marked["local."+name] = val, val.ContainsMarked()
}

// prepare returns expr and the context for its value in ctx, or nil if there is none.
func (c *terraformCertainty) prepare(expr hcl.Expression, ctx *hcl.EvalContext) (hclsyntax.Expression, *hcl.EvalContext) {
	native, ok := expr.(hclsyntax.Expression)
	if !ok {
		return nil, nil
	}
	if native != c.expr || ctx != c.ctx {
		c.expr, c.ctx = native, ctx
		c.uses, c.simple = map[hclsyntax.Expression]bool{}, map[hclsyntax.Expression]bool{}
		c.results = map[*hclsyntax.ConditionalExpr][2]hclsyntax.Expression{}
	}
	return native, c.contexts[ctx]
}

// value returns val, the value of expr in ctx, with the marks of terraformCertainty.
func (c *terraformCertainty) value(expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) cty.Value {
	native, marked := c.prepare(expr, ctx)
	if marked == nil {
		return val.Mark(terraformUncertain)
	}
	return c.valueOfParts(native, marked, val)
}

// valueOfParts is value for an object or a list in which some parts can be simple and
// others not.
func (c *terraformCertainty) valueOfParts(expr hclsyntax.Expression, ctx *hcl.EvalContext, val cty.Value) cty.Value {
	switch {
	case !c.usesMarked(expr, ctx):
		return val
	case c.isSimple(expr, ctx):
		return terraformCopyMarks(val, c.simpleValue(expr, ctx))
	case val.IsNull() || !val.IsKnown():
		return val.Mark(terraformUncertain)
	}
	switch e := expr.(type) {
	case *hclsyntax.TemplateWrapExpr:
		return c.valueOfParts(e.Wrapped, ctx, val)
	case *hclsyntax.ParenthesesExpr:
		return c.valueOfParts(e.Expression, ctx, val)
	case *hclsyntax.ObjectConsExpr:
		if items, ok := c.objectItems(e, ctx); ok {
			elems := val.AsValueMap()
			for key, elem := range elems {
				elems[key] = c.valueOfParts(items[key], ctx, elem)
			}
			return cty.ObjectVal(elems)
		}
	case *hclsyntax.TupleConsExpr:
		elems := val.AsValueSlice()
		for i, elem := range elems {
			elems[i] = c.valueOfParts(e.Exprs[i], ctx, elem)
		}
		return cty.TupleVal(elems)
	}
	return val.Mark(terraformUncertain)
}

// objectItems returns the expressions of an object by their keys, unless a key is
// sensitive. Of two items with the same key, the last one counts.
func (c *terraformCertainty) objectItems(expr *hclsyntax.ObjectConsExpr, ctx *hcl.EvalContext) (map[string]hclsyntax.Expression, bool) {
	items := map[string]hclsyntax.Expression{}
	for _, item := range expr.Items {
		if c.usesMarked(item.KeyExpr, ctx) {
			return nil, false
		}
		key, _ := item.KeyExpr.Value(ctx)
		key, err := convert.Convert(key, cty.String)
		if err != nil || key.IsNull() || !key.IsKnown() {
			return nil, false
		}
		items[key.AsString()] = item.ValueExpr
	}
	return items, true
}

// isSimple reports whether simpleValue knows expr: a variable, an object, a list or a text
// made of these, merge, a condition that has no sensitive value in it, and a part of one of
// them, unless its key or index is sensitive.
// The answer must not depend on the content of a sensitive value, so it doesn't ask whether
// the result of a condition that isn't used fails.
func (c *terraformCertainty) isSimple(expr hclsyntax.Expression, ctx *hcl.EvalContext) bool {
	simple, ok := c.simple[expr]
	if !ok {
		simple = !c.usesMarked(expr, ctx) || c.hasSimpleParts(expr, ctx)
		c.simple[expr] = simple
	}
	return simple
}

func (c *terraformCertainty) hasSimpleParts(expr hclsyntax.Expression, ctx *hcl.EvalContext) bool {
	simple := func(exprs []hclsyntax.Expression) bool {
		return !slices.ContainsFunc(exprs, func(expr hclsyntax.Expression) bool { return !c.isSimple(expr, ctx) })
	}
	switch e := expr.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return true
	case *hclsyntax.IndexExpr:
		return !c.usesMarked(e.Key, ctx) && c.isSimple(e.Collection, ctx)
	case *hclsyntax.RelativeTraversalExpr:
		return c.isSimple(e.Source, ctx)
	case *hclsyntax.TemplateWrapExpr:
		return c.isSimple(e.Wrapped, ctx)
	case *hclsyntax.ParenthesesExpr:
		return c.isSimple(e.Expression, ctx)
	case *hclsyntax.TemplateExpr:
		return simple(e.Parts)
	case *hclsyntax.TupleConsExpr:
		return simple(e.Exprs)
	case *hclsyntax.ObjectConsExpr:
		items, ok := c.objectItems(e, ctx)
		return ok && simple(slices.Collect(maps.Values(items)))
	case *hclsyntax.FunctionCallExpr:
		args, ok := terraformMergeArguments(e)
		return ok && simple(args)
	case *hclsyntax.ConditionalExpr:
		used, _ := c.conditionResults(e, ctx)
		return used != nil && c.isSimple(used, ctx)
	}
	return false
}

// simpleValue returns the value of expr with its marks. expr has to be simple and not fail.
// The types can be other ones than the ones of its real value, and a text is empty.
func (c *terraformCertainty) simpleValue(expr hclsyntax.Expression, ctx *hcl.EvalContext) cty.Value {
	if c.usesMarked(expr, ctx) {
		switch e := expr.(type) {
		case *hclsyntax.IndexExpr:
			key, _ := e.Key.Value(ctx)
			val, _ := hcl.Index(c.simpleValue(e.Collection, ctx), key, nil)
			return val
		case *hclsyntax.RelativeTraversalExpr:
			val, _ := e.Traversal.TraverseRel(c.simpleValue(e.Source, ctx))
			return val
		case *hclsyntax.TemplateWrapExpr:
			return c.simpleValue(e.Wrapped, ctx)
		case *hclsyntax.ParenthesesExpr:
			return c.simpleValue(e.Expression, ctx)
		case *hclsyntax.TemplateExpr:
			return cty.StringVal("").WithSameMarks(c.simpleValues(e.Parts, ctx)...)
		case *hclsyntax.TupleConsExpr:
			return cty.TupleVal(c.simpleValues(e.Exprs, ctx))
		case *hclsyntax.ObjectConsExpr:
			items, _ := c.objectItems(e, ctx)
			elems := make(map[string]cty.Value, len(items))
			for key, item := range items {
				elems[key] = c.simpleValue(item, ctx)
			}
			return cty.ObjectVal(elems)
		case *hclsyntax.FunctionCallExpr:
			exprs, _ := terraformMergeArguments(e)
			args := c.simpleValues(exprs, ctx)
			val, err := terraformFunctions["merge"].Call(args)
			if err != nil {
				return cty.DynamicVal.Mark(terraformUncertain)
			}
			// merge skips a null and its marks, but the other arguments must not tell it.
			val = val.WithSameMarks(args...)
			if val.IsMarked() {
				val = val.Mark(terraformAnyType) // a null can be from one or from another
			}
			return val
		case *hclsyntax.ConditionalExpr:
			used, unused := c.conditionResults(e, ctx)
			val := c.simpleValue(used, ctx)
			if c.usesMarked(unused, ctx) {
				val = val.Mark(terraformAnyType) // HCL gives both results the same type
			}
			return val
		}
	}
	val, _ := expr.Value(ctx)
	return val
}

func (c *terraformCertainty) simpleValues(exprs []hclsyntax.Expression, ctx *hcl.EvalContext) []cty.Value {
	values := make([]cty.Value, len(exprs))
	for i, expr := range exprs {
		values[i] = c.simpleValue(expr, ctx)
	}
	return values
}

// conditionResults returns the result of a condition that is used and the other one, or nil
// if the condition is sensitive or has no known value.
func (c *terraformCertainty) conditionResults(expr *hclsyntax.ConditionalExpr, ctx *hcl.EvalContext) (used, unused hclsyntax.Expression) {
	if results, ok := c.results[expr]; ok {
		return results[0], results[1]
	}
	defer func() { c.results[expr] = [2]hclsyntax.Expression{used, unused} }()
	if c.usesMarked(expr.Condition, ctx) {
		return nil, nil
	}
	condition, _ := expr.Condition.Value(ctx)
	condition, err := convert.Convert(condition, cty.Bool)
	switch {
	case err != nil || condition.IsNull() || !condition.IsKnown():
		return nil, nil
	case condition.True():
		return expr.TrueResult, expr.FalseResult
	}
	return expr.FalseResult, expr.TrueResult
}

// terraformMergeArguments returns the arguments of expr if it calls merge, also if they are
// the elements of a list, as in merge([{}, {}]...).
func terraformMergeArguments(expr *hclsyntax.FunctionCallExpr) ([]hclsyntax.Expression, bool) {
	if expr.Name != "merge" || len(expr.Args) == 0 {
		return nil, false
	}
	if !expr.ExpandFinal {
		return expr.Args, true
	}
	last := len(expr.Args) - 1
	list, ok := expr.Args[last].(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil, false
	}
	return slices.Concat(expr.Args[:last], list.Exprs), true
}

// usesMarked reports whether expr refers to a marked value. In nonsensitive, too: its result
// is no secret, but still depends on the content.
func (c *terraformCertainty) usesMarked(expr hclsyntax.Expression, ctx *hcl.EvalContext) bool {
	if _, ok := c.uses[expr]; !ok {
		_ = hclsyntax.Walk(expr, &terraformUsesWalker{c, ctx, []bool{false}})
	}
	return c.uses[expr]
}

// terraformUsesWalker fills terraformCertainty.uses for an expression and all its parts.
type terraformUsesWalker struct {
	certainty *terraformCertainty
	ctx       *hcl.EvalContext
	// found has, for each node around the current one, whether a marked value was found in it.
	found []bool
}

func (w *terraformUsesWalker) Enter(node hclsyntax.Node) hcl.Diagnostics {
	reference, ok := node.(*hclsyntax.ScopeTraversalExpr)
	w.found = append(w.found, ok && w.certainty.refersToMarked(reference, w.ctx))
	return nil
}

func (w *terraformUsesWalker) Exit(node hclsyntax.Node) hcl.Diagnostics {
	last := len(w.found) - 1
	found := w.found[last]
	if expr, ok := node.(hclsyntax.Expression); ok {
		w.certainty.uses[expr] = found
	}
	w.found = w.found[:last]
	w.found[last-1] = w.found[last-1] || found
	return nil
}

// refersToMarked reports whether reference leads to a marked value, or to a variable or local
// without a value, as that can be so because of the content of a sensitive one.
func (c *terraformCertainty) refersToMarked(reference *hclsyntax.ScopeTraversalExpr, ctx *hcl.EvalContext) bool {
	name, steps := reference.Traversal.RootName(), reference.Traversal[1:]
	val, definedIn := terraformScopeValue(ctx, name)
	if definedIn == nil {
		return false
	}
	if definedIn != c.contexts[c.module] || name != "var" && name != "local" || len(steps) == 0 {
		return terraformLeadsToMarked(val, steps)
	}
	found, ok := c.references[reference]
	if !ok {
		_, diags := steps[0].TraversalStep(val)
		attr, isName := steps[0].(hcl.TraverseAttr)
		switch {
		case diags.HasErrors():
			found = true
		case isName && (len(steps) == 1 || !c.marked[name+"."+attr.Name]):
			found = c.marked[name+"."+attr.Name]
		default:
			found = terraformLeadsToMarked(val, steps)
		}
		c.references[reference] = found
	}
	return found
}
