package cautils

import (
	"errors"
	"maps"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/customdecode"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

type terraformMark string

// terraformSensitive marks the values of variables declared sensitive = true.
// go-cty passes marks on to every value made from a marked one.
const terraformSensitive terraformMark = "sensitive"

// terraformSensitivity finds the fields of a module's resources whose value
// comes from a sensitive variable, so that they can be masked in reports.
//
// Marked values are kept apart from the ones the resources are made of, since
// go-cty panics when the content of a marked value is read. An expression is
// evaluated as if nothing was sensitive, and then once more with marked
// variables and locals, only to see which parts of its value are marked. What
// is scanned therefore doesn't depend on what is sensitive.
//
// It is nil for a module without sensitive values; its methods then do nothing.
type terraformSensitivity struct {
	vars, locals map[string]cty.Value
	// module is the context of the module that was bound last. contexts holds
	// the context with marked values for it, and for each context of an element
	// of the current block.
	module    *hcl.EvalContext
	contexts  map[*hcl.EvalContext]*hcl.EvalContext
	functions map[string]function.Function // of the marked contexts
	// refersToMarked caches terraformMarkWalker.refersToMarked for the references
	// to variables and locals of the module.
	refersToMarked map[*hclsyntax.ScopeTraversalExpr]bool
	// certainty knows which values are hidden also if they are null.
	certainty *terraformCertainty
}

// newTerraformSensitivity marks the values in vars of the variables that are
// declared sensitive, or that a module call sets to a sensitive value.
func newTerraformSensitivity(declared map[string]terraformVariable, vars map[string]cty.Value, inputs *terraformModuleInputs) *terraformSensitivity {
	marked := maps.Clone(vars)
	found := false
	for name, val := range vars {
		variable := declared[name]
		if variable.sensitive {
			marked[name] = val.Mark(terraformSensitive)
			found = true
			continue
		}
		if inputs == nil {
			continue
		}
		if input, ok := inputs.sensitive[name]; ok {
			converted, err := variable.convert(input)
			unknown, errUnknown := variable.convert(terraformSensitiveAsUnknown(input))
			if err != nil || errUnknown != nil {
				converted = cty.NilVal
			}
			marked[name] = terraformMarkDefaults(terraformWithMarksOf(val, converted), unknown)
			found = true
		}
		if input, ok := inputs.certain[name]; ok {
			_, marks := input.UnmarkDeep()
			_, certain := marks[terraformCertain]
			found = found || certain
		}
	}
	if !found {
		return nil
	}
	s := &terraformSensitivity{vars: marked, locals: map[string]cty.Value{}, certainty: newTerraformCertainty(declared, vars, inputs)}
	s.functions = s.newFunctions()
	return s
}

// terraformWithMarksOf returns val with the marks of marked, the same value
// evaluated with marks. If it isn't the same, it doesn't say which parts of val
// are sensitive, so all of val is.
func terraformWithMarksOf(val, marked cty.Value) cty.Value {
	if marked != cty.NilVal {
		if unmarked, _ := marked.UnmarkDeep(); unmarked.RawEquals(val) {
			return marked
		}
	}
	return val.Mark(terraformSensitive)
}

// terraformSensitiveAsUnknown returns val with an unknown value in the place of every
// sensitive one. A conversion keeps the marks of these, and no default takes their place.
func terraformSensitiveAsUnknown(val cty.Value) cty.Value {
	val, _ = cty.Transform(val, func(_ cty.Path, part cty.Value) (cty.Value, error) {
		if part.IsMarked() {
			return cty.UnknownVal(part.Type()).WithSameMarks(part), nil
		}
		return part, nil
	})
	return val
}

// terraformMarkDefaults marks the parts of val that are marked in unknown, the same value
// converted with terraformSensitiveAsUnknown. The ones without a mark yet are defaults in
// the type of a variable that took the place of a sensitive null, and would tell that it
// is null.
func terraformMarkDefaults(val, unknown cty.Value) cty.Value {
	if val.IsMarked() || !unknown.ContainsMarked() {
		return val
	}
	switch ty := val.Type(); {
	case unknown.IsMarked():
		return val.Mark(terraformSensitive)
	case ty.IsObjectType() || ty.IsMapType():
		elems, others := val.AsValueMap(), unknown.AsValueMap()
		for key, elem := range elems {
			elems[key] = terraformMarkDefaults(elem, others[key])
		}
		if ty.IsMapType() {
			return cty.MapVal(elems)
		}
		return cty.ObjectVal(elems)
	case ty.IsTupleType() || ty.IsListType():
		elems, others := val.AsValueSlice(), unknown.AsValueSlice()
		for i, elem := range elems {
			elems[i] = terraformMarkDefaults(elem, others[i])
		}
		if ty.IsListType() {
			return cty.ListVal(elems)
		}
		return cty.TupleVal(elems)
	}
	return val
}

// bind prepares ctx, a context with the module's variables and the locals
// resolved so far. It takes the place of the one bound before: each holds all
// locals, and a chain of locals needs a new one for every link.
func (s *terraformSensitivity) bind(ctx *hcl.EvalContext) {
	if s != nil {
		marked := newTerraformEvalContext(s.vars, s.locals)
		if path, ok := ctx.Variables["path"]; ok {
			marked.Variables["path"] = path
		}
		marked.Functions = maps.Clone(ctx.Functions)
		maps.Copy(marked.Functions, s.functions)
		s.refersToMarked = map[*hclsyntax.ScopeTraversalExpr]bool{}
		s.module = ctx
		s.contexts = map[*hcl.EvalContext]*hcl.EvalContext{ctx: marked}
		s.certainty.bind(ctx)
	}
}

// startBlock drops the contexts of the elements of the previous block.
func (s *terraformSensitivity) startBlock() {
	if s != nil && len(s.contexts) > 1 {
		s.contexts = map[*hcl.EvalContext]*hcl.EvalContext{s.module: s.contexts[s.module]}
		s.certainty.startBlock()
	}
}

// bindCount prepares the contexts of the instances of a count. Their index is
// not sensitive.
func (s *terraformSensitivity) bindCount(ctx *hcl.EvalContext, instances []*hcl.EvalContext) {
	if s == nil {
		return
	}
	for _, contexts := range []map[*hcl.EvalContext]*hcl.EvalContext{s.contexts, s.certainty.contexts} {
		for _, instance := range instances {
			marked := contexts[ctx].NewChild()
			marked.Variables = instance.Variables
			contexts[instance] = marked
		}
	}
}

// bindElements prepares the contexts of the elements of collection, the value
// of a for_each expression in ctx. children has one for each element, in order,
// that sets the key and value of the variable name.
func (s *terraformSensitivity) bindElements(forEach hcl.Expression, ctx *hcl.EvalContext, collection cty.Value, name string, children []*hcl.EvalContext) {
	if s == nil {
		return
	}
	bind := func(collection cty.Value, contexts map[*hcl.EvalContext]*hcl.EvalContext) {
		collection, marks := collection.Unmark()
		for it, i := collection.ElementIterator(), 0; it.Next(); i++ {
			key, value := it.Element()
			child := contexts[ctx].NewChild()
			child.Variables = map[string]cty.Value{name: cty.ObjectVal(map[string]cty.Value{
				"key": key.WithMarks(marks), "value": value.WithMarks(marks),
			})}
			contexts[children[i]] = child
		}
	}
	bind(s.value(forEach, ctx, collection), s.contexts)
	bind(s.certainty.value(forEach, ctx, collection), s.certainty.contexts)
}

// value returns val, the value of expr in ctx, with its sensitive parts marked.
// In a context that was not prepared, every value that uses a variable is
// sensitive, as it can't be evaluated without one.
func (s *terraformSensitivity) value(expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) cty.Value {
	if s == nil {
		return val
	}
	if native, ok := expr.(hclsyntax.Expression); ok {
		expr = terraformWithKeyMarks(native)
	}
	marked, diags := expr.Value(s.contexts[ctx])
	if diags.HasErrors() {
		marked = cty.NilVal
	}
	return terraformWithMarksOf(val, marked)
}

// terraformIndexExpr is an index expression that marks what a marked key selects.
// HCL's own doesn't if the collection is an object, only for maps and lists.
type terraformIndexExpr struct{ *hclsyntax.IndexExpr }

func (e terraformIndexExpr) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	collection, diags := e.Collection.Value(ctx)
	key, keyDiags := e.Key.Value(ctx)
	val, indexDiags := hcl.Index(collection, key, &e.BracketRange)
	return val.WithSameMarks(key), slices.Concat(diags, keyDiags, indexDiags)
}

// terraformWithKeyMarks returns expr with a terraformIndexExpr in the place of every
// index expression. It copies the expressions around them, as the ones that the
// resources are made of must stay as they are.
func terraformWithKeyMarks(expr hclsyntax.Expression) hclsyntax.Expression {
	all := func(exprs []hclsyntax.Expression) []hclsyntax.Expression {
		exprs = slices.Clone(exprs)
		for i, expr := range exprs {
			exprs[i] = terraformWithKeyMarks(expr)
		}
		return exprs
	}
	switch e := expr.(type) {
	case *hclsyntax.IndexExpr:
		c := *e
		c.Collection, c.Key = terraformWithKeyMarks(e.Collection), terraformWithKeyMarks(e.Key)
		return terraformIndexExpr{&c}
	case *hclsyntax.RelativeTraversalExpr:
		c := *e
		c.Source = terraformWithKeyMarks(e.Source)
		return &c
	case *hclsyntax.SplatExpr:
		c := *e
		c.Source, c.Each = terraformWithKeyMarks(e.Source), terraformWithKeyMarks(e.Each)
		return &c
	case *hclsyntax.ObjectConsExpr:
		c := *e
		c.Items = slices.Clone(e.Items)
		for i, item := range c.Items {
			c.Items[i].KeyExpr, c.Items[i].ValueExpr = terraformWithKeyMarks(item.KeyExpr), terraformWithKeyMarks(item.ValueExpr)
		}
		return &c
	case *hclsyntax.ObjectConsKeyExpr:
		c := *e
		c.Wrapped = terraformWithKeyMarks(e.Wrapped)
		return &c
	case *hclsyntax.TupleConsExpr:
		c := *e
		c.Exprs = all(e.Exprs)
		return &c
	case *hclsyntax.FunctionCallExpr:
		c := *e
		c.Args = all(e.Args)
		return &c
	case *hclsyntax.ForExpr:
		c := *e
		c.CollExpr, c.CondExpr = terraformWithKeyMarks(e.CollExpr), terraformWithKeyMarks(e.CondExpr)
		c.KeyExpr, c.ValExpr = terraformWithKeyMarks(e.KeyExpr), terraformWithKeyMarks(e.ValExpr)
		return &c
	case *hclsyntax.ConditionalExpr:
		c := *e
		c.Condition = terraformWithKeyMarks(e.Condition)
		c.TrueResult, c.FalseResult = terraformWithKeyMarks(e.TrueResult), terraformWithKeyMarks(e.FalseResult)
		return &c
	case *hclsyntax.BinaryOpExpr:
		c := *e
		c.LHS, c.RHS = terraformWithKeyMarks(e.LHS), terraformWithKeyMarks(e.RHS)
		return &c
	case *hclsyntax.UnaryOpExpr:
		c := *e
		c.Val = terraformWithKeyMarks(e.Val)
		return &c
	case *hclsyntax.ParenthesesExpr:
		c := *e
		c.Expression = terraformWithKeyMarks(e.Expression)
		return &c
	case *hclsyntax.TemplateExpr:
		c := *e
		c.Parts = all(e.Parts)
		return &c
	case *hclsyntax.TemplateJoinExpr:
		c := *e
		c.Tuple = terraformWithKeyMarks(e.Tuple)
		return &c
	case *hclsyntax.TemplateWrapExpr:
		c := *e
		c.Wrapped = terraformWithKeyMarks(e.Wrapped)
		return &c
	}
	return expr // without other expressions in it
}

// setLocal records val, the value of the local name in ctx.
func (s *terraformSensitivity) setLocal(name string, expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) {
	if s != nil {
		s.locals[name] = s.value(expr, ctx, val)
		s.certainty.setLocal(name, expr, ctx, val)
	}
}

// newFunctions returns the functions that contexts with marked values have in
// the place of the usual ones. The
// results of try and can tell whether an expression fails, which can depend on
// the content of a sensitive value, but HCL's versions don't mark them for it.
func (s *terraformSensitivity) newFunctions() map[string]function.Function {
	functions := map[string]function.Function{}
	functions["try"] = function.New(&function.Spec{
		VarParam: &function.Parameter{Name: "expressions", Type: customdecode.ExpressionClosureType},
		Type:     function.StaticReturnType(cty.DynamicPseudoType),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			var marks []cty.ValueMarks
			for _, arg := range args {
				closure := customdecode.ExpressionClosureFromVal(arg)
				val, diags := closure.Value()
				if diags.HasErrors() || !s.partsKeepMarks(closure.Expression, closure.EvalContext) {
					marks = append(marks, s.closureMarks(closure))
				}
				if !diags.HasErrors() {
					return val.WithMarks(marks...), nil
				}
			}
			return cty.NilVal, errors.New("no expression succeeded")
		},
	})
	functions["can"] = function.New(&function.Spec{
		Params: []function.Parameter{{Name: "expression", Type: customdecode.ExpressionClosureType}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			closure := customdecode.ExpressionClosureFromVal(args[0])
			_, diags := closure.Value()
			return cty.BoolVal(!diags.HasErrors()).WithMarks(s.closureMarks(closure)), nil
		},
	})
	return functions
}

// partsKeepMarks reports whether the marks in the result of expr say everything
// about its sensitive parts. They do if a sensitive value can only become a part of
// the result. As an index, a condition, a function argument or in text, which fails
// for a null, it can decide whether expr fails or what it selects, and HCL doesn't
// mark the other parts for that. The answer must not depend on the content of a
// sensitive value, not even on whether it is null, as reports show the answer.
func (s *terraformSensitivity) partsKeepMarks(expr hcl.Expression, ctx *hcl.EvalContext) bool {
	keepMarks := func(expr hclsyntax.Expression) bool { return s.partsKeepMarks(expr, ctx) }
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		return !slices.ContainsFunc(e.Items, func(item hclsyntax.ObjectConsItem) bool {
			return s.usesMarked(item.KeyExpr, ctx) || !keepMarks(item.ValueExpr)
		})
	case *hclsyntax.TupleConsExpr:
		return !slices.ContainsFunc(e.Exprs, func(expr hclsyntax.Expression) bool { return !keepMarks(expr) })
	case *hclsyntax.TemplateWrapExpr:
		return keepMarks(e.Wrapped)
	case *hclsyntax.ParenthesesExpr:
		return keepMarks(e.Expression)
	case *hclsyntax.ScopeTraversalExpr:
		// The way to the value must not lead through a sensitive one.
		val, _ := terraformScopeValue(ctx, e.Traversal.RootName())
		for _, step := range e.Traversal[1:] {
			if val.IsMarked() {
				return false
			}
			val, _ = step.TraversalStep(val)
		}
		return true
	case *hclsyntax.FunctionCallExpr:
		// merge skips a null argument and its mark, so no argument may be sensitive
		// itself. In a list of arguments, that isn't checked.
		if e.Name == "merge" && !e.ExpandFinal {
			return !slices.ContainsFunc(e.Args, func(expr hclsyntax.Expression) bool {
				return !keepMarks(expr) || terraformRefersToSensitive(expr, ctx)
			})
		}
	}
	return !s.usesMarked(expr, ctx)
}

// terraformRefersToSensitive reports whether expr is a reference to a value that is
// marked itself. Of the expressions that keep their marks, no other one can be. It
// evaluates nothing else, as that would take twice as long for each level of nested calls.
func terraformRefersToSensitive(expr hclsyntax.Expression, ctx *hcl.EvalContext) bool {
	switch e := expr.(type) {
	case *hclsyntax.TemplateWrapExpr:
		return terraformRefersToSensitive(e.Wrapped, ctx)
	case *hclsyntax.ParenthesesExpr:
		return terraformRefersToSensitive(e.Expression, ctx)
	case *hclsyntax.ScopeTraversalExpr:
		val, _ := e.Value(ctx)
		return val.IsMarked()
	}
	return false
}

// closureMarks returns the mark of a sensitive value if the expression uses one,
// other than in a call of nonsensitive.
func (s *terraformSensitivity) closureMarks(closure *customdecode.ExpressionClosure) cty.ValueMarks {
	if !s.usesMarked(closure.Expression, closure.EvalContext) {
		return nil
	}
	return cty.NewValueMarks(terraformSensitive)
}

func (s *terraformSensitivity) usesMarked(expr hcl.Expression, ctx *hcl.EvalContext) bool {
	node, ok := expr.(hclsyntax.Node)
	if !ok {
		return true
	}
	walker := terraformMarkWalker{sensitivity: s, ctx: ctx}
	_ = hclsyntax.Walk(node, &walker)
	return walker.found
}

// terraformScopeValue returns the variable name and the context that defines it.
func terraformScopeValue(ctx *hcl.EvalContext, name string) (cty.Value, *hcl.EvalContext) {
	for ; ctx != nil; ctx = ctx.Parent() {
		if val := ctx.Variables[name]; val != cty.NilVal {
			return val, ctx
		}
	}
	return cty.NilVal, nil
}

type terraformMarkWalker struct {
	sensitivity  *terraformSensitivity
	ctx          *hcl.EvalContext
	nonsensitive int // how many calls of nonsensitive the current node is in
	found        bool
}

func (w *terraformMarkWalker) Enter(node hclsyntax.Node) hcl.Diagnostics {
	switch n := node.(type) {
	case *hclsyntax.FunctionCallExpr:
		if n.Name == "nonsensitive" {
			w.nonsensitive++
		}
	case *hclsyntax.ScopeTraversalExpr:
		w.found = w.found || w.nonsensitive == 0 && w.refersToMarked(n)
	}
	return nil
}

func (w *terraformMarkWalker) Exit(node hclsyntax.Node) hcl.Diagnostics {
	if n, ok := node.(*hclsyntax.FunctionCallExpr); ok && n.Name == "nonsensitive" {
		w.nonsensitive--
	}
	return nil
}

// refersToMarked reports whether expr leads to or through a marked value.
func (w *terraformMarkWalker) refersToMarked(expr *hclsyntax.ScopeTraversalExpr) bool {
	val, ctx := terraformScopeValue(w.ctx, expr.Traversal.RootName())
	if ctx == nil {
		return false
	}
	if ctx != w.sensitivity.contexts[w.sensitivity.module] {
		return terraformLeadsToMarked(val, expr.Traversal[1:])
	}
	// The value can be large, and a for expression can ask for each of its elements.
	marked, ok := w.sensitivity.refersToMarked[expr]
	if !ok {
		marked = terraformLeadsToMarked(val, expr.Traversal[1:])
		w.sensitivity.refersToMarked[expr] = marked
	}
	return marked
}

// terraformLeadsToMarked reports whether steps lead from val to or through a
// marked value. If they lead nowhere without passing one, that says nothing
// about a sensitive value.
func terraformLeadsToMarked(val cty.Value, steps hcl.Traversal) bool {
	for _, step := range steps {
		if val.IsMarked() {
			return true
		}
		next, diags := step.TraversalStep(val)
		if diags.HasErrors() {
			return false
		}
		val = next
	}
	return val.ContainsMarked()
}

// terraformSensitiveValue stands for a sensitive value in a manifest that is
// being converted, until takeFields replaces it by the value, or removes the
// field if it is unset.
type terraformSensitiveValue struct {
	value                       any
	text, null, nullOnly, unset bool
}

// newTerraformSensitiveValue returns the terraformSensitiveValue for converted, which is
// made from a value that terraformCertainty returns as certain. sensitive is set if
// terraformSensitivity marks the value.
func newTerraformSensitiveValue(converted any, certain cty.Value, sensitive bool) terraformSensitiveValue {
	_, text := converted.(string)
	return terraformSensitiveValue{
		value:    converted,
		text:     text || converted == nil && certain.Type() == cty.String && !certain.HasMark(terraformAnyType),
		null:     terraformIsCertain(certain),
		nullOnly: converted == nil || !sensitive,
	}
}

// markFields puts a terraformSensitiveValue in the place of every sensitive
// value in converted, which is made from val, the value of expr in ctx, and in the place
// of every null that is certainly sensitive.
func (s *terraformSensitivity) markFields(converted any, expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) any {
	if s == nil {
		return converted
	}
	return markTerraformFields(converted, s.value(expr, ctx, val), s.certainty.value(expr, ctx, val))
}

// certainValue returns val, the value of expr in ctx, with the marks of terraformCertainty.
func (s *terraformSensitivity) certainValue(expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) cty.Value {
	if s == nil {
		return val
	}
	return s.certainty.value(expr, ctx, val)
}

func markTerraformFields(converted any, val, certain cty.Value) any {
	if !val.ContainsMarked() && !certain.ContainsMarked() {
		return converted
	}
	elems, marks := val.Unmark()
	certainElems, certainMarks := certain.Unmark()
	switch c := converted.(type) {
	case map[string]any:
		others := certainElems.AsValueMap()
		for key, elem := range elems.AsValueMap() {
			c[key] = markTerraformFields(c[key], elem.WithMarks(marks), others[key].WithMarks(certainMarks))
		}
	case []any:
		others := certainElems.AsValueSlice()
		for i, elem := range elems.AsValueSlice() {
			c[i] = markTerraformFields(c[i], elem.WithMarks(marks), others[i].WithMarks(certainMarks))
		}
	default:
		if terraformIsCertain(certain) || converted != nil && val.IsMarked() {
			return newTerraformSensitiveValue(converted, certain, val.IsMarked())
		}
	}
	return converted
}

// markAllTerraformFields is markTerraformFields for an object made from a sensitive text,
// in which every value is sensitive. certain is the text with the marks of
// terraformCertainty, and sensitive is set if terraformSensitivity marks it.
func markAllTerraformFields(converted any, certain cty.Value, sensitive bool) any {
	switch c := converted.(type) {
	case map[string]any:
		for key := range c {
			c[key] = markAllTerraformFields(c[key], certain, sensitive)
		}
	case []any:
		for i := range c {
			c[i] = markAllTerraformFields(c[i], certain, sensitive)
		}
	default:
		if converted != nil || terraformIsCertain(certain) {
			return newTerraformSensitiveValue(converted, certain.Mark(terraformAnyType), sensitive)
		}
	}
	return converted
}

// takeFields replaces every terraformSensitiveValue in object by its value and
// returns their fields.
func (s *terraformSensitivity) takeFields(object map[string]any) []SensitiveField {
	if s == nil {
		return nil
	}
	var fields []SensitiveField
	var take func(value any, path []any) any
	take = func(value any, path []any) any {
		switch v := value.(type) {
		case terraformSensitiveValue:
			fields = append(fields, SensitiveField{Path: slices.Clone(path), Text: v.text, Null: v.null, NullOnly: v.nullOnly, Unset: v.unset})
			return v.value
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(v)) {
				field, _ := v[key].(terraformSensitiveValue)
				v[key] = take(v[key], append(path, key))
				if field.unset {
					delete(v, key)
				}
			}
		case []any:
			for i := range v {
				v[i] = take(v[i], append(path, i))
			}
		}
		return value
	}
	take(object, nil)
	return fields
}

// terraformWorkloadFields returns fields, the sensitive ones of object, as fields of
// the workloads that are read from it. The items of a List share one location, so a
// field that is sensitive in one of them counts as sensitive in all.
func terraformWorkloadFields(object map[string]any, fields []SensitiveField) []SensitiveField {
	_, isList, _ := listEnvelopeKind(object)
	if !isList && !olmbundle.Is(object) {
		return fields
	}
	// The workloads share their fields, so what hides a null of one would hide an open value
	// of another one.
	fields = slices.DeleteFunc(slices.Clone(fields), func(field SensitiveField) bool { return field.NullOnly })
	for i := range fields {
		fields[i].Null = false
	}
	if !isList {
		all := slices.Clone(fields)
		for _, field := range fields {
			for _, path := range olmbundle.Fields([][]any{field.Path}) {
				field.Path = path
				all = append(all, field)
			}
		}
		return all
	}
	items, _ := object["items"].([]any)
	itemFields := make([][]SensitiveField, len(items))
	for _, field := range fields {
		if len(field.Path) > 2 && field.Path[0] == "items" {
			i := field.Path[1].(int)
			field.Path = field.Path[2:]
			itemFields[i] = append(itemFields[i], field)
		}
	}
	var all []SensitiveField
	for i, item := range items {
		if itemObject, ok := item.(map[string]any); ok {
			all = append(all, terraformWorkloadFields(listItemWithTypeMeta(object, itemObject), itemFields[i])...)
		}
	}
	return all
}
