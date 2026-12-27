package cautils

import (
	"maps"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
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
	// contexts holds the context with marked values for each context the
	// module's expressions are evaluated in.
	contexts map[*hcl.EvalContext]*hcl.EvalContext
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
			if err != nil {
				converted = cty.NilVal
			}
			marked[name] = terraformWithMarksOf(val, converted)
			found = true
		}
	}
	if !found {
		return nil
	}
	return &terraformSensitivity{vars: marked, locals: map[string]cty.Value{}, contexts: map[*hcl.EvalContext]*hcl.EvalContext{}}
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

// bind prepares ctx, a context with the module's variables and the locals
// resolved so far.
func (s *terraformSensitivity) bind(ctx *hcl.EvalContext) {
	if s != nil {
		s.contexts[ctx] = newTerraformEvalContext(s.vars, s.locals)
	}
}

// bindElements prepares the contexts of the elements of collection, the value
// of a for_each expression in ctx. children has one for each element, in order,
// that sets the key and value of the variable name.
func (s *terraformSensitivity) bindElements(forEach hcl.Expression, ctx *hcl.EvalContext, collection cty.Value, name string, children []*hcl.EvalContext) {
	if s == nil {
		return
	}
	collection, marks := s.value(forEach, ctx, collection).Unmark()
	for it, i := collection.ElementIterator(), 0; it.Next(); i++ {
		key, value := it.Element()
		child := s.context(ctx).NewChild()
		child.Variables = map[string]cty.Value{name: cty.ObjectVal(map[string]cty.Value{
			"key": key.WithMarks(marks), "value": value.WithMarks(marks),
		})}
		s.contexts[children[i]] = child
	}
}

// context returns the context with marked values for ctx. One that was not
// prepared, such as that of a count instance, adds no sensitive values to its
// parent.
func (s *terraformSensitivity) context(ctx *hcl.EvalContext) *hcl.EvalContext {
	marked, ok := s.contexts[ctx]
	if !ok {
		marked = s.context(ctx.Parent()).NewChild()
		marked.Variables = ctx.Variables
		s.contexts[ctx] = marked
	}
	return marked
}

// value returns val, the value of expr in ctx, with its sensitive parts marked.
func (s *terraformSensitivity) value(expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) cty.Value {
	if s == nil {
		return val
	}
	marked, diags := expr.Value(s.context(ctx))
	if diags.HasErrors() {
		marked = cty.NilVal
	}
	return terraformWithMarksOf(val, marked)
}

// setLocal records val, the value of the local name in ctx.
func (s *terraformSensitivity) setLocal(name string, expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) {
	if s != nil {
		s.locals[name] = s.value(expr, ctx, val)
	}
}

// terraformSensitiveValue stands for a sensitive value in a manifest that is
// being converted, until takeFields replaces it by the value.
type terraformSensitiveValue struct{ value any }

// markFields puts a terraformSensitiveValue in the place of every sensitive
// value in converted, which is made from val, the value of expr in ctx.
func (s *terraformSensitivity) markFields(converted any, expr hcl.Expression, ctx *hcl.EvalContext, val cty.Value) any {
	if s == nil {
		return converted
	}
	return markTerraformFields(converted, s.value(expr, ctx, val), false)
}

func markTerraformFields(converted any, val cty.Value, sensitive bool) any {
	sensitive = sensitive || val.IsMarked()
	if !sensitive && !val.ContainsMarked() {
		return converted
	}
	val, _ = val.Unmark()
	switch c := converted.(type) {
	case nil:
	case map[string]any:
		for key, elem := range val.AsValueMap() {
			c[key] = markTerraformFields(c[key], elem, sensitive)
		}
	case []any:
		for i, elem := range val.AsValueSlice() {
			c[i] = markTerraformFields(c[i], elem, sensitive)
		}
	default:
		return terraformSensitiveValue{converted}
	}
	return converted
}

// takeFields replaces every terraformSensitiveValue in object by its value and
// returns their paths, made of the keys of maps and the indexes of lists.
func (s *terraformSensitivity) takeFields(object map[string]any) [][]any {
	if s == nil {
		return nil
	}
	var fields [][]any
	var take func(value any, path []any) any
	take = func(value any, path []any) any {
		switch v := value.(type) {
		case terraformSensitiveValue:
			fields = append(fields, slices.Clone(path))
			return v.value
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(v)) {
				v[key] = take(v[key], append(path, key))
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

// terraformWorkloadFields returns fields, paths in object, as paths in the
// workloads that are read from it. The items of a List share one location, so a
// field that is sensitive in one of them counts as sensitive in all.
func terraformWorkloadFields(object map[string]any, fields [][]any) [][]any {
	if _, isList, _ := listEnvelopeKind(object); !isList {
		return fields
	}
	items, _ := object["items"].([]any)
	itemFields := make([][][]any, len(items))
	for _, field := range fields {
		if len(field) > 2 && field[0] == "items" {
			i := field[1].(int)
			itemFields[i] = append(itemFields[i], field[2:])
		}
	}
	var all [][]any
	for i, item := range items {
		if itemObject, ok := item.(map[string]any); ok {
			all = append(all, terraformWorkloadFields(itemObject, itemFields[i])...)
		}
	}
	return all
}
