package cautils

import (
	"strconv"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

// terraformOrigin says whether a value is certainly sensitive, which is the same for each
// content of the sensitive variables. Only such a value is hidden if it is null.
//
// The marks of terraformSensitivity don't say that. merge skips a null together with its
// marks, and an expression that goes on if a part fails has no mark of that part then. So
// for many expressions, it depends on the content of a sensitive value whether a null has
// a mark, and a report that hides it only then tells more than one that shows it.
type terraformOrigin struct {
	kind terraformOriginKind
	// parts are the parts of a terraformInParts by their key or index, if from is nil.
	parts map[string]terraformOrigin
	// ty is the type of a terraformCertain, or cty.NilType if it isn't known. With from, it is
	// the type of the converted value.
	ty cty.Type
	// from is the origin of a value before its conversion to ty. It takes the place of parts,
	// as a copy of all parts could be much bigger than the original.
	from *terraformOrigin
}

type terraformOriginKind int

const (
	// terraformNotCertain is any value that the other kinds don't fit.
	terraformNotCertain terraformOriginKind = iota
	// terraformInParts is an object or a list whose parts have origins of their own.
	terraformInParts
	// terraformCertain is a value that is sensitive as a whole.
	terraformCertain
)

// part returns the origin of the part of o with this key or index.
func (o terraformOrigin) part(name string) terraformOrigin {
	ty := o.ty
	switch {
	case o.ty.IsCollectionType():
		ty = o.ty.ElementType()
	case o.ty.IsObjectType() && o.ty.HasAttribute(name):
		ty = o.ty.AttributeType(name)
	case o.from != nil:
		return terraformOrigin{}
	}
	switch {
	case o.from != nil:
		return o.from.part(name).convert(ty)
	case o.kind == terraformCertain:
		return terraformOrigin{kind: terraformCertain, ty: ty}
	}
	return o.parts[name]
}

// follow returns the origin of the part of o that steps lead to.
func (o terraformOrigin) follow(steps hcl.Traversal) terraformOrigin {
	for _, step := range steps {
		o = o.part(terraformStepName(step))
	}
	return o
}

// convert returns the origin of o as a value of type ty, the one of a variable.
func (o terraformOrigin) convert(ty cty.Type) terraformOrigin {
	switch {
	case ty == cty.DynamicPseudoType:
		return o
	case o.kind == terraformCertain:
		return terraformOrigin{kind: terraformCertain, ty: ty}
	case ty.IsObjectType(), ty.IsMapType(), ty.IsListType():
		return terraformOrigin{kind: o.kind, ty: ty, from: &o}
	}
	return terraformOrigin{}
}

// terraformOrigins finds the origins of the values of a module. It looks at the expressions,
// and only at the values of the ones that are open: nothing that they are made of is
// sensitive.
type terraformOrigins struct {
	// vars has the variables that aren't open.
	vars   map[string]terraformOrigin
	locals map[string]hcl.Expression
	// openLocals and localOrigins cache isOpenLocal and local.
	openLocals   map[string]bool
	localOrigins map[string]terraformOrigin
	module       *hcl.EvalContext
	// elements has the iterators, such as each, by the context that defines them.
	elements map[*hcl.EvalContext]terraformElement
}

// terraformElement is an element of a for_each.
type terraformElement struct {
	// origin has the parts key and value.
	origin            terraformOrigin
	isOpen, keyIsOpen bool
}

func newTerraformOrigins(declared map[string]terraformVariable, inputs *terraformModuleInputs) *terraformOrigins {
	c := &terraformOrigins{vars: map[string]terraformOrigin{}, openLocals: map[string]bool{}}
	for name, variable := range declared {
		if variable.sensitive {
			c.vars[name] = terraformOrigin{kind: terraformCertain, ty: variable.ty}
		} else if inputs != nil {
			if input, ok := inputs.origins[name]; ok {
				c.vars[name] = input.convert(variable.ty)
			}
		}
	}
	return c
}

func (c *terraformOrigins) bind(ctx *hcl.EvalContext) {
	c.module = ctx
	c.localOrigins = map[string]terraformOrigin{}
	c.startBlock()
}

func (c *terraformOrigins) startBlock() {
	c.elements = map[*hcl.EvalContext]terraformElement{}
}

// bindElements sets the origins for the contexts in children, which are for the elements of
// collection, the value of forEach in ctx.
func (c *terraformOrigins) bindElements(forEach hcl.Expression, ctx *hcl.EvalContext, collection cty.Value, children []*hcl.EvalContext) {
	origin, isOpen := c.of(forEach, ctx), c.isOpen(forEach, ctx)
	for it, i := collection.ElementIterator(), 0; it.Next(); i++ {
		key, _ := it.Element()
		parts := map[string]terraformOrigin{"value": origin.part(terraformPartName(key))}
		if origin.kind == terraformCertain {
			parts["key"] = terraformOrigin{kind: terraformCertain}
		}
		c.elements[children[i]] = terraformElement{
			origin: terraformOrigin{kind: terraformInParts, parts: parts},
			isOpen: isOpen, keyIsOpen: isOpen || origin.kind == terraformInParts,
		}
	}
}

// terraformPartName returns the name of the part that key selects, or "".
func terraformPartName(key cty.Value) string {
	if key.IsNull() || !key.IsKnown() || key.Type() == cty.Number && terraformNumberSize(key) > 1000 {
		return "" // also for 1e500000000, which is too long as text
	}
	name, err := convert.Convert(key, cty.String)
	if err != nil {
		return ""
	}
	return name.AsString()
}

func terraformStepName(step hcl.Traverser) string {
	switch step := step.(type) {
	case hcl.TraverseAttr:
		return step.Name
	case hcl.TraverseIndex:
		return terraformPartName(step.Key)
	}
	return ""
}

// isOpen reports whether nothing that the value of expr in ctx is made of is sensitive.
func (c *terraformOrigins) isOpen(expr hcl.Expression, ctx *hcl.EvalContext) bool {
	for _, traversal := range expr.Variables() {
		root, name := traversal.RootName(), ""
		if len(traversal) > 1 {
			name = terraformStepName(traversal[1])
		}
		_, definedIn := terraformScopeValue(ctx, root)
		element, isElement := c.elements[definedIn]
		_, sensitive := c.vars[name]
		switch {
		case isElement:
			if !element.isOpen && (!element.keyIsOpen || name != "key") {
				return false
			}
		case root == "var" && (name == "" || sensitive), root == "local" && (name == "" || !c.isOpenLocal(name)):
			return false
		}
	}
	return true
}

func (c *terraformOrigins) isOpenLocal(name string) bool {
	isOpen, ok := c.openLocals[name]
	if !ok {
		c.openLocals[name] = true // for a local that leads to itself, which has no value
		isOpen = c.locals[name] == nil || c.isOpen(c.locals[name], c.module)
		c.openLocals[name] = isOpen
	}
	return isOpen
}

func (c *terraformOrigins) local(name string) terraformOrigin {
	origin, ok := c.localOrigins[name]
	if !ok {
		c.localOrigins[name] = terraformOrigin{} // for a local that leads to itself
		origin = c.of(c.locals[name], c.module)
		c.localOrigins[name] = origin
	}
	return origin
}

// reference returns the origin of what traversal leads to in ctx.
func (c *terraformOrigins) reference(traversal hcl.Traversal, ctx *hcl.EvalContext) terraformOrigin {
	root, steps := traversal.RootName(), traversal[1:]
	_, definedIn := terraformScopeValue(ctx, root)
	if element, ok := c.elements[definedIn]; ok {
		return element.origin.follow(steps)
	}
	switch {
	case len(steps) == 0:
	case root == "var":
		return c.vars[terraformStepName(steps[0])].follow(steps[1:])
	case root == "local":
		return c.local(terraformStepName(steps[0])).follow(steps[1:])
	}
	return terraformOrigin{}
}

// of returns the origin of the value of expr in ctx. It is certain for a sensitive variable,
// a part of one, and for merge with a sensitive map. merge skips such a map if it is null,
// and the other arguments must not tell it.
func (c *terraformOrigins) of(expr hcl.Expression, ctx *hcl.EvalContext) terraformOrigin {
	switch e := expr.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return c.reference(e.Traversal, ctx)
	case *hclsyntax.RelativeTraversalExpr:
		return c.of(e.Source, ctx).follow(e.Traversal)
	case *hclsyntax.IndexExpr:
		return c.of(e.Collection, ctx).part(c.nameOf(e.Key, ctx))
	case *hclsyntax.TemplateWrapExpr:
		return c.of(e.Wrapped, ctx)
	case *hclsyntax.ParenthesesExpr:
		return c.of(e.Expression, ctx)
	case *hclsyntax.TupleConsExpr:
		parts := make(map[string]terraformOrigin, len(e.Exprs))
		for i, part := range e.Exprs {
			parts[strconv.Itoa(i)] = c.of(part, ctx)
		}
		return terraformOrigin{kind: terraformInParts, parts: parts}
	case *hclsyntax.ObjectConsExpr:
		parts := make(map[string]terraformOrigin, len(e.Items))
		for _, item := range e.Items {
			name := c.nameOf(item.KeyExpr, ctx)
			if name == "" {
				return terraformOrigin{} // can replace any other item
			}
			parts[name] = c.of(item.ValueExpr, ctx)
		}
		return terraformOrigin{kind: terraformInParts, parts: parts}
	case *hclsyntax.FunctionCallExpr:
		for _, arg := range e.Args {
			if e.Name == "merge" && !e.ExpandFinal && c.of(arg, ctx).kind == terraformCertain {
				return terraformOrigin{kind: terraformCertain}
			}
		}
	}
	return terraformOrigin{}
}

// nameOf returns the name of the part that the value of key in ctx selects, or "" if it
// isn't open.
func (c *terraformOrigins) nameOf(key hcl.Expression, ctx *hcl.EvalContext) string {
	if !c.isOpen(key, ctx) {
		return ""
	}
	val, _ := key.Value(ctx)
	return terraformPartName(val)
}
