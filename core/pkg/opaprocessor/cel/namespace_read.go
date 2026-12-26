package cel

import (
	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
)

// WithoutNamespaceValidations returns a copy of the policy containing just
// the validations that can run without Namespace data. The declarations and
// validation order are preserved so the ordinary evaluator can still share a
// single activation and cost budget across the remaining validations.
func (e *Evaluator) WithoutNamespaceValidations(v *VAP) *VAP {
	filtered := *v
	filtered.Validations = make([]Validation, 0, len(v.Validations))
	probe := *v
	for i, validation := range v.Validations {
		probe.Validations = v.Validations[i : i+1]
		if !e.ReadsNamespaceObjectInValidations(&probe) {
			filtered.Validations = append(filtered.Validations, validation)
		}
	}
	return &filtered
}

// ReadsNamespaceObjectInValidations reports whether a validation can evaluate
// the Namespace object binding. Message expressions are intentionally absent:
// they only format an already-reached violation. Match conditions are also
// absent because admission always evaluates them with namespaceObject set to
// null. Variables are followed only when a validation references them, matching
// the evaluator's lazy variable semantics.
func (e *Evaluator) ReadsNamespaceObjectInValidations(v *VAP) bool {
	variables := make(map[string]string, len(v.Variables))
	allVariableNames := make([]string, 0, len(v.Variables))
	for _, variable := range v.Variables {
		variables[variable.Name] = variable.Expression
		allVariableNames = append(allVariableNames, variable.Name)
	}

	toVisit := make([]string, 0, len(v.Validations))
	for _, validation := range v.Validations {
		if readsNamespaceObject(e.env, validation.Expression) {
			return true
		}
		toVisit = appendReferencedVariables(toVisit, referencedVariables(e.env, validation.Expression), allVariableNames)
	}

	visited := make(map[string]struct{}, len(toVisit))
	for len(toVisit) > 0 {
		name := toVisit[0]
		toVisit = toVisit[1:]
		if _, seen := visited[name]; seen {
			continue
		}
		visited[name] = struct{}{}
		expression, found := variables[name]
		if !found {
			continue
		}
		if readsNamespaceObject(e.env, expression) {
			return true
		}
		toVisit = appendReferencedVariables(toVisit, referencedVariables(e.env, expression), allVariableNames)
	}
	return false
}

func appendReferencedVariables(toVisit []string, references variableReferences, allVariableNames []string) []string {
	toVisit = append(toVisit, references.names...)
	if references.hasUnclassifiedUse {
		// lazyVariables can be passed through CEL expressions before a later
		// operation reads a value. Until that flow is known, every declaration is
		// a possible dependency.
		toVisit = append(toVisit, allVariableNames...)
	}
	return toVisit
}

func readsNamespaceObject(env *cel.Env, expr string) bool {
	if expr == "" {
		return false
	}
	compiled, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return false // a malformed expression is already skipped by evaluation
	}
	root := celast.NavigateAST(compiled.NativeRep())
	for _, node := range celast.MatchDescendants(root, celast.KindMatcher(celast.IdentKind)) {
		if globalIdentifier(node, "namespaceObject") {
			return true
		}
	}
	return false
}

type variableReferences struct {
	names              []string
	hasUnclassifiedUse bool
}

// referencedVariables returns names referenced through variables.<name> and
// variables["name"]. Other uses of the global lazy map are recorded
// separately because they can flow through CEL expressions before reading any
// declared variable. The compiler resolves these accesses before this runs, so
// this follows the same dependency shape used by lazyVariables at evaluation.
func referencedVariables(env *cel.Env, expr string) variableReferences {
	if expr == "" {
		return variableReferences{}
	}
	compiled, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return variableReferences{}
	}
	seen := map[string]struct{}{}
	hasUnclassifiedUse := false
	root := celast.NavigateAST(compiled.NativeRep())
	for _, node := range celast.MatchDescendants(root, celast.KindMatcher(celast.IdentKind)) {
		if !globalIdentifier(node, "variables") {
			continue
		}
		receiver, parent, ok := unwrapDynamicVariableReceiver(node)
		if !ok {
			// A root variables or dyn(variables) expression can be returned by a
			// declared variable and dereferenced by a later expression.
			hasUnclassifiedUse = true
			continue
		}
		switch parent.Kind() {
		case celast.SelectKind:
			selection := parent.AsSelect()
			if selection.Operand().ID() == receiver.ID() {
				seen[selection.FieldName()] = struct{}{}
			} else {
				hasUnclassifiedUse = true
			}
		case celast.CallKind:
			name, dynamic, indexed := indexedVariableReference(receiver)
			if !indexed {
				hasUnclassifiedUse = true
				continue
			}
			if dynamic {
				hasUnclassifiedUse = true
			} else {
				seen[name] = struct{}{}
			}
		default:
			hasUnclassifiedUse = true
		}
	}
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	return variableReferences{names: result, hasUnclassifiedUse: hasUnclassifiedUse}
}

// unwrapDynamicVariableReceiver treats dyn(variables) as the same lazy map as
// variables. The wrapper is valid before either a select or index operation.
func unwrapDynamicVariableReceiver(node celast.NavigableExpr) (celast.NavigableExpr, celast.NavigableExpr, bool) {
	receiver := node
	parent, ok := receiver.Parent()
	for ok && parent.Kind() == celast.CallKind {
		call := parent.AsCall()
		args := call.Args()
		if call.FunctionName() != "dyn" || len(args) != 1 || args[0].ID() != receiver.ID() {
			break
		}
		receiver = parent
		parent, ok = receiver.Parent()
	}
	return receiver, parent, ok
}

// indexedVariableReference recognizes CEL's call-shaped index operation. It
// assumes a dyn(...) wrapper, if any, was already removed from receiver.
func indexedVariableReference(receiver celast.NavigableExpr) (name string, dynamic, indexed bool) {
	parent, ok := receiver.Parent()
	if !ok || parent.Kind() != celast.CallKind {
		return "", false, false
	}
	call := parent.AsCall()
	args := call.Args()
	if call.FunctionName() != "_[_]" || len(args) != 2 || args[0].ID() != receiver.ID() {
		return "", false, false
	}
	if args[1].Kind() != celast.LiteralKind {
		return "", true, true
	}
	key, ok := args[1].AsLiteral().(types.String)
	if !ok {
		return "", true, true
	}
	return string(key), false, true
}

// globalIdentifier reports whether node names the activation binding instead
// of a comprehension local. CEL keeps an explicitly global identifier as
// `.name`, which remains global even when an enclosing comprehension shadows
// the unqualified spelling.
func globalIdentifier(node celast.NavigableExpr, name string) bool {
	switch node.AsIdent() {
	case "." + name:
		return true
	case name:
		return !shadowedByComprehension(node, name)
	default:
		return false
	}
}

func shadowedByComprehension(node celast.NavigableExpr, name string) bool {
	child := node
	for {
		parent, ok := child.Parent()
		if !ok {
			return false
		}
		if parent.Kind() == celast.ComprehensionKind {
			c := parent.AsComprehension()
			binds := c.IterVar() == name || (c.HasIterVar2() && c.IterVar2() == name) || c.AccuVar() == name
			outerScope := child.ID() == c.IterRange().ID() || child.ID() == c.AccuInit().ID()
			if binds && !outerScope {
				return true
			}
		}
		child = parent
	}
}
