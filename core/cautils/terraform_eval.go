package cautils

import (
	"crypto/md5"  // #nosec G501 -- Terraform's md5 function, not used for security
	"crypto/sha1" // #nosec G505 -- Terraform's sha1 function, not used for security
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/customdecode"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	ctyyaml "github.com/zclconf/go-cty-yaml"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// unboundedTerraformFunctions are the functions available to Terraform expressions
// before size limits are applied; see terraformFunctions.
//
// sensitive is left out on purpose: only the values of sensitive variables are
// kept track of (see terraformSensitivity), so any other one in a field that
// reports don't mask, such as an annotation, would be written to them in plain
// text. A resource that uses it is reported as skipped.
var unboundedTerraformFunctions = map[string]function.Function{
	"abs":             stdlib.AbsoluteFunc,
	"alltrue":         allTrueFunc,
	"anytrue":         anyTrueFunc,
	"base64decode":    base64DecodeFunc,
	"base64encode":    base64EncodeFunc,
	"base64sha256":    stringHashFunc(sha256.New, base64.StdEncoding.EncodeToString),
	"base64sha512":    stringHashFunc(sha512.New, base64.StdEncoding.EncodeToString),
	"can":             tryfunc.CanFunc,
	"ceil":            stdlib.CeilFunc,
	"chomp":           stdlib.ChompFunc,
	"chunklist":       stdlib.ChunklistFunc,
	"coalesce":        coalesceFunc,
	"coalescelist":    stdlib.CoalesceListFunc,
	"compact":         stdlib.CompactFunc,
	"concat":          stdlib.ConcatFunc,
	"contains":        stdlib.ContainsFunc,
	"csvdecode":       stdlib.CSVDecodeFunc,
	"distinct":        stdlib.DistinctFunc,
	"element":         stdlib.ElementFunc,
	"endswith":        endsWithFunc,
	"flatten":         stdlib.FlattenFunc,
	"floor":           stdlib.FloorFunc,
	"format":          stdlib.FormatFunc,
	"formatlist":      stdlib.FormatListFunc,
	"indent":          stdlib.IndentFunc,
	"index":           listIndexFunc,
	"join":            stdlib.JoinFunc,
	"jsondecode":      stdlib.JSONDecodeFunc,
	"jsonencode":      stdlib.JSONEncodeFunc,
	"keys":            stdlib.KeysFunc,
	"length":          lengthFunc,
	"log":             stdlib.LogFunc,
	"lookup":          lookupFunc,
	"lower":           stdlib.LowerFunc,
	"max":             stdlib.MaxFunc,
	"merge":           stdlib.MergeFunc,
	"md5":             stringHashFunc(md5.New, hex.EncodeToString),
	"min":             stdlib.MinFunc,
	"nonsensitive":    nonsensitiveFunc,
	"one":             oneFunc,
	"parseint":        stdlib.ParseIntFunc,
	"pow":             stdlib.PowFunc,
	"range":           stdlib.RangeFunc,
	"regex":           stdlib.RegexFunc,
	"regexall":        stdlib.RegexAllFunc,
	"replace":         replaceFunc,
	"reverse":         stdlib.ReverseListFunc,
	"setintersection": stdlib.SetIntersectionFunc,
	"setsubtract":     stdlib.SetSubtractFunc,
	"setunion":        stdlib.SetUnionFunc,
	"sha1":            stringHashFunc(sha1.New, hex.EncodeToString),
	"sha256":          stringHashFunc(sha256.New, hex.EncodeToString),
	"sha512":          stringHashFunc(sha512.New, hex.EncodeToString),
	"signum":          stdlib.SignumFunc,
	"slice":           stdlib.SliceFunc,
	"sort":            stdlib.SortFunc,
	"split":           stdlib.SplitFunc,
	"startswith":      startsWithFunc,
	"strcontains":     strContainsFunc,
	"strrev":          stdlib.ReverseFunc,
	"substr":          stdlib.SubstrFunc,
	"sum":             sumFunc,
	"title":           stdlib.TitleFunc,
	"tobool":          stdlib.MakeToFunc(cty.Bool),
	"tolist":          stdlib.MakeToFunc(cty.List(cty.DynamicPseudoType)),
	"tomap":           stdlib.MakeToFunc(cty.Map(cty.DynamicPseudoType)),
	"tonumber":        stdlib.MakeToFunc(cty.Number),
	"toset":           stdlib.MakeToFunc(cty.Set(cty.DynamicPseudoType)),
	"tostring":        stdlib.MakeToFunc(cty.String),
	"trim":            stdlib.TrimFunc,
	"trimprefix":      stdlib.TrimPrefixFunc,
	"trimspace":       stdlib.TrimSpaceFunc,
	"trimsuffix":      stdlib.TrimSuffixFunc,
	"try":             tryfunc.TryFunc,
	"upper":           stdlib.UpperFunc,
	"values":          stdlib.ValuesFunc,
	"yamldecode":      yamlDecodeFunc,
	"yamlencode":      ctyyaml.YAMLEncodeFunc,
	"zipmap":          stdlib.ZipmapFunc,
}

const (
	// maxTerraformLocalSize caps the size of a single resolved local.
	maxTerraformLocalSize = 1 << 20
	// maxTerraformLocalsTotalSize caps the combined size of every local value
	// evaluated for one module, including values rejected for being too large,
	// so that many individually small locals cannot exhaust memory.
	maxTerraformLocalsTotalSize = 16 << 20
)

var coalesceFunc = function.New(&function.Spec{
	VarParam: &function.Parameter{
		Name: "expressions",
		Type: customdecode.ExpressionClosureType,
	},
	Type: func(args []cty.Value) (cty.Type, error) {
		if len(args) == 0 {
			return cty.NilType, fmt.Errorf("no non-null, non-empty-string arguments")
		}
		return cty.DynamicPseudoType, nil
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		return evaluateCoalesce(args)
	},
})

func evaluateCoalesce(args []cty.Value) (cty.Value, error) {
	if len(args) == 0 {
		return cty.NilVal, fmt.Errorf("no non-null, non-empty-string arguments")
	}
	var selectedVal cty.Value
	var selectedIdx = -1
	var marks []cty.ValueMarks
	// Like Terraform, the result type unifies every argument's type, including
	// the typed nulls and empty strings skipped before and after the selected value.
	var types []cty.Type
	for i, arg := range args {
		closure := customdecode.ExpressionClosureFromVal(arg)
		v, moreDiags := closure.Value()
		if moreDiags.HasErrors() {
			return cty.NilVal, moreDiags
		}
		v, argMarks := v.UnmarkDeep()
		marks = append(marks, argMarks)
		if !v.IsKnown() {
			return v.WithMarks(marks...), nil
		}
		if ty := terraformCoalesceArgumentType(v); ty != cty.NilType {
			types = append(types, ty)
		}
		if v.IsNull() || (v.Type() == cty.String && v.AsString() == "") {
			continue
		}
		selectedVal = v
		selectedIdx = i
		break
	}
	if selectedIdx == -1 {
		return cty.NilVal, fmt.Errorf("no non-null, non-empty-string arguments")
	}

	for _, arg := range args[selectedIdx+1:] {
		closure := customdecode.ExpressionClosureFromVal(arg)
		v, moreDiags := closure.Value()
		if moreDiags.HasErrors() {
			continue
		}
		if ty := terraformCoalesceArgumentType(v); ty != cty.NilType {
			types = append(types, ty)
		}
	}

	if len(types) > 1 {
		targetType, _ := convert.UnifyUnsafe(types)
		if targetType == cty.NilType {
			return cty.NilVal, fmt.Errorf("all arguments must have the same type")
		}
		if !targetType.Equals(selectedVal.Type()) {
			if terraformValueSize(selectedVal, maxTerraformFunctionSize) > maxTerraformFunctionSize {
				return cty.NilVal, fmt.Errorf("coalesce: argument exceeds the size limit of %d bytes", maxTerraformFunctionSize)
			}
			converted, err := convert.Convert(selectedVal, targetType)
			if err != nil {
				return cty.NilVal, err
			}
			if terraformValueSize(converted, maxTerraformFunctionSize) > maxTerraformFunctionSize {
				return cty.NilVal, fmt.Errorf("coalesce: argument exceeds the size limit of %d bytes", maxTerraformFunctionSize)
			}
			return converted.WithMarks(marks...), nil
		}
	}

	if terraformValueSize(selectedVal, maxTerraformFunctionSize) > maxTerraformFunctionSize {
		return cty.NilVal, fmt.Errorf("coalesce: argument exceeds the size limit of %d bytes", maxTerraformFunctionSize)
	}

	return selectedVal.WithMarks(marks...), nil
}

// terraformCoalesceArgumentType returns the type an argument contributes to
// coalesce's result type, or cty.NilType if it contributes none. A typed null
// or an empty string still contributes its type, as in Terraform: in
// coalesce("", 123) the result is the string "123". An untyped null and an
// unknown value contribute none.
func terraformCoalesceArgumentType(value cty.Value) cty.Type {
	if !value.IsKnown() || value.Type() == cty.DynamicPseudoType {
		return cty.NilType
	}
	return value.Type()
}

// lookupFunc follows Terraform's lookup (internal/lang/funcs.LookupFunc)
// rather than go-cty's stdlib.LookupFunc, which accepts neither a null nor an
// untyped default. The default must allow both: lookup(m, "key", null) is a
// common idiom, and an untyped null has type cty.DynamicPseudoType, for which
// go-cty would otherwise return an unknown result without calling Impl.
var lookupFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "inputMap", Type: cty.DynamicPseudoType},
		{Name: "key", Type: cty.String},
	},
	VarParam: &function.Parameter{Name: "default", Type: cty.DynamicPseudoType, AllowNull: true, AllowDynamicType: true},
	Type: func(args []cty.Value) (cty.Type, error) {
		if len(args) > 3 {
			return cty.NilType, fmt.Errorf("lookup() takes at most three arguments")
		}
		if len(args) < 3 {
			return cty.DynamicPseudoType, nil
		}
		ty := args[0].Type()
		switch {
		case ty.IsObjectType():
			// Type receives unknown arguments; until the key is known the
			// attribute, and so the result type, can't be chosen.
			if !args[1].IsKnown() {
				return cty.DynamicPseudoType, nil
			}
			if key := args[1].AsString(); ty.HasAttribute(key) {
				return ty.AttributeType(key), nil
			}
			return args[2].Type(), nil
		case ty.IsMapType():
			if _, err := convert.Convert(args[2], ty.ElementType()); err != nil {
				return cty.NilType, function.NewArgErrorf(2, "the default value must have the same type as the map elements")
			}
			return ty.ElementType(), nil
		}
		return cty.NilType, function.NewArgErrorf(0, "lookup() requires a map as the first argument")
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		ty := args[0].Type()
		key := args[1].AsString()
		switch {
		case ty.IsObjectType() && ty.HasAttribute(key):
			return args[0].GetAttr(key), nil
		case ty.IsMapType() && args[0].HasIndex(args[1]).True():
			return args[0].Index(args[1]), nil
		case len(args) == 3:
			return convert.Convert(args[2], retType)
		case ty.IsObjectType() || ty.IsMapType():
			return cty.NilVal, fmt.Errorf("lookup failed to find key %q", key)
		}
		return cty.NilVal, fmt.Errorf("lookup() requires a map as the first argument")
	},
})

var base64EncodeFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "str", Type: cty.String}},
	Type:   function.StaticReturnType(cty.String),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		return cty.StringVal(base64.StdEncoding.EncodeToString([]byte(args[0].AsString()))), nil
	},
})

var base64DecodeFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "str", Type: cty.String}},
	Type:   function.StaticReturnType(cty.String),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		decoded, err := base64.StdEncoding.DecodeString(args[0].AsString())
		if err != nil {
			return cty.UnknownVal(cty.String), fmt.Errorf("failed to decode base64 data: %w", err)
		}
		if !utf8.Valid(decoded) {
			return cty.UnknownVal(cty.String), fmt.Errorf("decoded base64 data is not valid UTF-8")
		}
		return cty.StringVal(string(decoded)), nil
	},
})

// lengthFunc follows Terraform's length (internal/lang/funcs.LengthFunc): it
// counts the characters of a string and the elements or attributes of any
// collection or structural value. go-cty's stdlib.Length rejects objects, and
// an HCL object literal ({ a = ... }), a local built from one and an untyped
// variable default are all objects.
var lengthFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType, AllowDynamicType: true}},
	Type:   function.StaticReturnType(cty.Number),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		ty := args[0].Type()
		switch {
		case ty == cty.String:
			return stdlib.Strlen(args[0])
		case ty.IsObjectType():
			return cty.NumberIntVal(int64(len(ty.AttributeTypes()))), nil
		case ty.IsTupleType():
			return cty.NumberIntVal(int64(len(ty.TupleElementTypes()))), nil
		case ty.IsListType() || ty.IsMapType() || ty.IsSetType():
			return args[0].Length(), nil
		default:
			return cty.UnknownVal(cty.Number), fmt.Errorf("argument must be a string, a collection type, or a structural type")
		}
	},
})

var replaceFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "str", Type: cty.String},
		{Name: "substr", Type: cty.String},
		{Name: "replace", Type: cty.String},
	},
	Type: function.StaticReturnType(cty.String),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		substr := args[1].AsString()
		if len(substr) > 1 && strings.HasPrefix(substr, "/") && strings.HasSuffix(substr, "/") {
			return stdlib.RegexReplace(args[0], cty.StringVal(substr[1:len(substr)-1]), args[2])
		}
		return stdlib.Replace(args[0], args[1], args[2])
	},
})

type terraformVariable struct {
	ty       cty.Type
	defaults *typeexpr.Defaults
	// nonNullable is set by nullable = false. Terraform then replaces a null
	// value with the default, and rejects it when there is none
	// (PrepareFinalInputVariableValue).
	nonNullable bool
	// sensitive is set by sensitive = true.
	sensitive bool
	// defaultVal is the converted default, cty.NilVal without one.
	defaultVal cty.Value
}

func newTerraformVariable(typeAttr *hcl.Attribute) terraformVariable {
	if typeAttr == nil {
		return terraformVariable{ty: cty.DynamicPseudoType}
	}
	ty, defaults, diags := terraformTypeConstraint(typeAttr.Expr)
	if diags.HasErrors() {
		return terraformVariable{ty: cty.DynamicPseudoType}
	}
	return terraformVariable{ty: ty, defaults: defaults}
}

// terraformTypeConstraint decodes a variable's type constraint as Terraform
// does, accepting the legacy shorthands list and map, written as a bare
// keyword, for list(any) and map(any). Only the whole expression is checked
// for them: Terraform rejects the shorthands inside another type constraint.
func terraformTypeConstraint(expr hcl.Expression) (cty.Type, *typeexpr.Defaults, hcl.Diagnostics) {
	switch hcl.ExprAsKeyword(expr) {
	case "list":
		return cty.List(cty.DynamicPseudoType), nil, nil
	case "map":
		return cty.Map(cty.DynamicPseudoType), nil, nil
	}
	return typeexpr.TypeConstraintWithDefaults(expr)
}

func (v terraformVariable) convert(val cty.Value) (cty.Value, error) {
	if v.defaults != nil {
		val = v.defaults.Apply(val)
	}
	return convert.Convert(val, v.ty)
}

func terraformValueSize(val cty.Value, budget int) int {
	val, _ = val.Unmark()
	if val.IsNull() || !val.IsKnown() {
		return 1
	}
	ty := val.Type()
	switch {
	case ty == cty.String:
		return 1 + len(val.AsString())
	case ty.IsObjectType() || ty.IsMapType() || ty.IsTupleType() || ty.IsListType() || ty.IsSetType():
		// Object and map keys are counted too: they are retained with the
		// value and written out whenever it is serialized.
		keyed := ty.IsObjectType() || ty.IsMapType()
		size := 1
		for it := val.ElementIterator(); it.Next() && size <= budget; {
			key, elem := it.Element()
			if keyed {
				size += 1 + len(key.AsString())
			}
			size += terraformValueSize(elem, budget-size)
		}
		return size
	case ty == cty.Number:
		return terraformNumberSize(val)
	default:
		return 1
	}
}

// newTerraformEvalContext returns the context of a module. Without files, its
// expressions can't use files.
func newTerraformEvalContext(vars, locals map[string]cty.Value, files ...*terraformFiles) *hcl.EvalContext {
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var":   cty.ObjectVal(vars),
			"local": cty.ObjectVal(locals),
		},
		Functions: terraformFunctions,
	}
	for _, f := range files {
		f.extend(ctx)
	}
	return ctx
}

func terraformVarFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var base, auto []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
		case name == "terraform.tfvars" || name == "terraform.tfvars.json":
			base = append(base, filepath.Join(dir, name))
		case strings.HasSuffix(name, ".auto.tfvars") || strings.HasSuffix(name, ".auto.tfvars.json"):
			auto = append(auto, filepath.Join(dir, name))
		}
	}
	return append(base, auto...)
}

// applyTerraformVarFiles sets the values of the variable files in dir. It also
// returns the files it left out because they lead out of workspaceDir.
func applyTerraformVarFiles(parser *hclparse.Parser, dir, workspaceDir string, declared map[string]terraformVariable, values map[string]cty.Value) (outsideFiles []string, errs []error) {
	setBy := map[string]string{} // variable → the file whose value is in effect
	for _, f := range terraformVarFiles(dir) {
		if workspaceDir != "" && !pathcontainment.IsPathContained(workspaceDir, f) {
			logger.L().Warning("Skipping Terraform variable file outside workspace root", helpers.String("path", f), helpers.String("workspace", workspaceDir))
			outsideFiles = append(outsideFiles, f)
			continue
		}
		content, err := readTerraformFile(f)
		if err != nil {
			errs = append(errs, fmt.Errorf("reading %s: %w", f, err))
			continue
		}
		var file *hcl.File
		var diags hcl.Diagnostics
		if strings.HasSuffix(f, ".json") {
			file, diags = parser.ParseJSON(content, f)
		} else {
			file, diags = parser.ParseHCL(content, f)
		}
		if diags.HasErrors() {
			errs = append(errs, fmt.Errorf("parsing %s: %w", f, diags))
			continue
		}
		attrs, diags := file.Body.JustAttributes()
		if diags.HasErrors() {
			errs = append(errs, fmt.Errorf("parsing %s: %w", f, diags))
			continue
		}
		for name, attr := range attrs {
			variable, ok := declared[name]
			if !ok {
				continue
			}
			val, diags := attr.Expr.Value(nil)
			if diags.HasErrors() {
				errs = append(errs, fmt.Errorf("%s: variable %q: %w", f, name, diags))
				continue
			}
			val, err = variable.convert(val)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: variable %q: %w", f, name, err))
				continue
			}
			values[name] = val
			setBy[name] = f
		}
	}
	// nullable = false applies to the value in effect, after later files have
	// overridden earlier ones, as in Terraform (PrepareFinalInputVariableValue):
	// a null gives the default, and is rejected when there is none. A rejected
	// variable is left unset rather than keeping a value the null overrode.
	names := make([]string, 0, len(setBy))
	for name := range setBy {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		variable := declared[name]
		if !values[name].IsNull() || !variable.nonNullable {
			continue
		}
		if variable.defaultVal != cty.NilVal {
			values[name] = variable.defaultVal
			continue
		}
		delete(values, name)
		errs = append(errs, fmt.Errorf("%s: variable %q: the variable is not nullable and has no default, so it may not be set to null", setBy[name], name))
	}
	return outsideFiles, errs
}

func resolveLocals(files []*hcl.File, vars map[string]cty.Value, sensitivity *terraformSensitivity, moduleFiles ...*terraformFiles) (map[string]cty.Value, map[string]hcl.Expression) {
	pending := map[string]hcl.Expression{}
	schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "locals"}}}
	for _, file := range files {
		content, _, _ := file.Body.PartialContent(schema)
		for _, block := range content.Blocks {
			attrs, _ := block.Body.JustAttributes()
			for name, attr := range attrs {
				pending[name] = attr.Expr
			}
		}
	}

	localExpressions := maps.Clone(pending)
	sensitivity.setLocals(localExpressions)
	resolved := map[string]cty.Value{}
	budget := maxTerraformLocalsTotalSize
	for len(pending) > 0 {
		var ready []string
		for name, expr := range pending {
			if !referencesPendingLocal(expr, pending) {
				ready = append(ready, name)
			}
		}
		if len(ready) == 0 {
			break
		}
		// Evaluate in a stable order so the locals kept under the budget are deterministic.
		sort.Strings(ready)
		evalCtx := newTerraformEvalContext(vars, resolved, moduleFiles...)
		sensitivity.bind(evalCtx)
		for _, name := range ready {
			if budget <= 0 {
				logger.L().Warning("Skipping remaining Terraform locals: total size limit reached",
					helpers.Int("skipped", len(pending)))
				return resolved, localExpressions
			}
			expr := pending[name]
			val, diags := expr.Value(evalCtx)
			delete(pending, name)
			if diags.HasErrors() {
				continue
			}
			if val.IsNull() && hasUnresolvableVariables(expr, evalCtx) {
				val = cty.UnknownVal(cty.DynamicPseudoType)
			}
			limit := min(maxTerraformLocalSize, budget)
			size := terraformValueSize(val, limit)
			budget -= size
			if size > limit {
				logger.L().Warning("Skipping Terraform local that exceeds the size limit", helpers.String("local", name))
				continue
			}
			resolved[name] = val
			sensitivity.setLocal(name, expr, evalCtx, val)
		}
	}
	return resolved, localExpressions
}

func referencesPendingLocal(expr hcl.Expression, pending map[string]hcl.Expression) bool {
	for _, traversal := range expr.Variables() {
		if traversal.RootName() != "local" || len(traversal) < 2 {
			continue
		}
		var name string
		switch step := traversal[1].(type) {
		case hcl.TraverseAttr:
			name = step.Name
		case hcl.TraverseIndex:
			if step.Key.Type() == cty.String && step.Key.IsKnown() {
				name = step.Key.AsString()
			}
		}
		if _, ok := pending[name]; ok {
			return true
		}
	}
	return false
}
