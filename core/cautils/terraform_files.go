package cautils

import (
	"crypto/md5"  //nolint:gosec // Terraform's filemd5
	"crypto/sha1" //nolint:gosec // Terraform's filesha1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"maps"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

// maxTerraformFilesCacheSize caps the content kept of the files that the
// expressions of one module read. Files beyond it are read again when needed.
const maxTerraformFilesCacheSize = 16 << 20

var (
	// errTerraformFileMissing is returned for a file that does not exist, for
	// which Terraform fails too.
	errTerraformFileMissing = errors.New("no such file")
	// errTerraformFileNotRead is returned for a file that may exist, but that
	// the scan does not read.
	errTerraformFileNotRead = errors.New("the file is not read")
)

// terraformFiles gives the expressions of a module the files they name, and
// the path object with the folders these names usually start with.
//
// A scanned module is untrusted, and what it reads can end up in a report. So
// it can only read regular files in the folders of roots, after following
// symlinks, and that the scan does not exclude. The value of a function that
// reads another file is unknown rather than an error: Terraform could read it,
// so try() must not take a fallback in its place.
type terraformFiles struct {
	// rootDir is the folder of the root module. Terraform is usually run in
	// it, so that is where a relative path starts.
	rootDir   string
	moduleDir string
	roots     []string
	filter    *PathFilter

	cache     map[string][]byte
	cacheSize int
	// used is set once an expression, or one of the module that calls this
	// one, got something from a file.
	used      bool
	functions map[string]function.Function
}

func newTerraformFiles(rootDir, moduleDir string, roots []string, filter *PathFilter) *terraformFiles {
	f := &terraformFiles{rootDir: rootDir, moduleDir: moduleDir, roots: roots, filter: filter, cache: map[string][]byte{}}
	encoded := func(newHash func() hash.Hash, encode func([]byte) string) function.Function {
		return f.contentFunc(func(content []byte) (string, error) {
			h := newHash()
			h.Write(content)
			return encode(h.Sum(nil)), nil
		})
	}
	functions := map[string]function.Function{
		"file": f.contentFunc(func(content []byte) (string, error) {
			if !utf8.Valid(content) {
				return "", errors.New("the file is not valid UTF-8; use filebase64 for a binary file")
			}
			return string(content), nil
		}),
		"filebase64": f.contentFunc(func(content []byte) (string, error) {
			return base64.StdEncoding.EncodeToString(content), nil
		}),
		"filebase64sha256": encoded(sha256.New, base64.StdEncoding.EncodeToString),
		"filebase64sha512": encoded(sha512.New, base64.StdEncoding.EncodeToString),
		"fileexists":       f.existsFunc(),
		"filemd5":          encoded(md5.New, hex.EncodeToString),
		"filesha1":         encoded(sha1.New, hex.EncodeToString),
		"filesha256":       encoded(sha256.New, hex.EncodeToString),
		"filesha512":       encoded(sha512.New, hex.EncodeToString),
	}
	inTemplates := maps.Clone(terraformFunctions)
	maps.Copy(inTemplates, boundTerraformFunctions(functions, maxTerraformFunctionSize))
	// As in Terraform, a template can't render another one.
	f.functions = maps.Clone(inTemplates)
	f.functions["templatefile"] = boundTerraformFunction("templatefile", f.templateFunc(inTemplates), nil, maxTerraformFunctionSize)
	return f
}

// extend adds the functions and the path object to ctx, the context of a module.
func (f *terraformFiles) extend(ctx *hcl.EvalContext) {
	if f == nil {
		return
	}
	module, err := filepath.Rel(f.rootDir, f.moduleDir)
	if err != nil {
		return
	}
	// path.cwd is left out, since it isn't known where Terraform is run.
	ctx.Variables["path"] = cty.ObjectVal(map[string]cty.Value{
		"module": cty.StringVal(filepath.ToSlash(module)),
		"root":   cty.StringVal("."),
	})
	ctx.Functions = f.functions
}

// read returns the content of the file an expression names.
func (f *terraformFiles) read(name string) ([]byte, error) {
	path, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	if content, ok := f.cache[path]; ok {
		return content, nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxTerraformFunctionSize {
		return nil, errTerraformFileNotRead
	}
	content, err := readTerraformFile(path)
	if err != nil || len(content) > maxTerraformFunctionSize {
		return nil, errTerraformFileNotRead
	}
	f.used = true
	if f.cacheSize+len(content) <= maxTerraformFilesCacheSize {
		f.cache[path] = content
		f.cacheSize += len(content)
	}
	return content, nil
}

// resolve returns the path of the file an expression names, if the scan may
// read it.
func (f *terraformFiles) resolve(name string) (string, error) {
	path := filepath.FromSlash(name)
	if !filepath.IsAbs(path) {
		if filepath.VolumeName(path) != "" || (path != "" && os.IsPathSeparator(path[0])) {
			return "", errTerraformFileNotRead // relative to a drive of Windows
		}
		path = filepath.Join(f.rootDir, path)
	}
	path = filepath.Clean(path)
	// A path that does not exist can't be resolved, so the folder that would
	// have it is checked. Whether a file exists elsewhere is not told.
	existing, missing := path, false
	for {
		_, err := os.Lstat(existing)
		if err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if !errors.Is(err, os.ErrNotExist) || parent == existing {
			return "", errTerraformFileNotRead
		}
		existing, missing = parent, true
	}
	if len(f.roots) == 0 || f.filter.Excluded(path, false) {
		return "", errTerraformFileNotRead
	}
	for _, root := range f.roots {
		if !pathcontainment.IsPathContained(root, existing) {
			return "", errTerraformFileNotRead
		}
	}
	if missing {
		return "", errTerraformFileMissing
	}
	// A symlink must not lead to an excluded file either.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || f.filter.Excluded(resolved, false) {
		return "", errTerraformFileNotRead
	}
	return resolved, nil
}

// unread reports whether err is for a file that Terraform may be able to read,
// and logs it.
func (f *terraformFiles) unread(name string, err error) bool {
	if !errors.Is(err, errTerraformFileNotRead) {
		return false
	}
	logger.L().Debug("Terraform expression uses a file that is not read: it is outside the scanned folder, excluded, too large or not a regular file",
		helpers.String("file", name), helpers.String("module", f.moduleDir))
	return true
}

// contentFunc returns a function of the content of a file.
func (f *terraformFiles) contentFunc(convert func([]byte) (string, error)) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			name := args[0].AsString()
			content, err := f.read(name)
			if f.unread(name, err) {
				return cty.UnknownVal(cty.String), nil
			}
			if err != nil {
				return cty.UnknownVal(cty.String), function.NewArgError(0, err)
			}
			text, err := convert(content)
			if err != nil {
				return cty.UnknownVal(cty.String), function.NewArgError(0, err)
			}
			return cty.StringVal(text), nil
		},
	})
}

func (f *terraformFiles) existsFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			name := args[0].AsString()
			path, err := f.resolve(name)
			if errors.Is(err, errTerraformFileMissing) {
				return cty.False, nil
			}
			if f.unread(name, err) {
				return cty.UnknownVal(cty.Bool), nil
			}
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() {
				return cty.UnknownVal(cty.Bool), function.NewArgErrorf(0, "it is not a regular file")
			}
			return cty.True, nil
		},
	})
}

// templateFunc returns templatefile. The type of its result is known only once
// the template is rendered, as a template with a single interpolation can give
// a value of any type.
func (f *terraformFiles) templateFunc(functions map[string]function.Function) function.Function {
	render := func(args []cty.Value) (cty.Value, error) {
		name := args[0].AsString()
		content, err := f.read(name)
		if f.unread(name, err) {
			return cty.DynamicVal, nil
		}
		if err != nil {
			return cty.DynamicVal, function.NewArgError(0, err)
		}
		if !utf8.Valid(content) {
			return cty.DynamicVal, function.NewArgErrorf(0, "the file is not valid UTF-8")
		}
		ty := args[1].Type()
		if !ty.IsObjectType() && !ty.IsMapType() {
			return cty.DynamicVal, function.NewArgErrorf(1, "the variables of a template must be a map")
		}
		// The name as it is written, so that an error has no local path.
		template, diags := hclsyntax.ParseTemplate(content, name, hcl.InitialPos)
		if diags.HasErrors() {
			return cty.DynamicVal, function.NewArgError(0, diags)
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{}, Functions: functions}
		maps.Copy(ctx.Variables, args[1].AsValueMap())
		for _, traversal := range template.Variables() {
			if root := traversal.RootName(); ctx.Variables[root] == cty.NilVal {
				return cty.DynamicVal, function.NewArgErrorf(1, "the template uses %q, which is not in its variables", root)
			}
		}
		// The scan does not have every function of Terraform. try() would hide
		// one that is missing.
		if hasUnavailableTerraformFunctions(template, ctx) {
			return cty.DynamicVal, nil
		}
		val, diags := template.Value(ctx)
		if diags.HasErrors() {
			return cty.DynamicVal, function.NewArgError(0, diags)
		}
		return val, nil
	}
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "path", Type: cty.String},
			{Name: "vars", Type: cty.DynamicPseudoType},
		},
		Type: func(args []cty.Value) (cty.Type, error) {
			if !args[0].IsKnown() || !args[1].IsWhollyKnown() {
				return cty.DynamicPseudoType, nil
			}
			val, err := render(args)
			return val.Type(), err
		},
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if !args[1].IsWhollyKnown() {
				return cty.DynamicVal, nil
			}
			return render(args)
		},
	})
}
