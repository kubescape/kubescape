package policytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
)

const (
	flaggedCaseName = "flagged"
	cleanCaseName   = "clean"
	dirPerm         = 0o755
	filePerm        = 0o644
)

var ruleNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ScaffoldOptions configures the rule directory Scaffold writes.
type ScaffoldOptions struct {
	Language    string
	Kind        string
	Description string
	Remediation string
	Force       bool
}

type workloadKind struct {
	apiVersion     string
	regoContainers string
	failedPathBase string
	manifest       func(name, containers string) string
}

var workloadKinds = map[string]workloadKind{
	"Pod": {
		apiVersion:     "v1",
		regoContainers: "wl.spec.containers[i]",
		failedPathBase: "spec.",
		manifest: func(name, containers string) string {
			return fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n  namespace: default\nspec:\n  containers:\n%s", name, indentBlock(containers, 4))
		},
	},
	"Deployment": {
		apiVersion:     "apps/v1",
		regoContainers: "wl.spec.template.spec.containers[i]",
		failedPathBase: "spec.template.spec.",
		manifest:       podTemplateManifest("apps/v1", "Deployment", ""),
	},
	"DaemonSet": {
		apiVersion:     "apps/v1",
		regoContainers: "wl.spec.template.spec.containers[i]",
		failedPathBase: "spec.template.spec.",
		manifest:       podTemplateManifest("apps/v1", "DaemonSet", ""),
	},
	"StatefulSet": {
		apiVersion:     "apps/v1",
		regoContainers: "wl.spec.template.spec.containers[i]",
		failedPathBase: "spec.template.spec.",
		manifest:       podTemplateManifest("apps/v1", "StatefulSet", "  serviceName: %s\n"),
	},
	"Job": {
		apiVersion:     "batch/v1",
		regoContainers: "wl.spec.template.spec.containers[i]",
		failedPathBase: "spec.template.spec.",
		manifest: func(name, containers string) string {
			return fmt.Sprintf("apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: %s\n  namespace: default\nspec:\n  template:\n    spec:\n      restartPolicy: Never\n      containers:\n%s", name, indentBlock(containers, 8))
		},
	},
	"CronJob": {
		apiVersion:     "batch/v1",
		regoContainers: "wl.spec.jobTemplate.spec.template.spec.containers[i]",
		failedPathBase: "spec.jobTemplate.spec.template.spec.",
		manifest: func(name, containers string) string {
			return fmt.Sprintf("apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: %s\n  namespace: default\nspec:\n  schedule: \"0 * * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          restartPolicy: Never\n          containers:\n%s", name, indentBlock(containers, 12))
		},
	},
}

func podTemplateManifest(apiVersion, kind, extraSpec string) func(name, containers string) string {
	return func(name, containers string) string {
		extra := ""
		if extraSpec != "" {
			extra = fmt.Sprintf(extraSpec, name)
		}
		return fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n  namespace: default\nspec:\n%s  selector:\n    matchLabels:\n      app: %s\n  template:\n    metadata:\n      labels:\n        app: %s\n    spec:\n      containers:\n%s",
			apiVersion, kind, name, extra, name, name, indentBlock(containers, 8))
	}
}

// SupportedKinds returns the workload kinds Scaffold can target.
func SupportedKinds() []string {
	kinds := make([]string, 0, len(workloadKinds))
	for kind := range workloadKinds {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
}

// Scaffold writes a Rego or CEL rule directory at dir
// and two test cases, then records each case's evaluator output in its
// expected.json so the rule passes RunRule as generated. A case that cannot be
// evaluated - one already in the directory with a malformed input, say - does
// not stop the rest from being recorded: the returned paths are the files
// written, sorted, alongside the joined errors for the cases that failed.
func Scaffold(ctx context.Context, dir string, opts ScaffoldOptions) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	name := filepath.Base(filepath.Clean(dir))
	if !ruleNamePattern.MatchString(name) {
		return nil, fmt.Errorf("rule name %q must be lowercase alphanumeric characters or '-', and start and end with an alphanumeric character", name)
	}

	language := strings.ToLower(strings.TrimSpace(opts.Language))
	if language == "" {
		language = "rego"
	}
	if language != "rego" && language != "cel" {
		return nil, fmt.Errorf("unsupported language %q, supported: rego, cel", opts.Language)
	}

	kind := strings.TrimSpace(opts.Kind)
	if kind == "" {
		kind = "Deployment"
	}
	canonicalKind := ""
	for k := range workloadKinds {
		if strings.EqualFold(kind, k) {
			canonicalKind = k
			break
		}
	}
	if canonicalKind == "" {
		return nil, fmt.Errorf("unsupported kind %q, supported: %s", opts.Kind, strings.Join(SupportedKinds(), ", "))
	}
	kind = canonicalKind
	template := workloadKinds[kind]

	// Discovery prefers Rego when both layouts are present. Keep --force
	// scoped to the selected language so it cannot produce a mixed rule.
	incompatible := []string{ruledir.CELPolicyFileName}
	if language == "cel" {
		incompatible = []string{ruledir.RegoFileName, ruledir.MetadataFileName}
	}
	for _, filename := range incompatible {
		path := filepath.Join(dir, filename)
		if _, err := os.Lstat(path); err == nil {
			return nil, fmt.Errorf("%q belongs to a different rule language; choose another directory", path)
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("inspect %q: %w", path, err)
		}
	}
	if !opts.Force && ruledir.Is(dir) {
		return nil, fmt.Errorf("%q already holds a rule, use --force to overwrite", dir)
	}

	description := opts.Description
	if description == "" {
		description = fmt.Sprintf("fails when a %s runs a container with securityContext.privileged set to true", kind)
	}
	remediation := opts.Remediation
	if remediation == "" {
		remediation = "Remove securityContext.privileged from the container, or set it to false."
	}

	files := map[string]string{
		filepath.Join(dir, "test", flaggedCaseName, "input", "resource.yaml"): template.manifest(name, containersBlock(true)),
		filepath.Join(dir, "test", cleanCaseName, "input", "resource.yaml"):   template.manifest(name, containersBlock(false)),
	}

	if language == "cel" {
		files[filepath.Join(dir, ruledir.CELPolicyFileName)] = celSource(name, kind, template, description, remediation)
	} else {
		metadata, err := marshalMetadata(name, kind, description, remediation)
		if err != nil {
			return nil, err
		}
		files[filepath.Join(dir, ruledir.RegoFileName)] = regoSource(kind, template)
		files[filepath.Join(dir, ruledir.MetadataFileName)] = metadata
	}

	// ruledir.Is only recognizes a complete rule, so a directory holding some
	// of these files, such as a hand-written raw.rego, is checked file by file.
	// That includes the expected.json of every case, generated or already
	// present, since each one is rewritten from the rule's output below.
	if !opts.Force {
		protected := slices.Collect(maps.Keys(files))
		protected = append(protected,
			filepath.Join(dir, "test", flaggedCaseName, expectedFileName),
			filepath.Join(dir, "test", cleanCaseName, expectedFileName),
		)
		existingCases, err := discoverCases(filepath.Join(dir, "test"))
		if err != nil {
			return nil, err
		}
		for _, c := range existingCases {
			protected = append(protected, filepath.Join(c.Dir, expectedFileName))
		}
		slices.Sort(protected)
		for _, path := range slices.Compact(protected) {
			if _, err := os.Lstat(path); err == nil {
				return nil, fmt.Errorf("%q already exists, use --force to overwrite", path)
			}
		}
	}

	// Keep the original contents of files this invocation changes so an
	// interrupted --force run can restore them and a normal run can be retried.
	type originalFile struct {
		data   []byte
		exists bool
	}
	originals := make(map[string]originalFile)
	var touched []string
	backup := func(path string) error {
		if _, ok := originals[path]; ok {
			return nil
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			originals[path] = originalFile{}
			touched = append(touched, path)
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect %q before writing: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%q is not a regular file", path)
		}
		data, err := ruledir.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %q before writing: %w", path, err)
		}
		originals[path] = originalFile{data: data, exists: true}
		touched = append(touched, path)
		return nil
	}
	rollback := func() error {
		var restoreErrors []error
		for i := len(touched) - 1; i >= 0; i-- {
			path := touched[i]
			original := originals[path]
			if original.exists {
				if err := os.WriteFile(path, original.data, filePerm); err != nil {
					restoreErrors = append(restoreErrors, fmt.Errorf("restore %q: %w", path, err))
				}
			} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				restoreErrors = append(restoreErrors, fmt.Errorf("remove %q: %w", path, err))
			}
		}
		return errors.Join(restoreErrors...)
	}
	var errs []error
	cancelled := func() ([]string, error) {
		return nil, errors.Join(errors.Join(errs...), ctx.Err(), rollback())
	}

	written := make([]string, 0, len(files))
	for path, content := range files {
		if err := ctx.Err(); err != nil {
			return cancelled()
		}
		if err := backup(path); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
			return nil, fmt.Errorf("create %q: %w", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), filePerm); err != nil {
			return nil, fmt.Errorf("write %q: %w", path, err)
		}
		written = append(written, path)
	}
	if err := ctx.Err(); err != nil {
		return cancelled()
	}

	rules, err := DiscoverPath(dir)
	if err != nil {
		return nil, fmt.Errorf("discover scaffolded rule: %w", err)
	}
	if len(rules) != 1 {
		return nil, fmt.Errorf("expected one rule directory at %q, found %d", dir, len(rules))
	}

	for _, c := range rules[0].Cases {
		if err := ctx.Err(); err != nil {
			return cancelled()
		}
		responses, err := EvaluateCase(ctx, rules[0], c)
		if ctx.Err() != nil {
			if err != nil {
				errs = append(errs, fmt.Errorf("evaluate case %q: %w", c.Name, err))
			}
			return cancelled()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("evaluate case %q: %w", c.Name, err))
			continue
		}
		expectedPath := filepath.Join(c.Dir, expectedFileName)
		if err := backup(expectedPath); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return cancelled()
		}
		changed, err := WriteExpected(c, responses)
		if ctx.Err() != nil {
			if err != nil {
				errs = append(errs, fmt.Errorf("case %q: %w", c.Name, err))
			}
			return cancelled()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("case %q: %w", c.Name, err))
			continue
		}
		if changed {
			written = append(written, expectedPath)
		}
	}
	if err := ctx.Err(); err != nil {
		return cancelled()
	}

	sort.Strings(written)
	return written, errors.Join(errs...)
}

type ruleMetadata struct {
	Name             string              `json:"name"`
	Attributes       map[string]any      `json:"attributes"`
	RuleLanguage     string              `json:"ruleLanguage"`
	Match            []ruleMetadataMatch `json:"match"`
	RuleDependencies []any               `json:"ruleDependencies"`
	Description      string              `json:"description"`
	Remediation      string              `json:"remediation"`
	RuleQuery        string              `json:"ruleQuery"`
}

type ruleMetadataMatch struct {
	APIGroups   []string `json:"apiGroups"`
	APIVersions []string `json:"apiVersions"`
	Resources   []string `json:"resources"`
}

func marshalMetadata(name, kind, description, remediation string) (string, error) {
	metadata := ruleMetadata{
		Name:         name,
		Attributes:   map[string]any{},
		RuleLanguage: "Rego",
		Match: []ruleMetadataMatch{{
			APIGroups:   []string{"*"},
			APIVersions: []string{"*"},
			Resources:   []string{kind},
		}},
		RuleDependencies: []any{},
		Description:      description,
		Remediation:      remediation,
		RuleQuery:        "armo_builtins",
	}

	encoded, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode %s: %w", ruledir.MetadataFileName, err)
	}
	return string(encoded) + "\n", nil
}

// regoSource returns the generated rule. It names the offending field in
// deletePaths, which with reviewPaths and fixPaths is where the scan reads a
// finding's location from, so SARIF and the other printers point at the
// field. failedPaths, the deprecated field they replaced, is not read by the
// scan; it is kept alongside them, as the regolibrary rules do.
func regoSource(kind string, template workloadKind) string {
	const source = `package armo_builtins

import rego.v1

deny contains msga if {
	wl := input[_]
	wl.kind == "__KIND__"
	container := __CONTAINERS__
	container.securityContext.privileged == true

	path := sprintf("__PATH_BASE__containers[%d].securityContext.privileged", [i])

	msga := {
		"alertMessage": sprintf("container %v in __KIND__ %v runs as privileged", [container.name, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"deletePaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}
`

	return strings.NewReplacer(
		"__KIND__", kind,
		"__CONTAINERS__", template.regoContainers,
		"__PATH_BASE__", template.failedPathBase,
	).Replace(source)
}

func containersBlock(privileged bool) string {
	block := "- name: app\n  image: nginx:1.25\n"
	if privileged {
		block += "  securityContext:\n    privileged: true\n"
	}
	return block
}

func indentBlock(block string, spaces int) string {
	pad := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = pad + line
		}
	}
	return strings.Join(lines, "\n") + "\n"
}
