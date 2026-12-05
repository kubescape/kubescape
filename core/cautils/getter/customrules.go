package getter

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
	"github.com/kubescape/opa-utils/reporthandling"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const customControlPrefix = "custom-"

// A control's base score is what every severity consumer reads: the report's
// severity column, --min-severity/--max-severity and the --severity-threshold
// gate. A control that declares none scores 0, which opa-utils buckets as
// "Unknown" severity, and the threshold gate fails closed on unknown severity -
// so a custom rule without a base score would fail every --severity-threshold
// run regardless of what it checks. Default to the middle of the 1-10 range
// ("Medium"), and let a rule state its own severity in its Rego source.
const (
	baseScoreAnnotation        = "@baseScore"
	defaultCustomRuleBaseScore = 5.0
	minCustomRuleBaseScore     = 1.0
	maxCustomRuleBaseScore     = 10.0
)

// LoadCustomRules builds a synthetic framework from user-authored rules under
// path. These layouts may be mixed in one directory:
//
//   - a rule directory holding raw.rego next to rule.metadata.json, the layout
//     used by this repository's rules/ tree and by `kubescape policy test`
//   - a bare .rego file, whose rule is matched against every resource kind
//   - a ValidatingAdmissionPolicy YAML file, either directly under the path or
//     named policy.yaml in an immediate child rule directory
//
// A rule may declare its severity with a "# @baseScore <1-10>" comment in its
// source. The default is Medium.
//
// An empty path is not an error and returns a nil framework.
func LoadCustomRules(path string) (*reporthandling.Framework, error) {
	return loadCustomRulesWithFS(path, osRuleFS{})
}

// LoadCustomRulesUnderRoot behaves like LoadCustomRules while confining every
// stat, directory read, and file open to root (*os.Root) so symlinks swapped
// between validation and reads cannot escape the workspace.
func LoadCustomRulesUnderRoot(root *os.Root, path string) (*reporthandling.Framework, error) {
	if path == "" {
		return nil, nil
	}
	if root == nil {
		return nil, fmt.Errorf("workspace root is nil")
	}
	rfs, err := newRootRuleFS(root)
	if err != nil {
		return nil, err
	}
	return loadCustomRulesWithFS(path, rfs)
}

type customRuleFS interface {
	Stat(path string) (os.FileInfo, error)
	ReadDir(dir string) ([]os.DirEntry, error)
	ReadFile(path string) ([]byte, error)
}

type osRuleFS struct{}

func (osRuleFS) Stat(path string) (os.FileInfo, error)     { return os.Stat(path) }
func (osRuleFS) ReadDir(dir string) ([]os.DirEntry, error) { return os.ReadDir(dir) }
func (osRuleFS) ReadFile(path string) ([]byte, error)      { return ruledir.ReadFile(path) }

type rootRuleFS struct {
	root     *os.Root
	rootPath string
}

func newRootRuleFS(root *os.Root) (*rootRuleFS, error) {
	rootPath, err := pathcontainment.ResolveBaseDir(root.Name())
	if err != nil {
		return nil, fmt.Errorf("cannot resolve workspace root %q: %w", root.Name(), err)
	}
	fs := &rootRuleFS{root: root, rootPath: rootPath}
	if err := fs.verifyRootIdentity(); err != nil {
		return nil, err
	}
	return fs, nil
}

func (fs *rootRuleFS) verifyRootIdentity() error {
	rootStat, err := fs.root.Stat(".")
	if err != nil {
		return fmt.Errorf("cannot stat workspace root: %w", err)
	}
	rootPathStat, err := os.Stat(fs.rootPath)
	if err != nil {
		return fmt.Errorf("cannot stat resolved workspace root: %w", err)
	}
	if !os.SameFile(rootStat, rootPathStat) {
		return fmt.Errorf("%w: workspace root %q no longer identifies opened directory", pathcontainment.ErrPathEscapesWorkspace, fs.root.Name())
	}
	return nil
}

func (fs *rootRuleFS) resolveRel(target string) (rel string, resolved string, err error) {
	if err := fs.verifyRootIdentity(); err != nil {
		return "", "", err
	}
	resolved, err = pathcontainment.ResolveContainedPath(fs.rootPath, target)
	if err != nil {
		return "", "", err
	}
	rel, err = filepath.Rel(fs.rootPath, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%w: %q", pathcontainment.ErrPathEscapesWorkspace, target)
	}
	return rel, resolved, nil
}

func (fs *rootRuleFS) Stat(path string) (os.FileInfo, error) {
	rel, _, err := fs.resolveRel(path)
	if err != nil {
		return nil, err
	}
	return fs.root.Stat(rel)
}

func (fs *rootRuleFS) ReadDir(dir string) ([]os.DirEntry, error) {
	rel, resolved, err := fs.resolveRel(dir)
	if err != nil {
		return nil, err
	}
	d, err := fs.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			if _, err := pathcontainment.ResolveContainedPath(fs.rootPath, filepath.Join(resolved, entry.Name())); err != nil {
				return nil, err
			}
		}
	}
	return entries, nil
}

func (fs *rootRuleFS) ReadFile(path string) ([]byte, error) {
	rel, _, err := fs.resolveRel(path)
	if err != nil {
		return nil, err
	}
	f, err := fs.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q (%s)", ruledir.ErrNotRegularFile, path, info.Mode().Type())
	}
	data, err := io.ReadAll(io.LimitReader(f, ruledir.MaxRuleFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > ruledir.MaxRuleFileBytes {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ruledir.ErrFileTooLarge, path, ruledir.MaxRuleFileBytes)
	}
	return data, nil
}

func loadCustomRulesWithFS(path string, rfs customRuleFS) (*reporthandling.Framework, error) {
	if path == "" {
		return nil, nil
	}

	info, err := rfs.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("custom rules path %q: %w", path, err)
	}

	if !info.IsDir() {
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			controls, err := controlsFromYAMLFileWithReader(path, rfs.ReadFile)
			if err != nil {
				return nil, err
			}
			if err := rejectDuplicateControls(controls); err != nil {
				return nil, err
			}
			return customFramework(controls), nil
		}
		if !strings.HasSuffix(path, ".rego") {
			return nil, fmt.Errorf("custom rules path %q is not a .rego, .yaml, or .yml file or directory", path)
		}
		control, err := controlFromRegoFileWithReader(path, rfs.ReadFile)
		if err != nil {
			return nil, err
		}
		return customFramework([]reporthandling.Control{control}), nil
	}

	// A path that is itself a rule directory describes exactly one rule; its
	// raw.rego must not also be picked up as a bare .rego file below.
	if rule, ok, err := ruledir.LoadFrom(path, rfs.ReadFile); err != nil {
		return nil, err
	} else if ok {
		control, err := controlFromRuleDir(rule)
		if err != nil {
			return nil, err
		}
		return customFramework([]reporthandling.Control{control}), nil
	}

	entries, err := rfs.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("read custom rules directory %q: %w", path, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	controls := make([]reporthandling.Control, 0, len(entries))
	regoRuleDirs := make(map[string]struct{})
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		rule, ok, err := ruledir.LoadFrom(filepath.Join(path, entry.Name()), rfs.ReadFile)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", entry.Name(), err)
		}
		if ok {
			regoRuleDirs[entry.Name()] = struct{}{}
			control, err := controlFromRuleDir(rule)
			if err != nil {
				return nil, err
			}
			controls = append(controls, control)
		}
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rego") {
			continue
		}
		control, err := controlFromRegoFileWithReader(filepath.Join(path, entry.Name()), rfs.ReadFile)
		if err != nil {
			return nil, err
		}
		controls = append(controls, control)
	}

	var yamlFiles []string
	for _, entry := range entries {
		if entry.IsDir() {
			// As in policy test, a Rego rule directory takes precedence.
			if _, isRego := regoRuleDirs[entry.Name()]; isRego {
				continue
			}
			policyPath := filepath.Join(path, entry.Name(), ruledir.CELPolicyFileName)
			if _, err := rfs.Stat(policyPath); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("inspect custom rule %q: %w", policyPath, err)
			}
			yamlFiles = append(yamlFiles, policyPath)
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		yamlFiles = append(yamlFiles, filepath.Join(path, entry.Name()))
	}
	sort.Strings(yamlFiles)
	for _, file := range yamlFiles {
		fileControls, err := controlsFromYAMLFileWithReader(file, rfs.ReadFile)
		if err != nil {
			return nil, err
		}
		controls = append(controls, fileControls...)
	}

	if len(controls) == 0 {
		return nil, fmt.Errorf("no custom rules found in %q: expected .rego or .yaml/.yml files, or rule directories containing %s or the pair %s and %s",
			path, ruledir.CELPolicyFileName, ruledir.RegoFileName, ruledir.MetadataFileName)
	}
	if err := rejectDuplicateControls(controls); err != nil {
		return nil, err
	}

	return customFramework(controls), nil
}

// rejectDuplicateControls guards the one collision the layouts allow: multiple
// rules sharing a name resolve to the same control ID, and results are keyed by
// that ID, so one rule would be dropped from the report without a word.
func rejectDuplicateControls(controls []reporthandling.Control) error {
	seen := make(map[string]struct{}, len(controls))
	for _, control := range controls {
		if _, duplicate := seen[control.ControlID]; duplicate {
			name := strings.TrimPrefix(control.ControlID, customControlPrefix)
			return fmt.Errorf("custom rule %q is defined twice; rename one of them", name)
		}
		seen[control.ControlID] = struct{}{}
	}
	return nil
}

// controlFromRuleDir keeps the rule's declared match selectors, so it is only
// evaluated against the kinds it targets instead of every collected resource.
func controlFromRuleDir(rule ruledir.Rule) (reporthandling.Control, error) {
	policy := rule.Rule
	if policy.Name == "" {
		policy.Name = rule.Name
	}
	if len(policy.Match) == 0 {
		policy.Match = matchAllKinds()
	}
	if policy.RuleLanguage == "" {
		policy.RuleLanguage = reporthandling.RegoLanguage
	}

	baseScore, err := baseScoreFromRego(policy.Rule)
	if err != nil {
		return reporthandling.Control{}, fmt.Errorf("custom rule %q: %w", filepath.Join(rule.Dir, ruledir.RegoFileName), err)
	}

	return reporthandling.Control{
		ControlID:   customControlPrefix + rule.Name,
		Description: policy.Description,
		Remediation: policy.Remediation,
		Rules:       []reporthandling.PolicyRule{policy},
		BaseScore:   baseScore,
		PortalBase: armotypes.PortalBase{
			Name: customControlPrefix + rule.Name,
		},
	}, nil
}

func controlFromRegoFile(file string) (reporthandling.Control, error) {
	return controlFromRegoFileWithReader(file, ruledir.ReadFile)
}

func controlFromRegoFileWithReader(file string, readFile func(string) ([]byte, error)) (reporthandling.Control, error) {
	raw, err := readFile(file)
	if err != nil {
		return reporthandling.Control{}, fmt.Errorf("read custom rule %q: %w", file, err)
	}

	baseScore, err := baseScoreFromRego(string(raw))
	if err != nil {
		return reporthandling.Control{}, fmt.Errorf("custom rule %q: %w", file, err)
	}

	name := strings.TrimSuffix(filepath.Base(file), ".rego")
	controlID := customControlPrefix + name
	description := fmt.Sprintf("User-authored custom rule from %s", file)

	rule := reporthandling.PolicyRule{
		Rule:         string(raw),
		Match:        matchAllKinds(),
		RuleLanguage: reporthandling.RegoLanguage,
		Description:  description,
		PortalBase: armotypes.PortalBase{
			Name: name,
		},
	}

	return reporthandling.Control{
		ControlID:   controlID,
		Description: description,
		Rules:       []reporthandling.PolicyRule{rule},
		BaseScore:   baseScore,
		PortalBase: armotypes.PortalBase{
			Name: controlID,
		},
	}, nil
}

// controlsFromYAMLFileWithReader turns every ValidatingAdmissionPolicy document
// in one YAML file into its own control. A file holds one policy in the common
// case, but a bundle separated by `---` is accepted too, so a user can keep the
// manifest they already apply to a cluster. Each rule keeps only its own
// document, which the CEL evaluator parses independently at scan time.
func controlsFromYAMLFileWithReader(file string, readFile func(string) ([]byte, error)) ([]reporthandling.Control, error) {
	raw, err := readFile(file)
	if err != nil {
		return nil, fmt.Errorf("read custom rule %q: %w", file, err)
	}

	return controlsFromYAMLBytes(file, raw)
}

// LoadCustomRulesFromVAPYAML parses inline ValidatingAdmissionPolicy YAML
// (a single document or a "---"-separated bundle) into a synthetic framework
// without reading from disk.
func LoadCustomRulesFromVAPYAML(raw []byte) (*reporthandling.Framework, error) {
	controls, err := controlsFromYAMLBytes("inline", raw)
	if err != nil {
		return nil, err
	}
	if err := rejectDuplicateControls(controls); err != nil {
		return nil, err
	}
	return customFramework(controls), nil
}

func controlsFromYAMLBytes(sourceName string, raw []byte) ([]reporthandling.Control, error) {
	documents, err := cel.ParseVAPDocuments(raw)
	if err != nil {
		return nil, fmt.Errorf("custom rule %q: %w", sourceName, err)
	}

	controls := make([]reporthandling.Control, 0, len(documents))
	for i, document := range documents {
		// Severity is per document: a bundle can mix a critical guardrail with
		// a low-severity lint, and each keeps the annotation it declares.
		baseScore, err := baseScoreFromRego(string(document.Raw))
		if err != nil {
			if len(documents) > 1 {
				return nil, fmt.Errorf("custom rule %q, document %d: %w", sourceName, i+1, err)
			}
			return nil, fmt.Errorf("custom rule %q: %w", sourceName, err)
		}
		var metadata metav1.PartialObjectMetadata
		if err := yaml.Unmarshal(document.Raw, &metadata); err != nil {
			return nil, fmt.Errorf("custom rule %q, document %d: %w", sourceName, i+1, err)
		}
		controls = append(controls, controlFromVAP(sourceName, document, baseScore, metadata.Annotations))
	}
	return controls, nil
}

// controlFromVAP builds the control for one document out of a custom rules
// file. ParseVAPDocuments guarantees the policy has a name, so the control ID
// is stable and meaningful in the report.
func controlFromVAP(file string, document cel.VAPDocument, baseScore float32, annotations map[string]string) reporthandling.Control {
	name := document.VAP.PolicyName
	controlID := customControlPrefix + name
	description := annotations["kubescape.io/description"]
	if description == "" {
		description = fmt.Sprintf("User-authored custom CEL rule from %s", file)
	}
	remediation := annotations["kubescape.io/remediation"]

	rule := reporthandling.PolicyRule{
		Rule:         string(document.Raw),
		Match:        matchAllKinds(),
		RuleLanguage: reporthandling.CELLanguage,
		Description:  description,
		Remediation:  remediation,
		PortalBase: armotypes.PortalBase{
			Name: name,
		},
	}

	return reporthandling.Control{
		ControlID:   controlID,
		Description: description,
		Remediation: remediation,
		Rules:       []reporthandling.PolicyRule{rule},
		BaseScore:   baseScore,
		PortalBase: armotypes.PortalBase{
			Name: controlID,
		},
	}
}

// baseScoreFromRego reads the "# @baseScore <n>" annotation a rule may use to
// declare its own severity, and falls back to defaultCustomRuleBaseScore. A
// malformed or out-of-range value is an error rather than a fallback: silently
// defaulting would report a severity the rule did not ask for, and a typo in a
// CI-gating rule would go unnoticed.
func baseScoreFromRego(source string) (float32, error) {
	var (
		found bool
		score float32 = defaultCustomRuleBaseScore
	)

	for _, line := range strings.Split(source, "\n") {
		comment, isComment := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !isComment {
			continue
		}

		fields := strings.Fields(comment)
		if len(fields) == 0 || fields[0] != baseScoreAnnotation {
			continue
		}

		if found {
			return 0, fmt.Errorf("duplicate %s annotation found", baseScoreAnnotation)
		}

		if len(fields) != 2 {
			return 0, fmt.Errorf("%s takes a single value, got %q", baseScoreAnnotation, strings.TrimSpace(comment))
		}
		// The range is tested positively so that NaN, which ParseFloat accepts,
		// is rejected rather than passing both bounds comparisons.
		baseScore, err := strconv.ParseFloat(fields[1], 32)
		if inRange := baseScore >= minCustomRuleBaseScore && baseScore <= maxCustomRuleBaseScore; err != nil || !inRange {
			return 0, fmt.Errorf("invalid %s %q: expected a number between %g and %g",
				baseScoreAnnotation, fields[1], minCustomRuleBaseScore, maxCustomRuleBaseScore)
		}
		score = float32(baseScore)
		found = true
	}

	return score, nil
}

// matchAllKinds is the fallback for a rule that declares no selectors. Users
// can narrow it by writing a ResourceEnumerator snippet inside the rule.
func matchAllKinds() []reporthandling.RuleMatchObjects {
	return []reporthandling.RuleMatchObjects{{
		APIGroups:   []string{"*"},
		APIVersions: []string{"*"},
		Resources:   []string{"*"},
	}}
}

func customFramework(controls []reporthandling.Control) *reporthandling.Framework {
	return &reporthandling.Framework{
		PortalBase: armotypes.PortalBase{
			Name: "custom-rules",
		},
		Description: "User-authored custom rules",
		TypeTags:    []string{"custom"},
		Controls:    controls,
	}
}
