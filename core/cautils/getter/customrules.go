package getter

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/open-policy-agent/opa/v1/ast"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const customControlPrefix = "custom-"

// customRulePackage is the only package the evaluator reads results from, so a
// custom Rego rule has to declare it.
const customRulePackage = "armo_builtins"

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

// LoadedCustomRules holds a custom-rules framework together with the source
// path of each Rego control so callers (such as policyhandler) can apply
// explicit control exclusions before enforcing the armo_builtins package check
// while keeping file-specific error messages.
type LoadedCustomRules struct {
	Framework *reporthandling.Framework
	regoPaths map[string]string
}

// ValidatePackages verifies that every Rego control remaining in framework that
// was loaded from this custom-rules source declares package armo_builtins.
func (l *LoadedCustomRules) ValidatePackages(framework reporthandling.Framework) error {
	if l == nil {
		return nil
	}
	for _, control := range framework.Controls {
		path, ok := l.regoPaths[control.ControlID]
		if !ok {
			continue
		}
		for _, policy := range control.Rules {
			if policy.RuleLanguage == "" || policy.RuleLanguage == reporthandling.RegoLanguage || policy.RuleLanguage == reporthandling.RegoLanguage2 {
				if err := requireCustomRulePackage(policy.Rule); err != nil {
					return fmt.Errorf("custom rule %q: %w", path, err)
				}
			}
		}
	}
	return nil
}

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
	loaded, err := LoadCustomRulesDeferred(path)
	if err != nil || loaded == nil {
		return nil, err
	}
	if err := loaded.ValidatePackages(*loaded.Framework); err != nil {
		return nil, err
	}
	return loaded.Framework, nil
}

// LoadCustomRulesDeferred loads user-authored custom rules under path without
// running the armo_builtins package check yet, so callers can apply control
// exclusions first and then call ValidatePackages on the surviving controls.
func LoadCustomRulesDeferred(path string) (*LoadedCustomRules, error) {
	if path == "" {
		return nil, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("custom rules path %q: %w", path, err)
	}

	regoPaths := make(map[string]string)

	if !info.IsDir() {
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			controls, err := controlsFromYAMLFile(path)
			if err != nil {
				return nil, err
			}
			if len(controls) == 0 {
				return nil, fmt.Errorf("no ValidatingAdmissionPolicy found in custom rules file %q", path)
			}
			if err := rejectDuplicateControls(controls); err != nil {
				return nil, err
			}
			return &LoadedCustomRules{Framework: customFramework(controls), regoPaths: regoPaths}, nil
		}
		if !strings.HasSuffix(path, ".rego") {
			return nil, fmt.Errorf("custom rules path %q is not a .rego, .yaml, or .yml file or directory", path)
		}
		control, err := controlFromRegoFile(path)
		if err != nil {
			return nil, err
		}
		regoPaths[control.ControlID] = path
		return &LoadedCustomRules{
			Framework: customFramework([]reporthandling.Control{control}),
			regoPaths: regoPaths,
		}, nil
	}

	// A path that is itself a rule directory describes exactly one rule; its
	// raw.rego must not also be picked up as a bare .rego file below.
	if rule, ok, err := ruledir.Load(path); err != nil {
		return nil, err
	} else if ok {
		control, err := controlFromRuleDir(rule)
		if err != nil {
			return nil, err
		}
		regoPaths[control.ControlID] = filepath.Join(rule.Dir, ruledir.RegoFileName)
		return &LoadedCustomRules{
			Framework: customFramework([]reporthandling.Control{control}),
			regoPaths: regoPaths,
		}, nil
	}

	ruleDirs, err := ruledir.Discover(path)
	if err != nil {
		return nil, err
	}

	controls := make([]reporthandling.Control, 0, len(ruleDirs))
	for _, rule := range ruleDirs {
		control, err := controlFromRuleDir(rule)
		if err != nil {
			return nil, err
		}
		regoPaths[control.ControlID] = filepath.Join(rule.Dir, ruledir.RegoFileName)
		controls = append(controls, control)
	}

	files, err := regoFilesIn(path)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		control, err := controlFromRegoFile(file)
		if err != nil {
			return nil, err
		}
		regoPaths[control.ControlID] = file
		controls = append(controls, control)
	}

	yamlFiles, err := yamlFilesIn(path)
	if err != nil {
		return nil, err
	}
	for _, file := range yamlFiles {
		fileControls, err := controlsFromYAMLFile(file)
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

	return &LoadedCustomRules{Framework: customFramework(controls), regoPaths: regoPaths}, nil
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

// regoFilesIn lists the bare .rego files directly under dir. Rule directories
// are skipped here because DiscoverPath already claimed them.
func regoFilesIn(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read custom rules directory %q: %w", dir, err)
	}

	var files []string
	for _, entry := range entries {
		if ruledir.EntryIsDir(dir, entry) || !strings.HasSuffix(entry.Name(), ".rego") {
			continue
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}

	// ReadDir is unordered; sort for stable control IDs and reports.
	sort.Strings(files)
	return files, nil
}

// yamlFilesIn lists YAML files directly under dir and policy.yaml in its
// immediate child rule directories.
func yamlFilesIn(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read custom rules directory %q: %w", dir, err)
	}

	var files []string
	seen := make(map[string]struct{})
	add := func(path string) error {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("resolve custom rule %q: %w", path, err)
		}
		if _, duplicate := seen[resolved]; duplicate {
			return nil
		}
		seen[resolved] = struct{}{}
		files = append(files, path)
		return nil
	}

	for _, entry := range entries {
		if ruledir.EntryIsDir(dir, entry) {
			ruleDir := filepath.Join(dir, entry.Name())
			// As in policy test, a Rego rule directory takes precedence.
			if ruledir.Is(ruleDir) {
				continue
			}
			policyPath := filepath.Join(ruleDir, ruledir.CELPolicyFileName)
			if _, err := os.Stat(policyPath); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("inspect custom rule %q: %w", policyPath, err)
			}
			if err := add(policyPath); err != nil {
				return nil, err
			}
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		if err := add(filepath.Join(dir, entry.Name())); err != nil {
			return nil, err
		}
	}

	sort.Strings(files)
	return files, nil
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

	regoPath := filepath.Join(rule.Dir, ruledir.RegoFileName)
	baseScore, err := baseScoreFromRego(policy.Rule)
	if err != nil {
		return reporthandling.Control{}, fmt.Errorf("custom rule %q: %w", regoPath, err)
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
	raw, err := ruledir.ReadFile(file)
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

// controlsFromYAMLFile turns every ValidatingAdmissionPolicy document in one
// YAML file into its own control. A file holds one policy in the common case,
// but a bundle separated by `---` is accepted too, so a user can keep the
// manifest they already apply to a cluster. Each rule keeps only its own
// document, which the CEL evaluator parses independently at scan time.
//
// That manifest often holds the policy's binding or params as well. They are not
// rules, so they are skipped with a warning. A file without any policy gives no
// controls.
func controlsFromYAMLFile(file string) ([]reporthandling.Control, error) {
	raw, err := ruledir.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read custom rule %q: %w", file, err)
	}

	documents, skipped, err := cel.ParseVAPManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("custom rule %q: %w", file, err)
	}
	if len(skipped) > 0 {
		slices.Sort(skipped)
		logger.L().Warning("custom rules file holds objects that are not policies, skipping them",
			helpers.String("file", file), helpers.String("kinds", strings.Join(slices.Compact(skipped), ", ")))
	}

	controls := make([]reporthandling.Control, 0, len(documents))
	for i, document := range documents {
		// Severity is per document: a bundle can mix a critical guardrail with
		// a low-severity lint, and each keeps the annotation it declares.
		baseScore, err := baseScoreFromRego(string(document.Raw))
		if err != nil {
			if len(documents) > 1 {
				return nil, fmt.Errorf("custom rule %q, document %d: %w", file, i+1, err)
			}
			return nil, fmt.Errorf("custom rule %q: %w", file, err)
		}
		var metadata metav1.PartialObjectMetadata
		if err := yaml.Unmarshal(document.Raw, &metadata); err != nil {
			return nil, fmt.Errorf("custom rule %q, document %d: %w", file, i+1, err)
		}
		controls = append(controls, controlFromVAP(file, document, baseScore, metadata.Annotations))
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

// requireCustomRulePackage rejects a Rego rule that declares a package other
// than armo_builtins. The evaluator queries data.armo_builtins and nothing
// else, so a rule in any other package compiles and runs, but its deny results
// are never read and every resource is reported as passed. A rule that does not
// parse is left for the evaluator to report.
func requireCustomRulePackage(source string) error {
	for _, version := range []ast.RegoVersion{ast.RegoV1, ast.RegoV0} {
		module, err := ast.ParseModuleWithOpts("", source, ast.ParserOptions{RegoVersion: version})
		if err != nil {
			continue
		}
		if got := strings.TrimPrefix(module.Package.Path.String(), "data."); got != customRulePackage {
			return fmt.Errorf("package %q is never evaluated, so the rule would pass every resource; declare \"package %s\"", got, customRulePackage)
		}
		return nil
	}
	return nil
}
