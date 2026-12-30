package attackscenario

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

const (
	MaxDefinitionBytes    = 1 << 20
	maxYAMLNodes          = 20_000
	maxYAMLDepth          = 32
	maxDefinitionBindings = 16
	maxDefinitionSteps    = 64
	maxDefinitionExcludes = 32
)

//go:embed schemas/attackscenario-v1alpha1.json scenarios/*.yaml
var embedded embed.FS

var (
	metadataNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	stepIDPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	validImpacts        = map[string]struct{}{
		"cluster-control": {}, "node-control": {}, "code-execution": {},
		"service-availability": {}, "restricted-read-modify": {},
		"audit-tampering": {}, "recon": {},
	}
	validFacts = map[string]struct{}{
		"rbac.directlyAllows": {}, "rbac.directEscalationAllows": {}, "rbac.anySubjectAllows": {},
		"workload.templateServiceAccountAllows": {}, "identity.token": {},
		"exposure.service": {}, "exposure.serviceWithBackend": {},
		"network.reaches": {}, "posture.controlFailed": {}, "crd.schemaField": {},
		"vulnerability.workload": {}, "vulnerability.workloadAtOrAbove": {},
		"admission.mutationConfigured": {}, "workload.templateCapability": {},
		"apiregistration.serviceBackend": {}, "reference.crossNamespaceWithoutGrant": {},
		"controller.generatedIdentity": {}, "controller.localResourceReference": {},
	}
	validBindingSources = map[string]struct{}{
		"rbac.subjects": {}, "rbac.subjectIdentities": {}, "rbac.serviceAccounts": {}, "rbac.namespaces": {}, "crd.namespacedKinds": {},
		"workloads.controllers": {},
		"network.podPairs":      {}, "network.podDeclaredPortFlows": {}, "posture.serviceControls": {},
	}
	schemaOnce sync.Once
	schemaDoc  *jsonschema.Schema
	schemaErr  error
)

// Schema returns a copy of the embedded v1alpha1 JSON Schema.
func Schema() []byte {
	b, err := embedded.ReadFile("schemas/attackscenario-v1alpha1.json")
	if err != nil {
		panic("attackscenario: embedded schema unavailable: " + err.Error())
	}
	return append([]byte(nil), b...)
}

// Load returns the embedded reviewed scenarios. Custom scenario discovery is
// deliberately not part of the library-only phases.
func Load() ([]Definition, error) {
	defs, _, err := loadEmbedded()
	if err != nil {
		return nil, err
	}
	return finishDefinitions(defs)
}

func loadEmbedded() ([]Definition, int64, error) {
	entries, err := fs.ReadDir(embedded, "scenarios")
	if err != nil {
		return nil, 0, err
	}
	var defs []Definition
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		raw, err := embedded.ReadFile("scenarios/" + entry.Name())
		if err != nil {
			return nil, 0, err
		}
		def, err := compile(raw, true, "builtin:"+entry.Name())
		if err != nil {
			return nil, 0, fmt.Errorf("builtin_attackscenario_invalid: %s: %w", entry.Name(), err)
		}
		defs = append(defs, def)
		total += int64(len(raw))
	}
	return defs, total, nil
}

func finishDefinitions(defs []Definition) ([]Definition, error) {
	sort.Slice(defs, func(i, j int) bool { return defs[i].Name < defs[j].Name })
	seen := map[string]struct{}{}
	for _, def := range defs {
		if _, ok := seen[def.Name]; ok {
			return nil, fmt.Errorf("duplicate_attackscenario: %s", def.Name)
		}
		seen[def.Name] = struct{}{}
	}
	return defs, nil
}

func isYAML(name string) bool {
	return filepath.Ext(name) == ".yaml"
}

type wireDocument struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   wireMetadata `yaml:"metadata"`
	Spec       wireSpec     `yaml:"spec"`
}

type wireMetadata struct {
	Name        string            `yaml:"name"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type wireSpec struct {
	Description string                 `yaml:"description"`
	Impact      string                 `yaml:"impact"`
	MaxBindings *int                   `yaml:"maxBindings,omitempty"`
	Bind        map[string]wireBinding `yaml:"bind,omitempty"`
	Steps       []wireStep             `yaml:"steps"`
	Exclude     []map[string]any       `yaml:"exclude,omitempty"`
}

type wireBinding struct {
	From   string `yaml:"from,omitempty"`
	Values []any  `yaml:"values,omitempty"`
}

type wireStep struct {
	ID      string         `yaml:"id"`
	Require map[string]any `yaml:"require"`
}

func compile(raw []byte, reviewed bool, source string) (Definition, error) {
	if len(raw) > MaxDefinitionBytes {
		return Definition{}, fmt.Errorf("definition_size_limit_exceeded: maximum=%d", MaxDefinitionBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Definition{}, errors.New("definition_empty")
	}
	if err := validateYAMLShape(raw); err != nil {
		return Definition{}, err
	}
	if err := validateSchema(raw); err != nil {
		return Definition{}, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var doc wireDocument
	if err := dec.Decode(&doc); err != nil {
		return Definition{}, fmt.Errorf("yaml_decode_failed: %w", err)
	}
	// Decode only the representation node for a trailing document. Decoding
	// into any would materialize attacker-controlled values (including alias
	// expansion) before we reject the second document below.
	var trailing yaml.Node
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return Definition{}, errors.New("multiple_yaml_documents_not_allowed")
		}
		return Definition{}, fmt.Errorf("yaml_decode_failed: %w", err)
	}
	if err := validateDocument(doc); err != nil {
		return Definition{}, err
	}

	def := Definition{
		Name: doc.Metadata.Name, Description: doc.Spec.Description, Impact: doc.Spec.Impact,
		MaxBindings: defaultMaxBindings, Bind: map[string]Binding{}, Ceiling: True,
		Reviewed: reviewed, Source: source, Annotations: cloneStringMap(doc.Metadata.Annotations),
	}
	if doc.Spec.MaxBindings != nil {
		def.MaxBindings = *doc.Spec.MaxBindings
	}
	for name, binding := range doc.Spec.Bind {
		def.Bind[name] = Binding{From: binding.From, Values: append([]any(nil), binding.Values...)}
	}
	for _, step := range doc.Spec.Steps {
		def.Steps = append(def.Steps, Step(step))
	}
	def.Exclude = append(def.Exclude, doc.Spec.Exclude...)
	for _, step := range def.Steps {
		walkFacts(step.Require, func(name string) {
			if strings.HasPrefix(name, "external.") || strings.HasPrefix(name, "heuristic.") {
				def.Ceiling = Unknown
			}
		})
	}
	for _, expr := range def.Exclude {
		walkFacts(expr, func(name string) {
			if strings.HasPrefix(name, "external.") || strings.HasPrefix(name, "heuristic.") {
				def.Ceiling = Unknown
			}
		})
	}
	return def, nil
}

func validateSchema(raw []byte) error {
	schemaOnce.Do(func() {
		contents, err := embedded.ReadFile("schemas/attackscenario-v1alpha1.json")
		if err != nil {
			schemaErr = err
			return
		}
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(contents))
		if err != nil {
			schemaErr = err
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("attackscenario-v1alpha1.json", document); err != nil {
			schemaErr = err
			return
		}
		schemaDoc, schemaErr = compiler.Compile("attackscenario-v1alpha1.json")
	})
	if schemaErr != nil {
		return fmt.Errorf("schema_compile_failed: %w", schemaErr)
	}
	var instance any
	if err := yaml.Unmarshal(raw, &instance); err != nil {
		return fmt.Errorf("yaml_decode_failed: %w", err)
	}
	if err := schemaDoc.Validate(instance); err != nil {
		return fmt.Errorf("schema_validation_failed: %w", err)
	}
	return nil
}

func validateYAMLShape(raw []byte) error {
	var node yaml.Node
	if err := yaml.Unmarshal(raw, &node); err != nil {
		return fmt.Errorf("yaml_decode_failed: %w", err)
	}
	count := 0
	var walk func(*yaml.Node, int) error
	walk = func(n *yaml.Node, depth int) error {
		count++
		if count > maxYAMLNodes {
			return fmt.Errorf("yaml_node_limit_exceeded: maximum=%d", maxYAMLNodes)
		}
		if depth > maxYAMLDepth {
			return fmt.Errorf("yaml_depth_limit_exceeded: maximum=%d", maxYAMLDepth)
		}
		if n.Kind == yaml.AliasNode || n.Anchor != "" {
			return errors.New("yaml_aliases_not_allowed")
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i < len(n.Content); i += 2 {
				key := n.Content[i]
				if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
					return errors.New("yaml_non_string_mapping_key")
				}
			}
		}
		for _, child := range n.Content {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(&node, 0)
}

func validateDocument(doc wireDocument) error {
	if doc.APIVersion != APIVersion {
		return fmt.Errorf("unsupported_api_version: %q", doc.APIVersion)
	}
	if doc.Kind != Kind {
		return fmt.Errorf("unsupported_kind: %q", doc.Kind)
	}
	if !metadataNamePattern.MatchString(doc.Metadata.Name) || len(doc.Metadata.Name) > 128 {
		return fmt.Errorf("invalid_metadata_name: %q", doc.Metadata.Name)
	}
	if utf8.RuneCountInString(doc.Spec.Description) == 0 || utf8.RuneCountInString(doc.Spec.Description) > 4096 {
		return errors.New("invalid_description")
	}
	if _, ok := validImpacts[doc.Spec.Impact]; !ok {
		return fmt.Errorf("invalid_impact: %q", doc.Spec.Impact)
	}
	if doc.Spec.MaxBindings != nil && (*doc.Spec.MaxBindings < 1 || *doc.Spec.MaxBindings > maxBindingValues) {
		return fmt.Errorf("invalid_max_bindings: %d", *doc.Spec.MaxBindings)
	}
	if len(doc.Spec.Bind) > maxDefinitionBindings {
		return fmt.Errorf("binding_limit_exceeded: maximum=%d", maxDefinitionBindings)
	}
	for name, binding := range doc.Spec.Bind {
		if !stepIDPattern.MatchString(name) || len(name) > 128 {
			return fmt.Errorf("invalid_binding_name: %q", name)
		}
		hasFrom := binding.From != ""
		hasValues := binding.Values != nil
		if hasFrom == hasValues {
			return fmt.Errorf("binding_requires_exactly_one_source: %s", name)
		}
		if len(binding.From) > 128 || len(binding.Values) > maxBindingValues {
			return fmt.Errorf("invalid_binding: %s", name)
		}
		// Enforce the evaluator's traversal budgets before the recursive shape
		// checks below so compilation cannot accept or spend unbounded work on a
		// value the evaluator would reject.
		if !bindingValuesValid(binding.Values) {
			return fmt.Errorf("invalid_binding_value: %s", name)
		}
		for _, value := range binding.Values {
			if !isFiniteJSONValue(value) {
				return fmt.Errorf("invalid_binding_value: %s", name)
			}
		}
		if hasFrom {
			if _, ok := validBindingSources[binding.From]; !ok {
				return fmt.Errorf("unsupported_binding_source: %s", binding.From)
			}
		}
	}
	if len(doc.Spec.Steps) == 0 || len(doc.Spec.Steps) > maxDefinitionSteps {
		return fmt.Errorf("invalid_step_count: maximum=%d", maxDefinitionSteps)
	}
	if len(doc.Spec.Exclude) > maxDefinitionExcludes {
		return fmt.Errorf("exclude_limit_exceeded: maximum=%d", maxDefinitionExcludes)
	}
	seen := map[string]struct{}{}
	expressionNodes := 0
	for _, step := range doc.Spec.Steps {
		if !stepIDPattern.MatchString(step.ID) || len(step.ID) > 128 {
			return fmt.Errorf("invalid_step_id: %q", step.ID)
		}
		if _, ok := seen[step.ID]; ok {
			return fmt.Errorf("duplicate_step_id: %s", step.ID)
		}
		seen[step.ID] = struct{}{}
		if err := validateExpression(step.Require, 0, &expressionNodes); err != nil {
			return fmt.Errorf("invalid_step_expression: %s: %w", step.ID, err)
		}
		if err := validateBindingReferences(step.Require, doc.Spec.Bind); err != nil {
			return fmt.Errorf("invalid_step_expression: %s: %w", step.ID, err)
		}
	}
	for i, expr := range doc.Spec.Exclude {
		if err := validateExpression(expr, 0, &expressionNodes); err != nil {
			return fmt.Errorf("invalid_exclude_expression: %d: %w", i, err)
		}
		if err := validateBindingReferences(expr, doc.Spec.Bind); err != nil {
			return fmt.Errorf("invalid_exclude_expression: %d: %w", i, err)
		}
	}
	return nil
}

func isFiniteJSONValue(value any) bool {
	switch typed := value.(type) {
	case nil, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64:
		return true
	case string:
		return utf8.ValidString(typed)
	case float32:
		return !math.IsNaN(float64(typed)) && !math.IsInf(float64(typed), 0)
	case float64:
		return !math.IsNaN(typed) && !math.IsInf(typed, 0)
	case []any:
		for _, child := range typed {
			if !isFiniteJSONValue(child) {
				return false
			}
		}
	case map[string]any:
		for _, child := range typed {
			if !isFiniteJSONValue(child) {
				return false
			}
		}
	default:
		return false
	}
	return true
}

func validateExpression(expr map[string]any, depth int, nodes *int) error {
	(*nodes)++
	if *nodes > maxExpressionNodes {
		return fmt.Errorf("expression_node_limit_exceeded: maximum=%d", maxExpressionNodes)
	}
	if depth > maxExpressionDepth {
		return fmt.Errorf("expression_depth_limit_exceeded: maximum=%d", maxExpressionDepth)
	}
	_, hasFact := expr["fact"]
	_, hasAll := expr["all"]
	_, hasAny := expr["any"]
	count := 0
	for _, present := range []bool{hasFact, hasAll, hasAny} {
		if present {
			count++
		}
	}
	if count != 1 {
		return errors.New("expression_requires_exactly_one_operator")
	}
	if hasFact {
		name, ok := expr["fact"].(string)
		if !ok || name == "" || len(name) > 128 {
			return errors.New("invalid_fact_name")
		}
		if _, supported := validFacts[name]; !supported && !strings.HasPrefix(name, "external.") && !strings.HasPrefix(name, "heuristic.") {
			return fmt.Errorf("unsupported_fact: %s", name)
		}
		for key, value := range expr {
			if key == "fact" {
				continue
			}
			if !inspectArgument(value, depth+1, nodes) {
				return fmt.Errorf("fact_argument_limit_exceeded: %s", key)
			}
			if !isFiniteJSONValue(value) {
				return fmt.Errorf("invalid_fact_argument: %s", key)
			}
		}
		return nil
	}
	if len(expr) != 1 {
		return errors.New("aggregate_expression_has_extra_fields")
	}
	key := "all"
	if hasAny {
		key = "any"
	}
	children, ok := expr[key].([]any)
	if !ok || len(children) == 0 || len(children) > 64 {
		return fmt.Errorf("invalid_%s_expression", key)
	}
	for _, raw := range children {
		child, ok := raw.(map[string]any)
		if !ok {
			return errors.New("expression_child_is_not_object")
		}
		if err := validateExpression(child, depth+1, nodes); err != nil {
			return err
		}
	}
	return nil
}

func validateBindingReferences(expr map[string]any, bindings map[string]wireBinding) error {
	var walkExpression func(map[string]any) error
	var walkValue func(any) error
	walkValue = func(value any) error {
		switch typed := value.(type) {
		case string:
			if !strings.HasPrefix(typed, "$bindings.") {
				return nil
			}
			path := strings.TrimPrefix(typed, "$bindings.")
			parts := strings.Split(path, ".")
			if path == "" || parts[0] == "" {
				return fmt.Errorf("invalid_binding_reference: %s", typed)
			}
			if _, ok := bindings[parts[0]]; !ok {
				return fmt.Errorf("unknown_binding_reference: %s", parts[0])
			}
		case map[string]any:
			for _, key := range sortedKeys(typed) {
				if err := walkValue(typed[key]); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range typed {
				if err := walkValue(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	walkExpression = func(expression map[string]any) error {
		if _, hasFact := expression["fact"]; hasFact {
			for _, key := range sortedKeys(expression) {
				if key != "fact" {
					if err := walkValue(expression[key]); err != nil {
						return err
					}
				}
			}
			return nil
		}
		for _, aggregate := range []string{"all", "any"} {
			children, _ := expression[aggregate].([]any)
			for _, child := range children {
				childExpression, ok := child.(map[string]any)
				if ok {
					if err := walkExpression(childExpression); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return walkExpression(expr)
}

func walkFacts(expr map[string]any, fn func(string)) {
	if name, ok := expr["fact"].(string); ok && name != "" {
		fn(name)
	}
	for _, key := range []string{"all", "any"} {
		children, _ := expr[key].([]any)
		for _, raw := range children {
			if child, ok := raw.(map[string]any); ok {
				walkFacts(child, fn)
			}
		}
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
