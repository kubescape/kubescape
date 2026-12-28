package fixhandler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/template/parse"

	"github.com/armosec/armoapi-go/armotypes"
	"gopkg.in/yaml.v3"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
)

// CorrelatedValueFix links a rule-suggested FixPath to a static .Values key traced from the template.
type CorrelatedValueFix struct {
	ValuesPath string // e.g. "securityContext.readOnlyRootFilesystem"
	Value      string // e.g. "true"
	FixPath    string // first original FixPath, e.g. "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem"
	// FixPaths holds every fix path that maps to this values key. They must
	// all verify: keeping only the first would publish a key that fixes one
	// container and leaves another unchanged.
	FixPaths []armotypes.FixPath
}

// helmValuesScope derives the chart-relative scope a rendered template
// belongs to: "" when the template is the chart's own (read from its
// values.yaml), or "charts/worker" (possibly nested) when it came from a
// dependency, whose values live in the dependency's own values.yaml.
// templatePath is the on-disk rendered-template path and chartPath the chart
// root; the two are compared after stripping so a chart scanned through a
// repo-relative path still resolves.
func helmValuesScope(chartPath, templatePath string) string {
	rel := filepath.ToSlash(templatePath)
	chart := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(chartPath)), "/")
	if chart != "" && chart != "." && strings.HasPrefix(rel, chart+"/") {
		rel = rel[len(chart)+1:]
	} else if i := strings.Index(rel, "/charts/"); i >= 0 {
		// The template path was not rooted at the chart we were given (for
		// example a repo-relative path against an absolute chart root). The
		// last charts/ tree before templates/ still names the dependency.
		rel = rel[i+1:]
	}
	i := strings.LastIndex(rel, "/templates/")
	if i < 0 {
		return ""
	}
	parent := rel[:i]
	if !strings.HasPrefix(parent, "charts/") {
		return ""
	}
	return parent
}

// stripBracketIndices removes bracketed list indices like "[0]" from a path.
func stripBracketIndices(path string) string {
	var sb strings.Builder
	inBracket := false
	for _, ch := range path {
		if ch == '[' {
			inBracket = true
			continue
		}
		if ch == ']' {
			inBracket = false
			continue
		}
		if !inBracket {
			sb.WriteRune(ch)
		}
	}
	return sb.String()
}

// isContainerListSegment reports whether a path segment is one of a pod spec's
// container lists: containers, initContainers or ephemeralContainers. A fix
// under any of them is container-scoped, so it must not be matched to a
// pod-level .Values key.
func isContainerListSegment(seg string) bool {
	switch strings.ToLower(seg) {
	case "containers", "initcontainers", "ephemeralcontainers":
		return true
	}
	return false
}

// cleanValuesPath removes leading ".Values." or "." from candidate values path.
func cleanValuesPath(vp string) string {
	vpClean := strings.TrimPrefix(strings.TrimSpace(vp), ".Values.")
	return strings.TrimPrefix(vpClean, ".")
}

// CorrelateFixPathsWithValues matches concrete rule FixPaths with candidate .Values.* keys
// statically traced from the Helm template.
// A match requires a minimum of two matching trailing segments from the leaf up.
// Single-segment candidates (e.g. bare "privileged" or "enabled") are considered ambiguous
// and remain plain candidates. Container-scoped fixes do not match pod-scoped candidates.
// A fix path is correlated only when one candidate matches strictly more trailing segments
// than every other candidate: a tie (for example controller and webhook both matching
// securityContext.runAsNonRoot) stays a list of alternatives. Conflicting proposed values
// for the same ValuesPath are excluded from correlation.
func CorrelateFixPathsWithValues(fixPaths []armotypes.FixPath, candidateValuesPaths []string) []CorrelatedValueFix {
	correlated, _ := correlateFixPaths(fixPaths, candidateValuesPaths)
	return correlated
}

func correlateFixPaths(fixPaths []armotypes.FixPath, candidateValuesPaths []string) (correlated []CorrelatedValueFix, conflicts []string) {
	type proposedEntry struct {
		val        string
		fixPath    string
		fixPaths   []armotypes.FixPath
		matchCount int
	}

	proposed := make(map[string]proposedEntry)
	conflicted := make(map[string]bool)
	conflictDetail := make(map[string]string)

	for _, fp := range fixPaths {
		if fp.Path == "" {
			continue
		}
		cleaned := stripBracketIndices(fp.Path)
		parts := strings.Split(cleaned, ".")
		if len(parts) < 2 {
			continue
		}

		isContainerFix := false
		for _, p := range parts {
			if isContainerListSegment(p) {
				isContainerFix = true
				break
			}
		}

		type candidateMatch struct {
			valuesPath string
			matchCount int
		}
		var matches []candidateMatch
		seenCandidate := make(map[string]bool)

		for _, vp := range candidateValuesPaths {
			vpClean := cleanValuesPath(vp)
			if vpClean == "" || seenCandidate[vpClean] {
				continue
			}
			seenCandidate[vpClean] = true
			vParts := strings.Split(vpClean, ".")
			// Require at least two segments in the candidate (single-segment candidates are ambiguous)
			if len(vParts) < 2 {
				continue
			}
			// A candidate produced by `index .Values "a.b"` flattens to the
			// same string as a nested `a.b` path (see helmprovenance), so
			// writing it as nested YAML would set a key the template never
			// reads as a single key. Such candidates stay print-only guidance
			// (formatHelmSuggestions) and are not correlated into a file.
			if isAmbiguousValuesCandidate(vpClean) {
				continue
			}

			// If it's a container-scoped fix, anchor away from pod-level securityContext candidates
			if isContainerFix {
				hasPodAnchor := false
				for _, seg := range vParts {
					segLower := strings.ToLower(seg)
					if strings.HasPrefix(segLower, "podsecurity") || segLower == "pod" {
						hasPodAnchor = true
						break
					}
				}
				if hasPodAnchor {
					continue
				}
			}

			// Count matching trailing segments from the leaf upwards
			matchCount := 0
			for m := 1; m <= len(vParts) && m <= len(parts); m++ {
				if strings.EqualFold(vParts[len(vParts)-m], parts[len(parts)-m]) {
					matchCount++
				} else {
					break
				}
			}

			// Must match at least two trailing segments
			if matchCount < 2 {
				continue
			}
			matches = append(matches, candidateMatch{valuesPath: vpClean, matchCount: matchCount})
		}
		if len(matches) == 0 {
			continue
		}

		// Use only a candidate that matches strictly more trailing segments
		// than every other one. A tie stays an alternative, so one fix such
		// as containers[0].securityContext.runAsNonRoot never sets both the
		// controller and the webhook key.
		best := matches[0]
		ambiguous := false
		for _, match := range matches[1:] {
			switch {
			case match.matchCount > best.matchCount:
				best = match
				ambiguous = false
			case match.matchCount == best.matchCount:
				ambiguous = true
			}
		}
		if ambiguous {
			continue
		}

		if prev, exists := proposed[best.valuesPath]; exists {
			if prev.val != fp.Value {
				conflicted[best.valuesPath] = true
				conflictDetail[best.valuesPath] = fmt.Sprintf("conflicting correlated values for .Values.%s (%q vs %q)", best.valuesPath, prev.val, fp.Value)
				continue
			}
			if best.matchCount > prev.matchCount {
				prev.fixPath = fp.Path
				prev.matchCount = best.matchCount
			}
			prev.fixPaths = appendFixPath(prev.fixPaths, armotypes.FixPath{Path: fp.Path, Value: fp.Value})
			proposed[best.valuesPath] = prev
		} else {
			proposed[best.valuesPath] = proposedEntry{
				val:        fp.Value,
				fixPath:    fp.Path,
				fixPaths:   appendFixPath(nil, armotypes.FixPath{Path: fp.Path, Value: fp.Value}),
				matchCount: best.matchCount,
			}
		}
	}

	seen := make(map[string]bool)
	for _, vp := range candidateValuesPaths {
		vpClean := cleanValuesPath(vp)
		if conflicted[vpClean] {
			if detail, ok := conflictDetail[vpClean]; ok {
				conflicts = append(conflicts, detail)
				delete(conflictDetail, vpClean)
			}
			continue
		}
		if seen[vpClean] {
			continue
		}
		if entry, ok := proposed[vpClean]; ok {
			seen[vpClean] = true
			correlated = append(correlated, CorrelatedValueFix{
				ValuesPath: vpClean,
				Value:      entry.val,
				FixPath:    entry.fixPath,
				FixPaths:   entry.fixPaths,
			})
		}
	}

	return correlated, conflicts
}

// appendFixPath adds fp unless an identical path/value is already listed, so
// repeated rules reporting the same fix do not duplicate verification work.
func appendFixPath(paths []armotypes.FixPath, fp armotypes.FixPath) []armotypes.FixPath {
	for _, existing := range paths {
		if existing.Path == fp.Path && existing.Value == fp.Value {
			return paths
		}
	}
	return append(paths, fp)
}

// dependencyValuesPrefix turns a dependency ValuesScope such as
// "charts/worker/charts/cache" into the values keys Helm nests it under
// ("worker", "cache"). The chart root scope has no prefix.
func dependencyValuesPrefix(scope string) []string {
	var prefix []string
	parts := strings.Split(filepath.ToSlash(scope), "/")
	for i := 0; i < len(parts); i++ {
		if parts[i] == "charts" && i+1 < len(parts) {
			prefix = append(prefix, parts[i+1])
			i++
		}
	}
	return prefix
}

// scopeValuesPath is the key in the parent chart's values file that reaches a
// value living at valuesPath inside scope. Root values keep their path; a
// dependency's values are nested under its dependency key.
func scopeValuesPath(scope, valuesPath string) string {
	prefix := dependencyValuesPrefix(scope)
	if len(prefix) == 0 {
		return valuesPath
	}
	return strings.Join(append(prefix, valuesPath), ".")
}

// readValuesPath is the key in the parent chart's values that decides what a
// template inside scope reads at .Values.<valuesPath>. Helm copies the parent's
// globals over those of each dependency, so a global is decided by the parent's
// key: one set under the dependency can be shadowed by it.
func readValuesPath(scope, valuesPath string) string {
	if isGlobalValuesPath(valuesPath) {
		return valuesPath
	}
	return scopeValuesPath(scope, valuesPath)
}

func isGlobalValuesPath(valuesPath string) bool {
	return valuesPath == "global" || strings.HasPrefix(valuesPath, "global.")
}

// validValuesScope reports whether scope is "" (the chart root) or a
// dependency path made only of charts/<name> pairs, such as "charts/worker"
// or "charts/a/charts/b". The scope comes from the report's template path and
// is joined under the chart root to read templates and nested under
// dependency keys in the values file, so anything else is refused.
func validValuesScope(scope string) bool {
	if scope == "" {
		return true
	}
	parts := strings.Split(scope, "/")
	if len(parts)%2 != 0 {
		return false
	}
	for i := 0; i < len(parts); i += 2 {
		name := parts[i+1]
		if parts[i] != "charts" || name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\:`) {
			return false
		}
	}
	return true
}

// suggestionTemplatePath is the on-disk path of the template that rendered a
// suggestion's resource. Helm provenance records a template relative to the
// chart that owns it ("templates/worker.yaml"), so a dependency's template
// lives under its scope inside the parent chart, not under the parent's own
// templates/ directory.
func suggestionTemplatePath(s HelmFixSuggestion) string {
	return filepath.Join(s.ChartPath, filepath.FromSlash(s.ValuesScope), filepath.FromSlash(s.TemplateFile))
}

// scopeRawValuesPath returns the path at which the override must be placed in
// the parent chart's values before rendering, regardless of how it is written
// in the exported file. Dependency keys still come from the dependency prefix.
func setValuesPath(values map[string]any, path []string, value any) {
	curr := values
	for i, part := range path {
		if i == len(path)-1 {
			curr[part] = value
			return
		}
		next, ok := curr[part].(map[string]any)
		if !ok {
			next = make(map[string]any)
			curr[part] = next
		}
		curr = next
	}
}

// applyOverrides sets every override (values path inside scope -> raw fixed
// value) in the parent chart's values.
func applyOverrides(values map[string]any, scope string, overrides map[string]string) {
	paths := make([]string, 0, len(overrides))
	for k := range overrides {
		paths = append(paths, k)
	}
	sort.Strings(paths)
	for _, p := range paths {
		setValuesPath(values, strings.Split(scopeValuesPath(scope, p), "."), parseFixValue(overrides[p]))
	}
}

// renderChartWithOverrides renders the suggestion's chart with its Helm
// options plus the given values overrides (values path inside the chart scope
// -> raw fixed value) and returns the workloads by template source.
func renderChartWithOverrides(s HelmFixSuggestion, overrides map[string]string) (map[string][]workloadinterface.IMetadata, error) {
	if s.ChartPath == "" {
		return nil, errors.New("no chart path to verify the values key against")
	}
	if s.AllowedBasePath != "" {
		if err := validateChartAndValuesContainment(s.ChartPath, s.AllowedBasePath, s.HelmValueOptions); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(filepath.Join(s.ChartPath, "Chart.yaml")); err != nil {
		return nil, err
	}
	chart, err := cautils.NewHelmChart(s.ChartPath)
	if err != nil {
		return nil, err
	}
	values, err := s.HelmValueOptions.MergeValues()
	if err != nil {
		return nil, err
	}
	applyOverrides(values, s.ValuesScope, overrides)

	sourceToWorkloads, errs := chart.GetWorkloadsWithCapabilities(
		values,
		s.HelmValueOptions.ReleaseOptions(),
		s.HelmValueOptions.CapabilityOptions(),
	)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	return sourceToWorkloads, nil
}

// checkFixPathOnRendered checks that the rendered suggestion resource has the
// expected value at the correlated fix path.
func checkFixPathOnRendered(s HelmFixSuggestion, rendered map[string][]workloadinterface.IMetadata, c CorrelatedValueFix) error {
	// The override can add a second resource with this identity. The key then
	// does not fix what is deployed under the name.
	if _, err := findRenderedResource(rendered, s); errors.Is(err, errAmbiguousRenderedResource) {
		return err
	}
	// Look only at what the suggestion's own template rendered. An override can
	// disable it and enable another one that renders a resource with the same
	// name, which the key does not fix.
	if s.TemplateFile != "" {
		source := suggestionTemplatePath(s)
		rendered = map[string][]workloadinterface.IMetadata{source: rendered[source]}
	}
	obj, err := findRenderedResource(rendered, s)
	if err != nil {
		return err
	}
	fixPaths := c.FixPaths
	if len(fixPaths) == 0 {
		fixPaths = []armotypes.FixPath{{Path: c.FixPath, Value: c.Value}}
	}
	expected := parseFixValue(c.Value)
	for _, fixPath := range fixPaths {
		expanded := expandWildcardFixPaths(obj, armotypes.FixPath{Path: fixPath.Path, Value: c.Value})
		if len(expanded) == 0 {
			return fmt.Errorf("fix path %q not found in the rendered resource", fixPath.Path)
		}
		for _, fp := range expanded {
			got, ok := lookupYAMLPath(obj, fp.Path)
			if !ok {
				return fmt.Errorf("fix path %q not found in the rendered resource", fp.Path)
			}
			if !renderedValuesEqual(got, expected) {
				return fmt.Errorf("fix path %q renders %v, expected %v", fp.Path, got, expected)
			}
		}
	}
	return nil
}

var (
	templateActionPattern       = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	templateConditionalPattern  = regexp.MustCompile(`\b(if|with|range|and|or|not|eq|ne|lt|le|gt|ge|ternary)\b`)
	templateValuesRefPattern    = regexp.MustCompile(`\.Values\.([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)`)
	templateValuesMention       = regexp.MustCompile(`\.Values\b`)
	templateIncludePattern      = regexp.MustCompile(`\b(?:include|template)\s+"([^"]+)"`)
	templateCallPattern         = regexp.MustCompile(`\b(include|template|tpl)\b`)
	templateIndexValuesPattern  = regexp.MustCompile(`index\s+\.Values(?:\s+"[^"]+")+`)
	templateQuotedSegment       = regexp.MustCompile(`"([^"]+)"`)
	templateVariablePattern     = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
	templateCapabilitiesPattern = regexp.MustCompile(`\.Capabilities\b`)
	templateContextPattern      = regexp.MustCompile(`\bSubcharts\b|"Values"`)
)

// templateCheckState collects the inputs referenced by a template and the
// chart helpers it includes so conditionals in either cannot hide a value the
// scan may have set differently.
type templateCheckState struct {
	suggestion   HelmFixSuggestion
	supplied     map[string]any
	overridden   map[string]string
	helpers      map[string]string
	effective    map[string]any
	visited      map[string]bool
	seenPaths    map[string]bool
	unresolved   []string
	indirect     []string
	missing      []string
	capabilities []string
}

// chartTemplateHelpers returns the body of every named template that a render
// of the chart with values can include. Helm shares named templates between a
// chart and all of its dependencies, so they are read from the same resolved
// chart the renderer uses: a dependency that values disable defines nothing.
// When several files define the same name, the one Helm's engine keeps is
// returned: it parses templates from the deepest path to the shallowest and,
// at equal depth, in reverse lexical order, and a later definition replaces an
// earlier one unless it is empty.
func chartTemplateHelpers(chartPath string, values map[string]any) (map[string]string, error) {
	chart, err := cautils.NewHelmChart(chartPath)
	if err != nil {
		return nil, err
	}
	templates, err := chart.ParsedTemplates(values)
	if err != nil {
		return nil, err
	}
	definitions, err := helperDefinitions(templates)
	if err != nil {
		return nil, err
	}
	helpers := make(map[string]string, len(definitions))
	for name, all := range definitions {
		for i, definition := range all {
			if i == 0 || !definition.empty {
				helpers[name] = definition.body
			}
		}
	}
	return helpers, nil
}

// helperDefinition is one definition of a named template.
type helperDefinition struct {
	path  string // of the file, as in the engine
	body  string
	empty bool
}

// helperDefinitions returns every definition of each named template in
// templates, in the order in which Helm's engine parses them.
func helperDefinitions(templates map[string]string) (map[string][]helperDefinition, error) {
	paths := make([]string, 0, len(templates))
	for p := range templates {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool {
		di, dj := strings.Count(paths[i], "/"), strings.Count(paths[j], "/")
		if di != dj {
			return di > dj
		}
		return paths[i] > paths[j]
	})

	definitions := make(map[string][]helperDefinition)
	for _, p := range paths {
		// Parse the file as the engine does, so a body ends at the end of its
		// define and not at the end of an if inside it. The functions a
		// template calls are not needed to find its definitions.
		tree := parse.New(p)
		tree.Mode = parse.SkipFuncCheck
		defined := make(map[string]*parse.Tree)
		if _, err := tree.Parse(templates[p], "", "", defined); err != nil {
			return nil, fmt.Errorf("failed to parse Helm template %q: %w", p, err)
		}
		for name, definition := range defined {
			if name == p {
				continue
			}
			definitions[name] = append(definitions[name], helperDefinition{
				path: p, body: definition.Root.String(), empty: parse.IsEmptyTree(definition.Root),
			})
		}
	}
	return definitions, nil
}

// verifyHelperSelection refuses a template that calls a helper whose
// definition depends on a dependency that the scan may have enabled or
// disabled differently: several charts can define the same name, and Helm uses
// the last one among the enabled charts (see chartTemplateHelpers).
func (st *templateCheckState) verifyHelperSelection(label string, chart *cautils.HelmChart, values map[string]any) error {
	if len(st.visited) == 0 {
		return nil
	}
	templates := chart.AllTemplates()
	sources := make(map[string]string, len(templates))
	for p, template := range templates {
		// Helm does not parse the templates of a disabled dependency.
		if enabled, _ := st.enabled(template.Switches, values); enabled {
			sources[p] = template.Source
		}
	}
	definitions, err := helperDefinitions(sources)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(st.visited))
	for name := range st.visited {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		// The definitions Helm may use: the last one of a chart that is
		// certainly enabled, and those after it of charts that may be.
		candidates := make(map[string]bool)
		unknown := make(map[string]bool)
		certain := false
		for _, definition := range slices.Backward(definitions[name]) {
			if definition.empty {
				continue
			}
			_, undecided := st.enabled(templates[definition.path].Switches, values)
			candidates[definition.body] = true
			if certain = len(undecided) == 0; certain {
				break
			}
			for _, key := range undecided {
				unknown[".Values."+key] = true
			}
		}
		// Without a certain one, an empty definition is used, or none.
		if !certain && len(unknown) > 0 && slices.ContainsFunc(definitions[name], func(d helperDefinition) bool { return d.empty }) {
			candidates[""] = true
		}
		if len(candidates) > 1 {
			return fmt.Errorf("template %q includes helper %q, which several charts define; which definition Helm uses depends on %s, whose scan-time value cannot be established from the Helm options supplied to fix; re-run fix with the scan's Helm values flags (--values, --set, --set-string, --set-file) so the override is verified against the same render", label, name, strings.Join(slices.Sorted(maps.Keys(unknown)), ", "))
		}
	}
	return nil
}

// enabled reports whether values enable every dependency in switches. If that
// depends on a value the scan may have set differently, enabled is true and
// undecided holds the keys. The dependencies that contain the checked template
// are enabled, because it is rendered.
func (st *templateCheckState) enabled(switches []cautils.HelmDependencySwitch, values map[string]any) (enabled bool, undecided []string) {
	// known returns the value of a boolean key and whether the options or the
	// override set it.
	known := func(key string) (value, isBool, set bool) {
		v, set := valuesAt(values, key)
		if _, overridden := st.overridden[key]; !set && overridden {
			v, _ = valuesAt(st.effective, key)
			set = true
		}
		value, isBool = v.(bool)
		return value, isBool, set
	}
	for _, dependency := range switches {
		if scope := st.suggestion.ValuesScope; scope == dependency.Scope || strings.HasPrefix(scope, dependency.Scope+"/") {
			continue
		}
		state, keys := dependencySwitchState(dependency, known)
		if !state {
			return false, nil
		}
		undecided = append(undecided, keys...)
	}
	return true, undecided
}

// dependencySwitchState evaluates a condition and tags like Helm: the first
// condition that is a boolean decides, else the tags do, of which one that is
// true is enough. keys are the ones that may decide but are not set.
func dependencySwitchState(dependency cautils.HelmDependencySwitch, known func(string) (value, isBool, set bool)) (enabled bool, keys []string) {
	parent := path.Dir(path.Dir(dependency.Scope))
	if parent == "." {
		parent = ""
	}
	for _, condition := range strings.Split(strings.TrimSpace(dependency.Condition), ",") {
		if condition == "" {
			continue
		}
		key := readValuesPath(parent, condition)
		value, isBool, set := known(key)
		if !set {
			return true, []string{key}
		}
		if isBool {
			return value, nil
		}
	}
	anyFalse := false
	for _, tag := range dependency.Tags {
		value, isBool, set := known("tags." + tag)
		switch {
		case !set:
			keys = append(keys, "tags."+tag)
		case isBool && value:
			return true, nil
		case isBool:
			anyFalse = true
		}
	}
	return len(keys) > 0 || !anyFalse, keys
}

// established reports whether the override or the fix options set path, the key
// that decides what the template reads (see readValuesPath).
func (st *templateCheckState) established(path string) bool {
	if _, overridden := st.overridden[path]; !overridden && !suppliedValuesHasPath(st.supplied, path) {
		return false
	}
	// Helm merges a global that is a map with the dependency's own, and does
	// not copy it when only one of the two is a map. The parent's key then does
	// not say what the dependency reads.
	if scope := st.suggestion.ValuesScope; scope != "" && isGlobalValuesPath(path) {
		parent, _ := valuesAt(st.effective, path)
		read, ok := valuesAt(st.effective, scopeValuesPath(scope, path))
		_, parentIsMap := parent.(map[string]any)
		_, readIsMap := read.(map[string]any)
		return ok && !parentIsMap && !readIsMap
	}
	return true
}

func (st *templateCheckState) scanTemplate(label, raw string) {
	for _, action := range templateActionPattern.FindAllString(raw, -1) {
		// .Subcharts.<name> is the context of a dependency, and a dict with a
		// "Values" key is a context of its own. A .Values read through one, or
		// in a helper it is passed to, does not read this chart's values.
		if templateContextPattern.MatchString(action) {
			st.indirect = append(st.indirect, strings.TrimSpace(action))
		}
		// Follow every include/template call so a conditional inside a helper
		// is checked with the same scan options.
		includeMatches := templateIncludePattern.FindAllStringSubmatch(action, -1)
		for _, inc := range includeMatches {
			name := inc[1]
			if st.visited[name] {
				continue
			}
			st.visited[name] = true
			body, ok := st.helpers[name]
			if !ok {
				st.missing = append(st.missing, name)
				continue
			}
			st.scanTemplate(name, body)
		}
		// An include/template/tpl call whose target cannot be named statically
		// (for example include $name .) cannot be inspected.
		if templateCallPattern.MatchString(action) && len(includeMatches) == 0 {
			st.indirect = append(st.indirect, strings.TrimSpace(action))
		}
		if !templateConditionalPattern.MatchString(action) {
			continue
		}
		// .Capabilities comes from scan-time --kube-version/--api-versions,
		// which fix cannot set and the report does not record. A branch on
		// them can render the same baseline and diverge after an override.
		if templateCapabilitiesPattern.MatchString(action) {
			st.capabilities = append(st.capabilities, strings.TrimSpace(action))
		}
		// A conditional that compares the result of a helper call depends on
		// whatever that helper reads from .Values or .Capabilities.
		for _, inc := range includeMatches {
			body, ok := st.helpers[inc[1]]
			if !ok {
				st.indirect = append(st.indirect, strings.TrimSpace(action))
				continue
			}
			if templateCapabilitiesPattern.MatchString(body) {
				st.capabilities = append(st.capabilities, strings.TrimSpace(action))
				continue
			}
			if !st.helperValuesEstablished(body, map[string]bool{inc[1]: true}) {
				st.indirect = append(st.indirect, strings.TrimSpace(action))
			}
		}
		paths, indirect := st.valuesPathsInAction(action)
		if indirect {
			// dig, get, variable indirection or a bare .Values read in a
			// conditional cannot be mapped to a concrete values path.
			st.indirect = append(st.indirect, strings.TrimSpace(action))
		}
		// A conditional that branches on a template variable ($foo) cannot
		// have its scan-time value established from the Helm options supplied
		// to fix: the variable may have been assigned from a .Values read
		// (or anything else) whose value is not validated here.
		if !indirect && templateVariablePattern.MatchString(action) {
			st.indirect = append(st.indirect, strings.TrimSpace(action))
		}
		for _, path := range paths {
			if st.established(path) || st.seenPaths[path] {
				continue
			}
			st.seenPaths[path] = true
			st.unresolved = append(st.unresolved, ".Values."+path)
		}
	}
}

// valuesPathsInAction extracts concrete .Values paths from direct references
// and static index lookups. indirect reports that the action mentions .Values
// in a way that cannot be resolved to paths.
func (st *templateCheckState) valuesPathsInAction(action string) (paths []string, indirect bool) {
	direct := templateValuesRefPattern.FindAllStringSubmatch(action, -1)
	indexed := templateIndexValuesPattern.FindAllString(action, -1)
	mentions := len(templateValuesMention.FindAllStringIndex(action, -1))
	if mentions > len(direct)+len(indexed) {
		indirect = true
	}
	for _, match := range direct {
		paths = append(paths, readValuesPath(st.suggestion.ValuesScope, match[1]))
	}
	for _, expr := range indexed {
		segments := templateQuotedSegment.FindAllStringSubmatch(expr, -1)
		if len(segments) == 0 {
			indirect = true
			continue
		}
		parts := make([]string, 0, len(segments))
		for _, seg := range segments {
			parts = append(parts, seg[1])
		}
		paths = append(paths, readValuesPath(st.suggestion.ValuesScope, strings.Join(parts, ".")))
	}
	return paths, indirect
}

// helperValuesEstablished reports whether every .Values read in a helper body
// is a concrete path that the fix options or override establish, and whether
// the body can be inspected completely. checked names the helpers already
// inspected or being inspected: a helper may include itself under a condition,
// and its reads are checked once, by the call that entered it first.
func (st *templateCheckState) helperValuesEstablished(body string, checked map[string]bool) bool {
	if templateCallPattern.MatchString(body) && !templateIncludePattern.MatchString(body) {
		return false
	}
	if templateCapabilitiesPattern.MatchString(body) {
		return false
	}
	for _, action := range templateActionPattern.FindAllString(body, -1) {
		paths, indirect := st.valuesPathsInAction(action)
		if indirect {
			return false
		}
		if templateConditionalPattern.MatchString(action) && templateVariablePattern.MatchString(action) {
			return false
		}
		for _, path := range paths {
			if !st.established(path) {
				return false
			}
		}
		for _, inc := range templateIncludePattern.FindAllStringSubmatch(action, -1) {
			if checked[inc[1]] {
				continue
			}
			checked[inc[1]] = true
			helperBody, ok := st.helpers[inc[1]]
			if !ok || !st.helperValuesEstablished(helperBody, checked) {
				return false
			}
		}
	}
	return true
}

// verifyTemplateInputsEstablished refuses a verification whose outcome depends
// on template conditionals reading values whose scan-time state is unknown.
// Two chart branches can render the same report resource before an override
// and diverge after it, so matching the baseline does not prove the fix options
// are the scan's inputs. A referenced value is established when the override
// sets it or the supplied Helm options set it. Conditionals that read values
// through index/dig/variables or helper includes are refused unless the helper
// and its inputs can be inspected and established. overridden holds the keys of
// the proposed file and their raw values. They can enable or disable a
// dependency and so select another helper of the same name, so the template is
// checked with the helpers of the scan's render and with those of the file's.
func verifyTemplateInputsEstablished(s HelmFixSuggestion, overridden map[string]string) error {
	if s.TemplateFile == "" || s.ChartPath == "" {
		return nil
	}
	root, err := os.OpenRoot(s.ChartPath)
	if err != nil {
		return fmt.Errorf("failed to open Helm chart %q to establish the scan-time inputs: %w", s.ChartPath, err)
	}
	defer root.Close()
	// Name the template as it sits in the chart, so a dependency's template
	// is not mistaken for a parent template with the same file name.
	label := path.Join(s.ValuesScope, s.TemplateFile)
	raw, err := readRegularFileFromRoot(root, filepath.FromSlash(label), suggestionTemplatePath(s))
	if err != nil {
		return fmt.Errorf("failed to read Helm template %q to establish the scan-time inputs: %w", label, err)
	}
	supplied, err := s.HelmValueOptions.MergeValues()
	if err != nil {
		return fmt.Errorf("failed to read the Helm options supplied to fix: %w", err)
	}
	proposed, err := s.HelmValueOptions.MergeValues()
	if err != nil {
		return fmt.Errorf("failed to read the Helm options supplied to fix: %w", err)
	}
	applyOverrides(proposed, "", overridden)
	for _, values := range []map[string]any{supplied, proposed} {
		chart, err := cautils.NewHelmChart(s.ChartPath)
		if err != nil {
			return err
		}
		// The proposed keys can disable the dependency that owns the template.
		// It then renders nothing, and the render checks drop its keys.
		active, err := rendersTemplate(chart, label, values)
		if err != nil {
			return err
		}
		if !active {
			continue
		}
		helpers, err := chartTemplateHelpers(s.ChartPath, values)
		if err != nil {
			return fmt.Errorf("failed to read the helpers of Helm chart %q to establish the scan-time inputs: %w", s.ChartPath, err)
		}
		effective, err := chart.EffectiveValues(values)
		if err != nil {
			return fmt.Errorf("failed to merge the values of Helm chart %q to establish the scan-time inputs: %w", s.ChartPath, err)
		}
		st := &templateCheckState{
			suggestion: s,
			supplied:   supplied,
			overridden: overridden,
			helpers:    helpers,
			effective:  effective,
			visited:    make(map[string]bool),
			seenPaths:  make(map[string]bool),
		}
		if err := st.check(label, string(raw)); err != nil {
			return err
		}
		if err := st.verifyHelperSelection(label, chart, values); err != nil {
			return err
		}
	}
	return nil
}

// rendersTemplate reports whether Helm renders the template at label, a path
// inside the chart, when it renders the chart with values.
func rendersTemplate(chart *cautils.HelmChart, label string, values map[string]any) (bool, error) {
	templates, err := chart.ParsedTemplates(values)
	if err != nil {
		return false, err
	}
	for enginePath := range templates {
		if _, inChart, _ := strings.Cut(enginePath, "/"); inChart == label {
			return true, nil
		}
	}
	return false, nil
}

// check checks one template (see verifyTemplateInputsEstablished).
func (st *templateCheckState) check(label, raw string) error {
	st.scanTemplate(label, raw)
	if len(st.missing) > 0 {
		sort.Strings(st.missing)
		return fmt.Errorf("template %q includes helper %q whose conditions cannot be inspected; its scan-time inputs cannot be established from the Helm options supplied to fix", label, strings.Join(st.missing, ", "))
	}
	if len(st.capabilities) > 0 {
		sort.Strings(st.capabilities)
		return fmt.Errorf("template %q branches on Kubernetes capabilities (%s); fix cannot set --kube-version or --api-versions and the scan report does not record the capabilities the scan used, so the scan-time branch cannot be established; refusing to write Helm values for this template", label, strings.Join(st.capabilities, "; "))
	}
	if len(st.indirect) > 0 {
		sort.Strings(st.indirect)
		return fmt.Errorf("template %q branches on Helm values through an indirect lookup or helper call (%s); the scan-time value cannot be established from the Helm options supplied to fix; re-run fix with the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", label, strings.Join(st.indirect, "; "))
	}
	if len(st.unresolved) > 0 {
		sort.Strings(st.unresolved)
		return fmt.Errorf("template %q branches on %s, whose scan-time value cannot be established from the Helm options supplied to fix; re-run fix with the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", label, strings.Join(st.unresolved, ", "))
	}
	return nil
}

func suppliedValuesHasPath(values map[string]any, path string) bool {
	_, ok := valuesAt(values, path)
	return ok
}

func valuesAt(values map[string]any, path string) (any, bool) {
	var current any = values
	for _, part := range strings.Split(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

// verifyCorrelatedValue re-renders the chart with the scan's Helm options plus
// the proposed override and checks that the suggestion's rendered resource has
// the expected value at the fix path. A suffix match that does not produce the
// fix is dropped and stays in the printed suggestions.
func verifyCorrelatedValue(s HelmFixSuggestion, c CorrelatedValueFix) error {
	rendered, err := renderChartWithOverrides(s, map[string]string{c.ValuesPath: c.Value})
	if err != nil {
		return err
	}
	return checkFixPathOnRendered(s, rendered, c)
}

// verifyHelmRenderFidelity checks that rendering the chart with the options
// supplied to fix reproduces the resource recorded in the scan report. If the
// scan used different Helm inputs (for example --set or --kube-version), the
// report resource differs and the override cannot be verified against it.
func verifyHelmRenderFidelity(s HelmFixSuggestion) error {
	if s.Resource == nil {
		return nil
	}
	rendered, err := renderChartWithOverrides(s, nil)
	if err != nil {
		return err
	}
	obj, err := findRenderedResource(rendered, s)
	if err != nil {
		return err
	}
	reportObj, ok := s.Resource.Object.(map[string]interface{})
	if !ok {
		return fmt.Errorf("scan report resource is not an object; cannot verify the chart render matches the scan")
	}
	cleaned, err := asReportedResource(obj)
	if err != nil {
		return err
	}
	if err := compareReportResource(reportObj, cleaned, obj, "resource"); err != nil {
		return fmt.Errorf("the chart rendered with the Helm options supplied to fix does not match the scan report (%w); pass the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", err)
	}
	return nil
}

// reportRedactor cleans an object in place as the scan cleaned each resource
// before writing it to the report. It lives in opaprocessor, which cannot be
// imported here without a cycle, so the scan side installs it with
// SetReportRedactor.
var reportRedactor func(map[string]interface{})

// SetReportRedactor installs the function the scan uses to clean a resource
// before reporting it (opaprocessor.RedactForReport). verifyHelmRenderFidelity
// applies it to the chart render, so the render is compared with the report as
// the scan wrote it. Without it the raw render is compared.
func SetReportRedactor(redact func(map[string]interface{})) {
	reportRedactor = redact
}

// asReportedResource returns the rendered object as the scan would have
// written it to the report. The scan cleans every resource before reporting it:
// it rewrites pod containers through their Kubernetes types, so a container
// without resources gains "resources": {}, a CPU limit of 0.5 becomes "500m",
// an env var read from a Secret becomes a masked value and several envFrom
// entries become one masked entry. The raw render has none of these, so
// comparing it as it is reports a mismatch for nearly every chart. The object
// is then put through JSON, as the report was, so both sides hold the same Go
// types.
func asReportedResource(obj map[string]interface{}) (map[string]interface{}, error) {
	if reportRedactor == nil {
		return obj, nil
	}
	// Keep the original render for exact comparisons with older reports.
	obj = deepCopyMap(obj)
	reportRedactor(obj)
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare the rendered resource for comparison with the scan report: %w", err)
	}
	var reported map[string]interface{}
	if err := json.Unmarshal(raw, &reported); err != nil {
		return nil, fmt.Errorf("failed to prepare the rendered resource for comparison with the scan report: %w", err)
	}
	return reported, nil
}

// compareReportResource checks the fields recorded by the scan. A fully
// masked value is unknown. For partially masked commands the surrounding
// text must still match. Never include either side's values in errors.
func compareReportResource(reportVal, renderedVal, rawVal interface{}, path string) error {
	switch rv := reportVal.(type) {
	case map[string]interface{}:
		renderedMap, ok := renderedVal.(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s: report has an object, rendered value is %T", path, renderedVal)
		}
		rawMap, _ := rawVal.(map[string]interface{})
		keys := make([]string, 0, len(rv))
		for k := range rv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			renderedChild, exists := renderedMap[k]
			if !exists {
				return fmt.Errorf("%s.%s: present in report, missing from rendered chart", path, k)
			}
			if err := compareReportResource(rv[k], renderedChild, rawMap[k], path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []interface{}:
		renderedSlice, ok := renderedVal.([]interface{})
		if !ok || len(renderedSlice) != len(rv) {
			return fmt.Errorf("%s: list length differs between report and rendered chart", path)
		}
		rawSlice, _ := rawVal.([]interface{})
		for i := range rv {
			var rawChild interface{}
			if i < len(rawSlice) {
				rawChild = rawSlice[i]
			}
			if err := compareReportResource(rv[i], renderedSlice[i], rawChild, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case string:
		if rv == "XXXXXX" || renderedValuesEqual(rv, renderedVal) {
			return nil
		}
		// An older scanner may have recorded a string that is now masked.
		// Accept it only if it exactly matches the original chart string.
		if masked, ok := renderedVal.(string); ok && strings.Contains(masked, "XXXXXX") && rawVal == rv {
			return nil
		}
	case nil:
		if renderedVal == nil {
			return nil
		}
		if renderedMap, ok := renderedVal.(map[string]interface{}); ok && len(renderedMap) == 0 {
			return nil
		}
	default:
		if renderedValuesEqual(reportVal, renderedVal) {
			return nil
		}
	}
	return fmt.Errorf("%s: value differs between report and rendered chart", path)
}

// errAmbiguousRenderedResource is returned by findRenderedResource when more
// than one rendered resource has the suggestion's identity, for example two
// resources with generateName and no name in the same namespace.
var errAmbiguousRenderedResource = errors.New("ambiguous match")

// findRenderedResource locates the rendered resource a suggestion describes by
// group, version, kind, name and namespace. Treat the returned object as read-only.
func findRenderedResource(sourceToWorkloads map[string][]workloadinterface.IMetadata, s HelmFixSuggestion) (map[string]interface{}, error) {
	if s.Resource == nil {
		return nil, errors.New("suggestion has no resource to verify against")
	}
	targetGroup, targetVersion := parseGroupVersion(s.Resource.GetApiVersion())
	targetKind := s.Resource.GetKind()
	targetName := s.Resource.GetName()
	targetNamespace := s.Resource.GetNamespace()

	var matches []map[string]interface{}
	for _, workloads := range sourceToWorkloads {
		for _, w := range workloads {
			candGroup, candVersion := parseGroupVersion(w.GetApiVersion())
			if candGroup != targetGroup || candVersion != targetVersion ||
				w.GetKind() != targetKind || w.GetName() != targetName {
				continue
			}
			candNamespace := w.GetNamespace()
			namespaceMatch := candNamespace == targetNamespace
			if !namespaceMatch && s.HelmValueOptions.ReleaseNamespace != "" {
				namespaceMatch = (targetNamespace == "" && candNamespace == s.HelmValueOptions.ReleaseNamespace) ||
					(candNamespace == "" && targetNamespace == s.HelmValueOptions.ReleaseNamespace)
			}
			if !namespaceMatch {
				continue
			}
			matches = append(matches, w.GetObject())
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("resource %s/%s %s/%s not found in rendered chart", targetGroup, targetVersion, targetKind, targetName)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("%w: found %d resources matching %s/%s %s/%s in rendered chart", errAmbiguousRenderedResource, len(matches), targetGroup, targetVersion, targetKind, targetName)
	}
	return matches[0], nil
}

func lookupYAMLPath(obj map[string]interface{}, path string) (interface{}, bool) {
	parts, err := parseYAMLPath(path)
	if err != nil {
		return nil, false
	}
	var current interface{} = obj
	for _, part := range parts {
		if part.sequence {
			if part.wildcard {
				return nil, false
			}
			slice, ok := current.([]interface{})
			if !ok || part.index < 0 || part.index >= len(slice) {
				return nil, false
			}
			current = slice[part.index]
			continue
		}
		m, ok := current.(map[string]interface{})
		if !ok {
			return nil, false
		}
		current, ok = m[part.key]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func renderedValuesEqual(got, expected interface{}) bool {
	if fg, ok := toFloat64(got); ok {
		if fe, ok := toFloat64(expected); ok {
			return fg == fe
		}
	}
	return reflect.DeepEqual(got, expected)
}

// isAmbiguousValuesCandidate reports whether a flattened candidate key is
// malformed as a nested path. Provenance joins `index .Values "a.b"` keys
// with "." too, so a single quoted key containing dots is indistinguishable
// from a nested path in the flattened string (see helmprovenance's caveat);
// such candidates remain print-only guidance and correlation never receives
// segment boundaries to serialize them faithfully.
func isAmbiguousValuesCandidate(vpClean string) bool {
	if strings.ContainsAny(vpClean, `"'`) {
		return true
	}
	for _, seg := range strings.Split(vpClean, ".") {
		if seg == "" {
			return true
		}
	}
	return false
}

// GenerateProposedValuesYAML constructs a clean YAML snippet from correlated .Values fixes
// that users can inspect or directly add to their values.yaml file.
func GenerateProposedValuesYAML(correlated []CorrelatedValueFix) (string, error) {
	if len(correlated) == 0 {
		return "", nil
	}
	root := make(map[string]interface{})
	for _, c := range correlated {
		parts := strings.Split(c.ValuesPath, ".")
		curr := root
		for i, part := range parts {
			if i == len(parts)-1 {
				curr[part] = parseFixValue(c.Value)
			} else {
				if next, ok := curr[part].(map[string]interface{}); ok {
					curr = next
				} else {
					nextMap := make(map[string]interface{})
					curr[part] = nextMap
					curr = nextMap
				}
			}
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// pendingHelmValue is one correlated key waiting to be verified and written.
type pendingHelmValue struct {
	suggestion HelmFixSuggestion
	correlated CorrelatedValueFix
	valuesPath string
}

// warnUnverifiedHelmValues names every correlated key that is not in the file,
// and every key that is in it for another resource but could not be checked on
// this one. The file and the exit code do not show either.
func warnUnverifiedHelmValues(correlated []pendingHelmValue, ambiguous map[*reporthandling.Resource]error, verified map[string]string, path string) {
	warned := make(map[string]bool)
	for _, p := range correlated {
		_, written := verified[p.valuesPath]
		err := ambiguous[p.suggestion.Resource]
		name := helmSuggestionResourceName(p.suggestion)
		var msg string
		switch {
		case written && err == nil:
			continue
		case written:
			msg = fmt.Sprintf(".Values.%s is in %q for another resource, but was not checked on %s: %v", p.valuesPath, path, name, err)
		case err != nil:
			msg = fmt.Sprintf("leaving .Values.%s of %s out of %q: %v", p.valuesPath, name, path, err)
		default:
			msg = fmt.Sprintf("leaving .Values.%s of %s out of %q: the chart did not render the expected fix with it", p.valuesPath, name, path)
		}
		if !warned[msg] {
			warned[msg] = true
			logger.L().Warning(msg)
		}
	}
}

func readsStdin(o cautils.HelmValueOptions) bool {
	isStdin := func(source string) bool { return strings.TrimSpace(source) == "-" }
	return slices.ContainsFunc(o.ValueFiles, isStdin) || slices.ContainsFunc(o.FileValues, func(value string) bool {
		found := false
		// Helm reports a value that does not parse when it reads it.
		_ = cautils.ParseHelmFileValuePaths(value, func(source string) error {
			found = found || isStdin(source)
			return nil
		})
		return found
	})
}

// verifyPendingTemplates checks each template that rendered a pending
// suggestion once (see verifyTemplateInputsEstablished).
func verifyPendingTemplates(pending []pendingHelmValue, overridden map[string]string) error {
	checked := make(map[string]bool)
	for _, p := range pending {
		key := suggestionTemplatePath(p.suggestion)
		if checked[key] {
			continue
		}
		if err := verifyTemplateInputsEstablished(p.suggestion, overridden); err != nil {
			return err
		}
		checked[key] = true
	}
	return nil
}

// WriteHelmValuesFile writes the correlated .Values edits from every Helm
// suggestion into path as one YAML snippet, so a user who opted in with
// --output-helm-values gets a file to review instead of copying the printed
// proposal by hand. Only correlated fixes are written: a fix path with no
// confident .Values key is still printed by formatHelmSuggestions and never
// guessed into the file. Every correlated key is re-rendered with the scan's
// Helm options plus the override and checked against its fix path before it is
// included, so a suffix-match heuristic cannot set an unrelated component.
// Dependency values are nested under the dependency key, so the parent chart
// and its dependencies share one file: it is passed to the parent release,
// which hands each dependency the values under its key. A conflict inside one
// suggestion or between suggestions refuses the whole file rather than picking
// a winner silently. A resource that matches more than one rendered resource
// (two with generateName and no name, for example) is left out with a warning,
// and the file is refused only when no other resource is left. An existing
// destination is replaced only when overwrite
// (--no-confirm) is set. Suggestions that hold only manual edits are ignored.
func WriteHelmValuesFile(suggestions []HelmFixSuggestion, path string, overwrite bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("helm values file path is empty")
	}

	// A suggestion with nothing to export must not count towards the checks
	// below, for example as a second chart.
	suggestions = ExportableHelmSuggestions(suggestions)

	// One values file cannot serve two chart roots: they are two releases.
	// The chart root and its dependencies are one release, and their keys are
	// already placed where it reads them (dependency keys under the dependency
	// name), so they can share the file.
	chartRoot := ""
	for _, s := range suggestions {
		if !validValuesScope(s.ValuesScope) {
			return fmt.Errorf("the scan report places a Helm template in dependency scope %q, which is not a charts/<name> path: refusing to write %q", s.ValuesScope, path)
		}
		// The chart is rendered several times to verify the keys, and stdin can
		// be read only once: later renders would silently miss its values.
		if readsStdin(s.HelmValueOptions) {
			return fmt.Errorf("cannot verify Helm values read from standard input (--values - or --set-file key=-): refusing to write %q; save them to a file and pass its path", path)
		}
		if s.ChartPath == "" {
			continue
		}
		if chartRoot == "" {
			chartRoot = s.ChartPath
			continue
		}
		if s.ChartPath != chartRoot {
			return fmt.Errorf("correlated Helm values span more than one chart (%q and %q): refusing to write %q, which would merge values from two releases; export each chart separately", chartRoot, s.ChartPath, path)
		}
	}
	var pending []pendingHelmValue
	byPath := make(map[string]string)
	for _, s := range suggestions {
		correlated, conflicts := correlateFixPaths(s.FixPaths, s.ValuesPaths)
		if len(conflicts) > 0 {
			return fmt.Errorf("%s: refusing to write %q, review the printed suggestions and pick one", conflicts[0], path)
		}
		for _, c := range correlated {
			valuesPath := scopeValuesPath(s.ValuesScope, c.ValuesPath)
			if prev, ok := byPath[valuesPath]; ok && prev != c.Value {
				return fmt.Errorf("conflicting correlated values for .Values.%s (%q vs %q): refusing to write %q, review the printed suggestions and pick one", valuesPath, prev, c.Value, path)
			}
			byPath[valuesPath] = c.Value
			pending = append(pending, pendingHelmValue{suggestion: s, correlated: c, valuesPath: valuesPath})
		}
	}

	// Establish that the options supplied to fix reproduce the scan's render
	// before verifying any override against it. A resource that matches more
	// than one rendered resource cannot be verified, so its keys are left out
	// and the other resources are still checked and written.
	checkedFidelity := make(map[*reporthandling.Resource]bool)
	ambiguous := make(map[*reporthandling.Resource]error)
	for _, p := range pending {
		if p.suggestion.Resource != nil && (checkedFidelity[p.suggestion.Resource] || ambiguous[p.suggestion.Resource] != nil) {
			continue
		}
		if err := verifyHelmRenderFidelity(p.suggestion); err != nil {
			if p.suggestion.Resource == nil || !errors.Is(err, errAmbiguousRenderedResource) {
				return err
			}
			ambiguous[p.suggestion.Resource] = err
			continue
		}
		if p.suggestion.Resource != nil {
			checkedFidelity[p.suggestion.Resource] = true
		}
	}
	correlated := pending
	if len(ambiguous) > 0 {
		kept := pending[:0:0]
		var firstErr error
		for _, p := range pending {
			if err := ambiguous[p.suggestion.Resource]; err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			kept = append(kept, p)
		}
		if len(kept) == 0 {
			return fmt.Errorf("no correlated Helm values to write to %q: %w", path, firstErr)
		}
		pending = kept
	}

	// Refuse when a template branch reads values not set by the override or
	// fix options: matching the baseline render cannot prove which branch the
	// scan used, so an override could verify against a different branch.
	overridden := make(map[string]string, len(pending))
	for _, p := range pending {
		overridden[p.valuesPath] = p.correlated.Value
	}
	if err := verifyPendingTemplates(pending, overridden); err != nil {
		return err
	}

	// Re-render each key alone with the Helm options plus the override, and
	// keep only the keys that produce the expected value at the fix path.
	verified := make(map[string]string)
	for _, p := range pending {
		if err := verifyCorrelatedValue(p.suggestion, p.correlated); err != nil {
			continue
		}
		verified[p.valuesPath] = p.correlated.Value
	}
	if len(verified) == 0 {
		return fmt.Errorf("no correlated Helm values to write to %q: no fix path matched a .Values key, so nothing was written", path)
	}

	// Keys can pass alone and still break each other when combined (for
	// example one value guarding another). Re-render the whole override and
	// drop any key whose target no longer renders as expected, until the
	// final set verifies as a whole.
	//
	// The combined render is of the parent chart, with every key at the path
	// the written file gives it: a dependency key nested under its dependency,
	// a root key as it is. Keying by the scope-local path would render every
	// key in the first suggestion's scope, and would merge a root key and a
	// dependency key that share a local name.
	parent := pending[0].suggestion
	parent.ValuesScope = ""
	for len(verified) > 0 {
		rendered, err := renderChartWithOverrides(parent, verified)
		if err != nil {
			return fmt.Errorf("failed to render the combined Helm values override before writing %q: %w", path, err)
		}
		failed := make(map[string]bool)
		for _, p := range pending {
			if _, included := verified[p.valuesPath]; !included {
				continue
			}
			if err := checkFixPathOnRendered(p.suggestion, rendered, p.correlated); err != nil {
				failed[p.valuesPath] = true
			}
		}
		if len(failed) == 0 {
			break
		}
		for k := range failed {
			delete(verified, k)
		}
	}
	if len(verified) == 0 {
		return fmt.Errorf("no correlated Helm values to write to %q: the keys did not verify together, so nothing was written", path)
	}

	// A key that was dropped is not in the file, so it no longer establishes
	// the branches that read it. Check the templates of the remaining keys
	// again, against those keys only.
	if len(verified) < len(overridden) {
		retained := pending[:0:0]
		for _, p := range pending {
			if _, ok := verified[p.valuesPath]; ok {
				retained = append(retained, p)
			}
		}
		if err := verifyPendingTemplates(retained, verified); err != nil {
			return err
		}
	}
	byPath = verified

	// Deterministic order: sorting by values path keeps the file stable
	// across runs regardless of suggestion order.
	keys := make([]string, 0, len(byPath))
	for k := range byPath {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make([]CorrelatedValueFix, 0, len(keys))
	for _, k := range keys {
		ordered = append(ordered, CorrelatedValueFix{ValuesPath: k, Value: byPath[k]})
	}

	content, err := GenerateProposedValuesYAML(ordered)
	if err != nil {
		return fmt.Errorf("failed to build Helm values YAML: %w", err)
	}
	if content == "" {
		return fmt.Errorf("no correlated Helm values to write to %q: nothing was written", path)
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create Helm values directory %q: %w", dir, err)
		}
	}

	// Enforce the overwrite choice at publication time, so a file that appeared
	// after the destination check is not silently replaced.
	if existing, err := os.Lstat(path); err == nil {
		if existing.IsDir() {
			return fmt.Errorf("cannot write the Helm values file: %q is a directory", path)
		}
		if !overwrite {
			return fmt.Errorf("%q already exists; pass --no-confirm to replace it", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to inspect Helm values destination %q: %w", path, err)
	}

	// Write through a temporary file and rename, so the destination itself is
	// replaced: os.WriteFile would follow a symlink planted at path after the
	// caller's check, and the values would land on the link's target instead.
	if err := writeFileReplacing(path, content+"\n"); err != nil {
		return fmt.Errorf("failed to write Helm values file %q: %w", path, err)
	}
	warnUnverifiedHelmValues(correlated, ambiguous, verified, path)
	return nil
}

// helmSuggestionResourceName names a suggestion's resource as Kind/name, or
// Kind with generateName prefix when it has no name, and adds its namespace.
func helmSuggestionResourceName(s HelmFixSuggestion) string {
	if s.Resource == nil {
		return s.TemplateFile
	}
	name := s.Resource.GetKind() + "/" + s.Resource.GetName()
	if s.Resource.GetName() == "" {
		if metadata, ok := s.Resource.GetObject()["metadata"].(map[string]interface{}); ok {
			if generateName, ok := metadata["generateName"].(string); ok && generateName != "" {
				name = fmt.Sprintf("%s with generateName %q", s.Resource.GetKind(), generateName)
			}
		}
	}
	if ns := s.Resource.GetNamespace(); ns != "" {
		name += " in namespace " + ns
	}
	return name
}

// writeFileReplacing writes data to path by writing a sibling temporary file
// and renaming it over path. The rename replaces a symlink at path rather than
// writing through it, and it cannot leave a half-written values file behind.
func writeFileReplacing(path, data string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kubescape-values-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.WriteString(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
