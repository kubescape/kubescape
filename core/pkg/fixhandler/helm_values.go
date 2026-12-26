package fixhandler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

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
	paths := make([]string, 0, len(overrides))
	for k := range overrides {
		paths = append(paths, k)
	}
	sort.Strings(paths)
	for _, p := range paths {
		scopedPath := scopeValuesPath(s.ValuesScope, p)
		setValuesPath(values, strings.Split(scopedPath, "."), parseFixValue(overrides[p]))
	}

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
	templateDefinePattern       = regexp.MustCompile(`(?s)\{\{-?\s*define\s+"([^"]+)"\s*-?\}\}(.*?)\{\{-?\s*end\s*-?\}\}`)
	templateCallPattern         = regexp.MustCompile(`\b(include|template|tpl)\b`)
	templateIndexValuesPattern  = regexp.MustCompile(`index\s+\.Values(?:\s+"[^"]+")+`)
	templateQuotedSegment       = regexp.MustCompile(`"([^"]+)"`)
	templateVariablePattern     = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
	templateCapabilitiesPattern = regexp.MustCompile(`\.Capabilities\b`)
)

// templateCheckState collects the inputs referenced by a template and the
// chart helpers it includes so conditionals in either cannot hide a value the
// scan may have set differently.
type templateCheckState struct {
	suggestion   HelmFixSuggestion
	supplied     map[string]any
	overridden   map[string]bool
	helpers      map[string]string
	visited      map[string]bool
	seenPaths    map[string]bool
	unresolved   []string
	indirect     []string
	missing      []string
	capabilities []string
}

// chartTemplateHelpers parses named template definitions from every template
// file in the chart, including dependency charts under charts/.
func chartTemplateHelpers(chartPath string) map[string]string {
	helpers := make(map[string]string)
	templatesDir := filepath.Join(chartPath, "templates")
	root, err := os.OpenRoot(templatesDir)
	if err != nil {
		return helpers
	}
	defer root.Close()
	_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, readErr := readRegularFileFromRoot(root, path, filepath.Join(templatesDir, path))
		if readErr != nil {
			return nil
		}
		for _, match := range templateDefinePattern.FindAllStringSubmatch(string(raw), -1) {
			if _, exists := helpers[match[1]]; !exists {
				helpers[match[1]] = match[2]
			}
		}
		return nil
	})
	return helpers
}

func (st *templateCheckState) scanTemplate(label, raw string) {
	for _, action := range templateActionPattern.FindAllString(raw, -1) {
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
			if !st.helperValuesEstablished(body) {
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
			if st.overridden[path] || st.seenPaths[path] || suppliedValuesHasPath(st.supplied, path) {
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
		paths = append(paths, scopeValuesPath(st.suggestion.ValuesScope, match[1]))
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
		paths = append(paths, scopeValuesPath(st.suggestion.ValuesScope, strings.Join(parts, ".")))
	}
	return paths, indirect
}

// helperValuesEstablished reports whether every .Values read in a helper body
// is a concrete path that the fix options or override establish, and whether
// the body can be inspected completely.
func (st *templateCheckState) helperValuesEstablished(body string) bool {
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
			if !st.overridden[path] && !suppliedValuesHasPath(st.supplied, path) {
				return false
			}
		}
		for _, inc := range templateIncludePattern.FindAllStringSubmatch(action, -1) {
			helperBody, ok := st.helpers[inc[1]]
			if !ok || !st.helperValuesEstablished(helperBody) {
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
// and its inputs can be inspected and established.
func verifyTemplateInputsEstablished(s HelmFixSuggestion, overridden map[string]bool) error {
	if s.TemplateFile == "" || s.ChartPath == "" {
		return nil
	}
	root, err := os.OpenRoot(s.ChartPath)
	if err != nil {
		return fmt.Errorf("failed to open Helm chart %q to establish the scan-time inputs: %w", s.ChartPath, err)
	}
	defer root.Close()
	relTemplate := filepath.FromSlash(s.TemplateFile)
	raw, err := readRegularFileFromRoot(root, relTemplate, filepath.Join(s.ChartPath, relTemplate))
	if err != nil {
		return fmt.Errorf("failed to read Helm template %q to establish the scan-time inputs: %w", s.TemplateFile, err)
	}
	supplied, err := s.HelmValueOptions.MergeValues()
	if err != nil {
		return fmt.Errorf("failed to read the Helm options supplied to fix: %w", err)
	}
	st := &templateCheckState{
		suggestion: s,
		supplied:   supplied,
		overridden: overridden,
		helpers:    chartTemplateHelpers(s.ChartPath),
		visited:    make(map[string]bool),
		seenPaths:  make(map[string]bool),
	}
	st.scanTemplate(s.TemplateFile, string(raw))
	if len(st.missing) > 0 {
		sort.Strings(st.missing)
		return fmt.Errorf("template %q includes helper %q whose conditions cannot be inspected; its scan-time inputs cannot be established from the Helm options supplied to fix", s.TemplateFile, strings.Join(st.missing, ", "))
	}
	if len(st.capabilities) > 0 {
		sort.Strings(st.capabilities)
		return fmt.Errorf("template %q branches on Kubernetes capabilities (%s); fix cannot set --kube-version or --api-versions and the scan report does not record the capabilities the scan used, so the scan-time branch cannot be established; refusing to write Helm values for this template", s.TemplateFile, strings.Join(st.capabilities, "; "))
	}
	if len(st.indirect) > 0 {
		sort.Strings(st.indirect)
		return fmt.Errorf("template %q branches on Helm values through an indirect lookup or helper call (%s); the scan-time value cannot be established from the Helm options supplied to fix; re-run fix with the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", s.TemplateFile, strings.Join(st.indirect, "; "))
	}
	if len(st.unresolved) > 0 {
		sort.Strings(st.unresolved)
		return fmt.Errorf("template %q branches on %s, whose scan-time value cannot be established from the Helm options supplied to fix; re-run fix with the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", s.TemplateFile, strings.Join(st.unresolved, ", "))
	}
	return nil
}

func suppliedValuesHasPath(values map[string]any, path string) bool {
	var current any = values
	for _, part := range strings.Split(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return false
		}
		current, ok = m[part]
		if !ok {
			return false
		}
	}
	return true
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
	var rawObj map[string]interface{}
	if reportRedactor != nil {
		rawObj, err = jsonRoundTripMap(obj)
		if err != nil {
			return err
		}
	}
	cleaned, err := asReportedResource(obj)
	if err != nil {
		return err
	}
	if err := compareReportResource(reportObj, cleaned, rawObj, rawObj != nil, "resource"); err != nil {
		return fmt.Errorf("the chart rendered with the Helm options supplied to fix does not match the scan report (%w); pass the scan's Helm values flags (--values, --set, --set-string, --set-file, --release-name, --release-namespace) so the override is verified against the same render", err)
	}
	return nil
}

// reportRedactor cleans an object in place as the scan cleaned each resource
// before writing it to the report. It lives in opaprocessor, which cannot be
// imported here without a cycle, so the scan side installs it with
// SetReportRedactor.
var reportRedactor func(map[string]interface{})

const redactedPlaceholder = "XXXXXX"

// SetReportRedactor installs the function the scan uses to clean a resource
// before reporting it (opaprocessor.RedactForReport). verifyHelmRenderFidelity
// applies it to the chart render, so the render is compared with the report as
// the scan wrote it. Without it the raw render is compared.
func SetReportRedactor(redact func(map[string]interface{})) {
	reportRedactor = redact
}

func jsonRoundTripMap(obj map[string]interface{}) (map[string]interface{}, error) {
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare the rendered resource for comparison with the scan report: %w", err)
	}
	var normalized map[string]interface{}
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return nil, fmt.Errorf("failed to prepare the rendered resource for comparison with the scan report: %w", err)
	}
	return normalized, nil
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
	return jsonRoundTripMap(obj)
}

// compareReportResource checks the fields recorded by the scan. A fully
// masked value is unknown. For partially masked commands the surrounding
// text must still match. When reportRedactor masked a rendered string
// differently from the scan binary that wrote the report (for example across
// an upgrade or rollback), reportStringMatchesRendered reconciles the
// difference using the unredacted rendered value rawVal without treating
// rendered placeholders as wildcards. Never include either side's values in
// errors.
func compareReportResource(reportVal, renderedVal, rawVal interface{}, hasRaw bool, path string) error {
	switch rv := reportVal.(type) {
	case map[string]interface{}:
		renderedMap, ok := renderedVal.(map[string]interface{})
		if !ok {
			return fmt.Errorf("%s: report has an object, rendered value is %T", path, renderedVal)
		}
		rawMap, rawIsMap := rawVal.(map[string]interface{})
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
			var rawChild interface{}
			childHasRaw := false
			if hasRaw && rawIsMap {
				rawChild, childHasRaw = rawMap[k]
			}
			if err := compareReportResource(rv[k], renderedChild, rawChild, childHasRaw, path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []interface{}:
		renderedSlice, ok := renderedVal.([]interface{})
		if !ok || len(renderedSlice) != len(rv) {
			return fmt.Errorf("%s: list length differs between report and rendered chart", path)
		}
		rawSlice, rawIsSlice := rawVal.([]interface{})
		rawAligned := hasRaw && rawIsSlice && len(rawSlice) == len(renderedSlice)
		for i := range rv {
			var rawChild interface{}
			if rawAligned {
				rawChild = rawSlice[i]
			}
			if err := compareReportResource(rv[i], renderedSlice[i], rawChild, rawAligned, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case string:
		renderedStr, isStr := renderedVal.(string)
		if isStr {
			rawStr, hasRawStr := "", false
			if hasRaw {
				rawStr, hasRawStr = rawVal.(string)
			}
			if reportStringMatchesRendered(rv, renderedStr, rawStr, hasRawStr) {
				return nil
			}
		}
		if renderedValuesEqual(reportVal, renderedVal) {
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

// reportStringMatchesRendered reports whether a string recorded in the scan
// report matches the rendered chart string.
//
// In the same-version case, renderedStr (after reportRedactor) equals
// reportStr directly. Across redaction changes:
//
//  1. Old-report / new-fix: reportStr contains "XXXXXX" placeholders where the
//     older scanner masked values that the newer fix binary keeps literally (or
//     masks more narrowly inside the same argument); every unmasked literal
//     segment of reportStr must still match renderedStr in order, and a
//     placeholder fill containing "XXXXXX" must stay within a single argument
//     (rejecting added arguments such as "XXXXXX --insecure").
//  2. New-report / stricter-fix: this binary's redactor modified rawStr to
//     produce renderedStr containing "XXXXXX". Rather than treating a
//     rendered-side placeholder as a wildcard, compare reportStr against the
//     pre-redaction rendered string rawStr: verbatim when reportStr has no
//     placeholders, or — when reportStr also contains placeholders — requiring
//     both that renderedStr's unmasked segments match reportStr and that
//     reportStr's unmasked segments match rawStr (accounting for opaprocessor's
//     `Header: XXXXXX` space normalization and quote stripping on git -c
//     config headers).
func reportStringMatchesRendered(reportStr, renderedStr, rawStr string, hasRaw bool) bool {
	if renderedStr == reportStr {
		return true
	}
	reportMasked := strings.Contains(reportStr, redactedPlaceholder)
	renderedMasked := hasRaw && renderedStr != rawStr && strings.Contains(renderedStr, redactedPlaceholder)

	if !reportMasked {
		return renderedMasked && rawStr == reportStr
	}
	if matchesRedactedTemplate(reportStr, renderedStr, true, false) {
		return true
	}
	return renderedMasked &&
		matchesRedactedTemplate(renderedStr, reportStr, true, false) &&
		matchesRedactedTemplate(reportStr, rawStr, false, true)
}

// matchesRedactedTemplate reports whether candidate matches pattern when each
// "XXXXXX" placeholder in pattern stands for a substring, while every literal
// segment around and between placeholders must match in order.
//
// When forbidCrossArgPlaceholder is true (comparing two already-redacted
// strings where pattern is not the whole-value placeholder "XXXXXX"), a
// placeholder may match an unredacted substring, "XXXXXX" itself, or a
// narrower redaction / literal marker within the same single argument (such as
// "username=team:XXXXXX" or "prefixXXXXXXsuffix"), but never a fill combining
// "XXXXXX" with whitespace or shell separators (such as "XXXXXX --verbose").
//
// When allowRedactorNormalization is true (matching a redacted report string
// against the pre-redaction raw string), literal segments immediately before a
// placeholder tolerate opaprocessor's `Header: XXXXXX` space normalization and
// shell quote removal around `git -c` header assignments.
func matchesRedactedTemplate(pattern, candidate string, forbidCrossArgPlaceholder, allowRedactorNormalization bool) bool {
	if pattern == redactedPlaceholder {
		return true
	}
	parts := strings.Split(pattern, redactedPlaceholder)
	if len(parts) < 2 {
		return pattern == candidate
	}

	var rem string
	if allowRedactorNormalization {
		matchedPrefix := false
		for _, variant := range rawSegmentVariants(parts[0]) {
			if strings.HasPrefix(candidate, variant) {
				rem = candidate[len(variant):]
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			return false
		}
	} else {
		if !strings.HasPrefix(candidate, parts[0]) {
			return false
		}
		rem = candidate[len(parts[0]):]
	}

	last := parts[len(parts)-1]
	if !strings.HasSuffix(rem, last) {
		return false
	}
	rem = rem[:len(rem)-len(last)]

	validFill := func(fill string) bool {
		if !forbidCrossArgPlaceholder {
			return true
		}
		return isSingleArgPlaceholderFill(fill)
	}

	middle := parts[1 : len(parts)-1]
	if len(middle) == 0 {
		return validFill(rem)
	}

	if !forbidCrossArgPlaceholder {
		for _, part := range middle {
			if allowRedactorNormalization {
				bestIdx, bestLen := -1, 0
				for _, variant := range rawSegmentVariants(part) {
					if idx := strings.Index(rem, variant); idx >= 0 && (bestIdx < 0 || idx < bestIdx) {
						bestIdx = idx
						bestLen = len(variant)
					}
				}
				if bestIdx < 0 {
					return false
				}
				rem = rem[bestIdx+bestLen:]
			} else {
				idx := strings.Index(rem, part)
				if idx < 0 {
					return false
				}
				rem = rem[idx+len(part):]
			}
		}
		return true
	}

	type state struct {
		partIdx int
		offset  int
	}
	failed := make(map[state]struct{})
	var dfs func(partIdx, offset int) bool
	dfs = func(partIdx, offset int) bool {
		if partIdx == len(middle) {
			return validFill(rem[offset:])
		}
		key := state{partIdx: partIdx, offset: offset}
		if _, seen := failed[key]; seen {
			return false
		}
		part := middle[partIdx]
		searchFrom := offset
		for {
			rel := strings.Index(rem[searchFrom:], part)
			if rel < 0 {
				break
			}
			pos := searchFrom + rel
			fill := rem[offset:pos]
			if validFill(fill) {
				if dfs(partIdx+1, pos+len(part)) {
					return true
				}
			} else if strings.Contains(fill, redactedPlaceholder) {
				break
			}
			if pos >= len(rem) {
				break
			}
			searchFrom = pos + 1
		}
		failed[key] = struct{}{}
		return false
	}
	return dfs(0, 0)
}

// isSingleArgPlaceholderFill reports whether fill is a compatible substitute
// for a "XXXXXX" placeholder in a partial redacted template. Unredacted fills
// and exact "XXXXXX" matches are accepted; a fill that contains "XXXXXX" plus
// surrounding text is accepted only when it remains within a single argument
// (no whitespace or shell command separators), so narrower redactions or
// literal "XXXXXX" filenames match while inserted flags/arguments are rejected.
func isSingleArgPlaceholderFill(fill string) bool {
	if fill == redactedPlaceholder || !strings.Contains(fill, redactedPlaceholder) {
		return true
	}
	for i := 0; i < len(fill); i++ {
		switch fill[i] {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '<', '>', '(', ')', '`':
			return false
		}
	}
	return true
}

func rawSegmentVariants(part string) []string {
	base := trimRedactedHeaderSpace(part)
	variants := []string{base}
	if !strings.HasSuffix(base, ":") {
		return variants
	}
	headerStart := len(base) - 1
	for headerStart > 0 && isHeaderNameByte(base[headerStart-1]) {
		headerStart--
	}
	if headerStart == len(base)-1 || headerStart == 0 || base[headerStart-1] != '=' {
		return variants
	}
	eqIdx := headerStart - 1
	variants = append(variants,
		base[:eqIdx+1]+"'"+base[eqIdx+1:],
		base[:eqIdx+1]+`"`+base[eqIdx+1:],
	)
	keyStart := gitConfigKeyStart(base[:eqIdx])
	variants = append(variants,
		base[:keyStart]+"'"+base[keyStart:],
		base[:keyStart]+`"`+base[keyStart:],
	)
	return variants
}

func gitConfigKeyStart(prefix string) int {
	if idx := strings.LastIndex(prefix, "-c "); idx >= 0 {
		i := idx + 2
		for i < len(prefix) && (prefix[i] == ' ' || prefix[i] == '\t') {
			i++
		}
		if i < len(prefix) {
			return i
		}
	}
	for i := len(prefix); i > 0; i-- {
		switch prefix[i-1] {
		case ' ', '\t', '\n', '\r', ';', '|', '&':
			return i
		}
	}
	return 0
}

func trimRedactedHeaderSpace(part string) string {
	if len(part) >= 3 && strings.HasSuffix(part, ": ") && isHeaderNameByte(part[len(part)-3]) {
		return part[:len(part)-1]
	}
	return part
}

func isHeaderNameByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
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

// WriteHelmValuesFile writes the correlated .Values edits from every Helm
// suggestion into path as one YAML snippet, so a user who opted in with
// --output-helm-values gets a file to review instead of copying the printed
// proposal by hand. Only correlated fixes are written: a fix path with no
// confident .Values key is still printed by formatHelmSuggestions and never
// guessed into the file. Every correlated key is re-rendered with the scan's
// Helm options plus the override and checked against its fix path before it is
// included, so a suffix-match heuristic cannot set an unrelated component.
// Dependency values are nested under the dependency key. A conflict inside one
// suggestion or between suggestions refuses the whole file rather than picking
// a winner silently. A resource that matches more than one rendered resource
// (two with generateName and no name, for example) is left out with a warning,
// and the file is refused only when no other resource is left. An existing
// destination is replaced only when overwrite
// (--no-confirm) is set.
func WriteHelmValuesFile(suggestions []HelmFixSuggestion, path string, overwrite bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("helm values file path is empty")
	}

	// One values file cannot serve keys from two chart roots, or keys from the
	// chart root and a dependency: the parent release reads root keys, and a
	// dependency reads its own values.yaml. Writing them together would put
	// keys where the release never reads them.
	scope, chartRoot := "", ""
	for i, s := range suggestions {
		if i == 0 {
			scope, chartRoot = s.ValuesScope, s.ChartPath
			continue
		}
		if s.ValuesScope != scope {
			return fmt.Errorf("correlated Helm values span more than one chart scope (%q and %q): refusing to write %q, which would place dependency-local keys at the parent chart root; run fix per chart/dependency and export each separately", scope, s.ValuesScope, path)
		}
		if chartRoot != "" && s.ChartPath != "" && s.ChartPath != chartRoot {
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
	overridden := make(map[string]bool, len(pending))
	for _, p := range pending {
		overridden[p.valuesPath] = true
	}
	checkedTemplate := make(map[string]bool)
	for _, p := range pending {
		key := p.suggestion.ChartPath + "\x00" + p.suggestion.TemplateFile
		if checkedTemplate[key] {
			continue
		}
		if err := verifyTemplateInputsEstablished(p.suggestion, overridden); err != nil {
			return err
		}
		checkedTemplate[key] = true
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
	for len(verified) > 0 {
		renderOverrides := make(map[string]string, len(verified))
		for _, p := range pending {
			if v, ok := verified[p.valuesPath]; ok {
				renderOverrides[p.correlated.ValuesPath] = v
			}
		}
		rendered, err := renderChartWithOverrides(pending[0].suggestion, renderOverrides)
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
