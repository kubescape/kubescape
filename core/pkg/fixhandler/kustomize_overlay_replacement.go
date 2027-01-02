package fixhandler

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

var (
	containerNameSelector = regexp.MustCompile(`^\[name=(\^?([A-Za-z0-9-]+)\$?)\]$`)
	yamlComment           = regexp.MustCompile(`#.*`)
)

// replacementTarget is a resource to fix, as replacements can select it. An
// empty kind or name is unknown. Without sources, only these two are compared.
type replacementTarget struct {
	kind, name   string
	object       map[string]interface{} // as rendered
	replacements []interface{}
	fixes        [][]yamlPathPart
	sources      *overlaySources
}

// mayChange reports whether a fix or a replacement may write the field at path.
// A replacement can then compare another value than the rendered one.
func (t *replacementTarget) mayChange(path ...yamlPathPart) bool {
	return slices.ContainsFunc(t.fixes, func(fix []yamlPathPart) bool {
		n := min(len(fix), len(path))
		return slices.Equal(fix[:n], path[:n])
	}) || replacementOverwrites(t.replacements, &replacementTarget{kind: t.kind, name: t.name}, formatYAMLPath(path))
}

// mayHaveHadName reports whether the resource has the name, or may have had it before a
// rename. Kustomize applies replicas by any of these names. Only if all sources are read and
// none of them patches the name, the earlier names are known: Kustomize then has only added
// prefixes and suffixes to them.
func (t *replacementTarget) mayHaveHadName(name string) bool {
	if t.name == "" || t.mayChange(yamlPathPart{key: "metadata"}, yamlPathPart{key: "name"}) {
		return true
	}
	if t.sources == nil {
		return strings.Contains(t.name, name)
	}
	anyOf := func(texts []string) string {
		quoted := make([]string, len(texts))
		for i, text := range texts {
			quoted[i] = regexp.QuoteMeta(text)
		}
		return "(?:" + strings.Join(quoted, "|") + ")*"
	}
	matched, err := regexp.MatchString("^"+anyOf(t.sources.prefixes)+regexp.QuoteMeta(name)+anyOf(t.sources.suffixes)+"$", t.name)
	return err != nil || matched
}

// isExcluded reports whether a replacement target surely leaves the resource out.
func (t *replacementTarget) isExcluded(target map[string]interface{}) bool {
	if t.sources == nil || t.mayChange(yamlPathPart{key: "metadata"}) || t.mayChange(yamlPathPart{key: "apiVersion"}) || t.mayChange(yamlPathPart{key: "kind"}) {
		return false
	}
	var selector types.TargetSelector
	data, _ := json.Marshal(target)
	if json.Unmarshal(data, &selector) != nil || selector.Select == nil || slices.Contains(selector.Reject, nil) {
		return false
	}
	object, objectErr := kyaml.FromMap(t.object)
	rejects, rejectsErr := types.NewTargetSelectorRegex(&selector)
	if objectErr != nil || rejectsErr != nil {
		return false
	}
	id := resid.NewResIdWithNamespace(resid.GvkFromNode(object), object.GetName(), object.GetNamespace())
	if rejects.RejectsAny([]resid.ResId{id}) {
		return true
	}
	// The result is not known for annotations that Kustomize itself changes.
	labelsMatch := func(s *types.Selector, want bool) bool {
		labels, labelsErr := object.MatchesLabelSelector(s.LabelSelector)
		annotations, annotationsErr := object.MatchesAnnotationSelector(s.AnnotationSelector)
		return labelsErr == nil && annotationsErr == nil && (labels && annotations) == want &&
			!strings.Contains(s.AnnotationSelector, "kubernetes.io") && !strings.Contains(s.AnnotationSelector, "k8s.io")
	}
	for _, reject := range selector.Reject {
		if reject.LabelSelector+reject.AnnotationSelector != "" && labelsMatch(reject, true) {
			return true
		}
	}
	selector.Select.Kind = "" // compared by patchTargetsResource
	selects, err := types.NewSelectorRegex(selector.Select)
	return err == nil && (labelsMatch(selector.Select, false) || !selects.MatchGvk(id.Gvk) ||
		id.Namespace != "" && !t.sources.movesNamespace && !selects.MatchNamespace(id.Namespace))
}

// isOtherContainer reports whether a part of a replacement field path surely
// selects another container than the one at path.
func (t *replacementTarget) isOtherContainer(part string, path []yamlPathPart) bool {
	last := len(path) - 1
	if t.sources == nil || last < 1 || !slices.Contains([]string{"containers", "initContainers", "ephemeralContainers"}, path[last-1].key) {
		return false
	}
	if index, err := strconv.Atoi(part); err == nil && index >= 0 {
		return index != path[last].index
	}
	selector := containerNameSelector.FindStringSubmatch(part)
	if selector == nil || t.mayChange(append(slices.Clone(path), yamlPathPart{key: "name"})...) {
		return false
	}
	var container interface{} = t.object
	for _, p := range path {
		if list, _ := container.([]interface{}); p.sequence && p.index < len(list) {
			container = list[p.index]
		} else {
			fields, _ := container.(map[string]interface{})
			container = fields[p.key]
		}
	}
	fields, _ := container.(map[string]interface{})
	name, _ := fields["name"].(string)
	// Kustomize matches the pattern against the name and its comment.
	inComment := !strings.HasPrefix(selector[1], "^") && strings.Contains(t.sources.comments, selector[2])
	return name != "" && !inComment && !regexp.MustCompile(selector[1]).MatchString(name)
}

// overlaySources is what the local files of an overlay show and the rendered
// resource does not.
type overlaySources struct {
	root                  *os.Root
	kind, name, namespace string // of the rendered resource
	renames               bool   // replacements can still select an old name or kind
	movesNamespace        bool   // the same for the namespace
	prefixes, suffixes    []string
	comments              string
	visited               []string
}

// readDir reads a kustomization with its bases, components and patches. It
// fails if one of them is remote, unreadable or has a field that is not known,
// but it still reads the rest, because every rename that is found counts.
func (s *overlaySources) readDir(dir string) bool {
	if slices.Contains(s.visited, dir) {
		return true
	}
	s.visited = append(s.visited, dir)
	content, ok := s.readFile(dir, filepath.Base(findKustomizationFile(dir, s.root)))
	var fields map[string]interface{}
	var meta kustomizationMeta
	if !ok || yaml.Unmarshal(content, &fields) != nil || yaml.Unmarshal(content, &meta) != nil {
		s.renames = true // it can rename the resource, or hold its old name
		return false
	}
	replacements, err := loadReplacements(meta, dir, s.root)
	ok = err == nil
	s.renames = s.renames || selectableKind(meta, s.kind, dir, s.root) == "" || selectableName(meta, s.kind, s.name, dir, s.root) == "" ||
		replacementOverwrites(replacements, &replacementTarget{}, "kind") ||
		replacementOverwrites(replacements, &replacementTarget{kind: s.kind}, "metadata.name")
	for field, value := range fields {
		entries, _ := value.([]interface{})
		switch field {
		case "namePrefix":
			s.prefixes = append(s.prefixes, meta.NamePrefix) // typed: a date is a string here
		case "nameSuffix":
			s.suffixes = append(s.suffixes, meta.NameSuffix)
		case "apiVersion", "kind", "metadata", "labels", "commonLabels", "commonAnnotations",
			"images", "replicas", "replacements", "configMapGenerator", "secretGenerator", "generatorOptions":
		case "namespace":
			s.movesNamespace = true
		case "resources", "bases", "components":
			for _, entry := range entries {
				path, _ := entry.(string)
				if strings.Contains(path, ":") || strings.Contains(path, "github.com") {
					ok = false
				} else if _, isFile := s.readFile(dir, path); !isFile && !s.readDir(filepath.Join(dir, path)) {
					ok = false
				}
			}
		case "patches", "patchesJson6902":
			for _, entry := range entries {
				patch, _ := entry.(map[string]interface{})
				s.movesNamespace = s.movesNamespace || jsonPatchCanSet(patch, "/metadata/namespace", s.namespace, dir, s.root)
				inline, _ := patch["patch"].(string)
				s.addComments(inline)
				if path, _ := patch["path"].(string); inline == "" {
					if _, isFile := s.readFile(dir, path); !isFile {
						ok, s.renames = false, true
					}
				}
			}
		default:
			ok = false
		}
	}
	return ok
}

func (s *overlaySources) readFile(dir, path string) ([]byte, bool) {
	data, err := readOverlayFile(path, dir, s.root)
	s.addComments(string(data))
	// Comments in UTF-16 are not found, and a manifest can bring old names itself.
	return data, err == nil && !bytes.Contains(data, []byte{0}) && !containsInternalConfigKey(data)
}

// containsInternalConfigKey reports whether data mentions the annotation
// domain, either literally or through YAML escapes. It reports true when an
// escaped document cannot be decoded, so callers stay conservative.
func containsInternalConfigKey(data []byte) bool {
	const domain = "internal.config.kubernetes.io"
	if bytes.Contains(data, []byte(domain)) {
		return true
	}
	if !bytes.ContainsRune(data, '\\') {
		return false
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}
		if nodeContainsString(&doc, domain, map[*yaml.Node]bool{}) {
			return true
		}
	}
}

func nodeContainsString(node *yaml.Node, needle string, seen map[*yaml.Node]bool) bool {
	if node == nil || seen[node] {
		return false
	}
	seen[node] = true
	if strings.Contains(node.Value, needle) {
		return true
	}
	if nodeContainsString(node.Alias, needle, seen) {
		return true
	}
	for _, child := range node.Content {
		if nodeContainsString(child, needle, seen) {
			return true
		}
	}
	return false
}

func (s *overlaySources) addComments(content string) {
	s.comments += strings.Join(yamlComment.FindAllString(content, -1), "\n")
}
