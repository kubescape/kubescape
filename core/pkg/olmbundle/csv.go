// Package olmbundle reads the objects that a ClusterServiceVersion installs.
//
// The Operator Lifecycle Manager (OLM) installs an operator from a bundle. Its
// ClusterServiceVersion has the Deployments of the operator and the permissions
// of its service accounts in the install strategy, not as manifests of their
// own. OLM creates a Deployment, and a role with a binding, from each entry.
package olmbundle

import (
	"errors"
	"fmt"
	"strings"
)

// Kind is the kind of a ClusterServiceVersion.
const Kind = "ClusterServiceVersion"

// placeholderNamespace is what bundles write as the namespace, by convention.
// The operator is installed in the namespace of its subscription, which a bundle
// doesn't know. The objects still need one: the controls for permissions don't
// recognize a service account without a namespace, and would pass.
const placeholderNamespace = "placeholder"

// The lists of the install strategy that objects are created from, in the order
// in which Objects reads them.
const (
	deployments = iota
	permissions
	clusterPermissions
)

var sections = []string{
	deployments:        "deployments",
	permissions:        "permissions",
	clusterPermissions: "clusterPermissions",
}

// strategyPath leads to the install strategy, which holds the lists.
var strategyPath = []string{"spec", "install", "spec"}

const rbacGroup = "rbac.authorization.k8s.io"

// Is reports whether obj is a ClusterServiceVersion.
func Is(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return kind == Kind && strings.HasPrefix(apiVersion, "operators.coreos.com/")
}

// Object is an object that OLM creates.
type Object struct {
	Object map[string]any
	// Position is where its entry is: the number of the list, which
	// SectionPath resolves, and the index in it. A role and its binding come
	// from the same entry.
	Position [2]int
}

// SectionPath returns the keys that lead from a ClusterServiceVersion to the
// list with this number, or nil if there is none.
func SectionPath(section int) []string {
	if section < 0 || section >= len(sections) {
		return nil
	}
	return append(append([]string{}, strategyPath...), sections[section])
}

// Objects returns the objects that OLM creates for the operator. An entry that
// can't be read is left out and reported, and the others are still returned.
// The objects share nothing with csv.
//
// OLM adds a hash to the name of a role. Here it is the name of the operator
// and of the service account, with a number if there are several for one.
func Objects(csv map[string]any) ([]Object, error) {
	return objectsOf(csv, sections)
}

// Deployments returns the Deployments among Objects, and reports only them.
func Deployments(csv map[string]any) ([]Object, error) {
	return objectsOf(csv, sections[:deployments+1])
}

func objectsOf(csv map[string]any, sections []string) ([]Object, error) {
	strategy := csv
	for i, key := range strategyPath {
		value := strategy[key]
		if value == nil {
			return nil, nil // an operator can have no install strategy
		}
		var ok bool
		if strategy, ok = value.(map[string]any); !ok {
			return nil, fmt.Errorf("%s: %s must be a mapping", Kind, strings.Join(strategyPath[:i+1], "."))
		}
	}
	metadata, _ := csv["metadata"].(map[string]any)
	b := builder{names: map[string]int{}}
	b.operator, _ = metadata["name"].(string)
	namespace, _ := metadata["namespace"].(string)
	if b.namespace = strings.TrimSpace(namespace); b.namespace == "" {
		b.namespace = placeholderNamespace
	}

	var objects []Object
	var errs []error
	for section := range sections {
		value := strategy[sections[section]]
		if value == nil {
			continue
		}
		path := strings.Join(SectionPath(section), ".")
		entries, ok := value.([]any)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: %s must be an array", Kind, path))
			continue
		}
		for i, item := range entries {
			created, err := b.entry(section, item)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %s[%d]: %w", Kind, path, i, err))
				continue
			}
			for _, object := range created {
				objects = append(objects, Object{Object: object, Position: [2]int{section, i}})
			}
		}
	}
	return objects, errors.Join(errs...)
}

// builder creates the objects of one operator.
type builder struct {
	operator, namespace string
	names               map[string]int // how often a role name was used
}

func (b *builder) entry(section int, item any) ([]map[string]any, error) {
	entry, ok := item.(map[string]any)
	if !ok {
		return nil, errors.New("not a mapping")
	}
	if section == deployments {
		deployment, err := b.deployment(entry)
		return []map[string]any{deployment}, err
	}
	return b.roleAndBinding(entry, section == clusterPermissions)
}

func (b *builder) deployment(entry map[string]any) (map[string]any, error) {
	name, _ := entry["name"].(string)
	if name == "" {
		return nil, errors.New("name is required")
	}
	spec, ok := entry["spec"].(map[string]any)
	if !ok {
		return nil, errors.New("spec must be a mapping")
	}
	metadata := b.metadata(name, true)
	switch labels := entry["label"].(type) {
	case nil:
	case map[string]any:
		metadata["labels"] = copyValue(labels)
	default:
		return nil, errors.New("label must be a mapping")
	}
	return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": metadata, "spec": copyValue(spec)}, nil
}

func (b *builder) roleAndBinding(entry map[string]any, cluster bool) ([]map[string]any, error) {
	account, _ := entry["serviceAccountName"].(string)
	if account == "" {
		return nil, errors.New("serviceAccountName is required")
	}
	rules, ok := entry["rules"].([]any)
	if !ok && entry["rules"] != nil {
		return nil, errors.New("rules must be an array")
	}
	kind := "Role"
	if cluster {
		kind = "ClusterRole"
	}
	name := b.roleName(kind, account)
	copied := []any{}
	if len(rules) > 0 {
		copied = copyValue(rules).([]any)
	}
	return []map[string]any{
		{
			"apiVersion": rbacGroup + "/v1", "kind": kind,
			"metadata": b.metadata(name, !cluster),
			"rules":    copied,
		},
		{
			"apiVersion": rbacGroup + "/v1", "kind": kind + "Binding",
			"metadata": b.metadata(name, !cluster),
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": account, "namespace": b.namespace}},
			"roleRef":  map[string]any{"apiGroup": rbacGroup, "kind": kind, "name": name},
		},
	}, nil
}

// roleName returns a name that no other role of this kind in the operator has.
func (b *builder) roleName(kind, account string) string {
	name := account
	if b.operator != "" {
		name = b.operator + "-" + account
	}
	for {
		b.names[kind+"/"+name]++
		used := b.names[kind+"/"+name]
		if used == 1 {
			return name
		}
		name = fmt.Sprintf("%s-%d", name, used)
	}
}

func (b *builder) metadata(name string, namespaced bool) map[string]any {
	metadata := map[string]any{"name": name}
	if namespaced {
		metadata["namespace"] = b.namespace
	}
	return metadata
}

// Fields translates paths of fields in a ClusterServiceVersion to paths in the
// objects that Objects returns for it. Fields that aren't part of one are left
// out. A field that holds whole entries stands for all that is taken from them.
func Fields(fields [][]any) [][]any {
	var translated [][]any
	for _, field := range fields {
		for section := range sections {
			if holdsEntry(field, SectionPath(section)) {
				translated = append(translated, entryFields(section)...)
			} else if rest, ok := below(field, SectionPath(section)); ok {
				if path := objectPath(section, rest); path != nil {
					translated = append(translated, path)
				}
			}
		}
	}
	return translated
}

// SourcePath translates the path of a field in an object, such as
// "metadata.labels.app", to its path in the entry that the object is from.
func SourcePath(section int, path string) string {
	renamed := [][2]string{{"metadata.name", "serviceAccountName"}, {"subjects[0].name", "serviceAccountName"}}
	if section == deployments {
		renamed = [][2]string{{"metadata.name", "name"}, {"metadata.labels", "label"}}
	}
	for _, names := range renamed {
		if rest, ok := strings.CutPrefix(path, names[0]); ok && (rest == "" || rest[0] == '.' || rest[0] == '[') {
			return names[1] + rest
		}
	}
	return path
}

// holdsEntry reports whether field is an entry of the list at path, the list, or
// something that the list is in.
func holdsEntry(field []any, path []string) bool {
	if len(field) == 0 || len(field) > len(path)+1 {
		return false
	}
	for i, key := range path[:min(len(field), len(path))] {
		if field[i] != key {
			return false
		}
	}
	return true
}

// entryFields returns the fields of the objects that hold values of an entry.
func entryFields(section int) [][]any {
	if section == deployments {
		return [][]any{{"metadata", "name"}, {"metadata", "labels"}, {"spec"}}
	}
	return [][]any{{"rules"}, {"subjects", 0, "name"}}
}

// below returns the part of field that is inside an entry of the list at path.
func below(field []any, path []string) ([]any, bool) {
	// The index of the entry, and at least one key in it.
	if len(field) < len(path)+2 {
		return nil, false
	}
	for i, key := range path {
		if field[i] != key {
			return nil, false
		}
	}
	return field[len(path)+1:], true
}

func objectPath(section int, entryPath []any) []any {
	rest := entryPath[1:]
	switch key := entryPath[0]; {
	case section == deployments && key == "spec", section != deployments && key == "rules":
		return append([]any{key}, rest...)
	case section == deployments && key == "name":
		return []any{"metadata", "name"}
	case section == deployments && key == "label":
		return append([]any{"metadata", "labels"}, rest...)
	case section != deployments && key == "serviceAccountName":
		return []any{"subjects", 0, "name"}
	}
	return nil
}

// copyValue returns a deep copy of a decoded YAML or JSON value.
func copyValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		copied := make(map[string]any, len(v))
		for key, item := range v {
			copied[key] = copyValue(item)
		}
		return copied
	case []any:
		copied := make([]any, len(v))
		for i, item := range v {
			copied[i] = copyValue(item)
		}
		return copied
	}
	return value
}
