package fixhandler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// removableField matches the delete paths fix acts on, below the Pod spec: pod
// settings that grant access to the node, are optional, and are off when they
// are left out. Removing one of them leaves a manifest the API server accepts,
// unless fieldNeeded finds a setting that depends on it. An index has one
// spelling, so that two paths never stand for the same item.
//
// Rules also report delete paths that need a decision, and those stay manual.
// Without a hostPath volume its volumeMounts are dangling, and without a
// credential in env the application has no credential.
var removableField = regexp.MustCompile(`^(?:host(?:PID|IPC|Network)|(?:containers|initContainers|ephemeralContainers)\[` + listIndex + `\]\.` +
	`(?:ports\[` + listIndex + `\]\.hostPort|securityContext\.(?:privileged|capabilities\.add\[` + listIndex + `\])))$`)

const listIndex = `(?:0|[1-9][0-9]*)`

// podSpecPath returns the path of the Pod spec in object, ending in a dot. It is
// empty for a type that is not a built-in workload: a custom resource can use
// the same path for a field of its own, which its schema may require.
func podSpecPath(object map[string]any) string {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	group, version, grouped := strings.Cut(apiVersion, "/")
	if !grouped {
		group, version = "", apiVersion
	}
	if version == "" {
		return ""
	}
	switch group + "/" + kind {
	case "/Pod":
		return "spec."
	case "/PodTemplate":
		return "template.spec."
	case "/ReplicationController", "batch/Job",
		"apps/Deployment", "apps/StatefulSet", "apps/DaemonSet", "apps/ReplicaSet",
		"extensions/Deployment", "extensions/DaemonSet", "extensions/ReplicaSet":
		return "spec.template.spec."
	case "batch/CronJob":
		return "spec.jobTemplate.spec.template.spec."
	}
	return ""
}

const removalPrefix = "del("

var (
	errFieldChanged     = errors.New("the field to remove is not in the manifest as it was scanned; re-scan and use the new report")
	errFieldNotScanned  = errors.New("the scanned resource does not have the field to remove")
	errFieldNeeded      = errors.New("another setting of the workload needs the field: Windows HostProcess needs hostNetwork, and Bidirectional mount propagation needs privileged")
	errFieldNotEditable = errors.New("the field to remove cannot be edited in place, for example because it is part of a YAML anchor or alias")
)

// CanRemoveField reports whether fix removes the field at a rule's delete path
// from the manifest file of a resource.
func CanRemoveField(resource *reporthandling.Resource, deletePath string) bool {
	if resource == nil {
		return false
	}
	object := resource.GetObject()
	prefix := podSpecPath(object)
	field, inPodSpec := strings.CutPrefix(deletePath, prefix)
	return prefix != "" && inPodSpec && removableField.MatchString(field) && !fieldNeeded(object, deletePath)
}

// fieldNeeded reports whether another setting in object is only valid together
// with the removable field at path, so that the API server would reject the
// workload without the field.
func fieldNeeded(object any, path string) bool {
	parts, err := parseYAMLPath(path)
	if err != nil || len(parts) == 0 {
		return false
	}
	switch parts[len(parts)-1].key {
	case "hostNetwork":
		podSpec, _ := valueAtPath(object, parts[:len(parts)-1])
		return usesHostProcess(podSpec)
	case "privileged":
		// The path ends in securityContext.privileged, below the container.
		container, _ := valueAtPath(object, parts[:len(parts)-2])
		return slices.ContainsFunc(listField(container, "volumeMounts"), func(mount any) bool {
			propagation, _ := valueAtKeys(mount, "mountPropagation")
			return propagation == "Bidirectional"
		})
	}
	return false
}

// fixNeedsField reports whether a planned edit can turn on a setting that needs
// the removable field at path. The edits are made before the removals, so
// fieldNeeded does not see the setting in the manifest yet. Which container the
// edit is for is not compared: the field then stays, which is always safe.
func fixNeedsField(fix plannedFix, path string) bool {
	parts, err := parseYAMLPath(fix.Path)
	if err != nil || len(parts) == 0 {
		return false
	}
	switch parts[len(parts)-1].key {
	case "hostProcess":
		return strings.HasSuffix(path, ".hostNetwork") && !strings.EqualFold(strings.TrimSpace(fix.Value), "false")
	case "mountPropagation":
		return strings.HasSuffix(path, ".privileged") && strings.Contains(fix.Value, "Bidirectional")
	}
	return false
}

// usesHostProcess reports whether the Pod or one of its containers asks for a
// Windows HostProcess container.
func usesHostProcess(podSpec any) bool {
	asksForIt := func(holder any) bool {
		value, _ := valueAtKeys(holder, "securityContext", "windowsOptions", "hostProcess")
		return sameValue(true, value)
	}
	return asksForIt(podSpec) || slices.ContainsFunc([]string{"containers", "initContainers", "ephemeralContainers"}, func(list string) bool {
		return slices.ContainsFunc(listField(podSpec, list), asksForIt)
	})
}

func listField(value any, key string) []any {
	field, _ := valueAtKeys(value, key)
	list, _ := field.([]any)
	return list
}

func valueAtKeys(value any, keys ...string) (any, bool) {
	path := make([]yamlPathPart, len(keys))
	for i, key := range keys {
		path[i].key = key
	}
	return valueAtPath(value, path)
}

// removalExpression builds the expression that removes the field at deletePath
// from the document of a resource. It returns an empty string for a path fix does not act on,
// so nothing else in a report can become part of an expression.
func removalExpression(resource *reporthandling.Resource, deletePath string, documentIndex int) string {
	if !CanRemoveField(resource, deletePath) {
		return ""
	}
	return fmt.Sprintf("%sselect(di==%d).%s)", removalPrefix, documentIndex, deletePath)
}

func isRemoval(expression string) bool {
	return strings.HasPrefix(expression, removalPrefix)
}

// removalPath returns the path a removal expression removes.
func removalPath(expression string) string {
	path := strings.TrimSuffix(strings.TrimPrefix(expression, removalPrefix), ")")
	return path[len(documentSelector.FindString(path)):]
}

// orderExpressions puts the removals after every other edit, the last list item
// first and each of them once. Removing an item moves the ones after it, so in
// any other order, or run twice, a removal would take the wrong item.
func orderExpressions(expressions []string) []string {
	ordered := make([]string, 0, len(expressions))
	var removals []string
	for _, expression := range expressions {
		if isRemoval(expression) {
			removals = append(removals, expression)
		} else {
			ordered = append(ordered, expression)
		}
	}
	sort.Strings(removals)
	removals = slices.Compact(removals)
	sort.SliceStable(removals, func(i, j int) bool {
		return compareFixPaths(removalPath(removals[j]), removalPath(removals[i]))
	})
	return append(ordered, removals...)
}

// removalOutcome is what planning did with the delete paths of one control.
type removalOutcome struct {
	planned bool
	// skipped is why a field fix can remove in general was left in place.
	skipped error
}

// reason returns the reason to report for a control that is still unfixed.
func (o removalOutcome) reason(reason string) string {
	if o.skipped != nil {
		reason = strings.Replace(reason, noAutoFixReason, "skipped: "+o.skipped.Error(), 1)
	}
	if o.planned && !strings.HasPrefix(reason, partialReasonPrefix) {
		reason = partialReasonPrefix + reason
	}
	return reason
}

// planRemovals adds an edit to rfi for each removable field the controls' failed
// rules ask to delete, and returns the outcome per control.
//
// Only a manifest file is edited this way. A cluster resource is printed to be
// applied, and kubectl apply keeps a live field that the manifest leaves out
// unless it was in the last applied configuration. A Kustomize overlay is fixed
// with a patch, and removing a field its base does not have fails the build.
//
// Each removal is tried on the manifest first. One that cannot be made is left
// out, so that it does not cost the file its other fixes.
func (h *FixHandler) planRemovals(ctx context.Context, rfi *ResourceFixInfo, resourceID string, controls []*resourcesresults.ResourceAssociatedControl, manifests map[string]*removalManifest) map[*resourcesresults.ResourceAssociatedControl]removalOutcome {
	if rfi.inMemory || rfi.isKustomizeOverlay {
		return nil
	}
	written := plannedPathsFromExpressions(rfi.YamlExpressions)
	outcomes := make(map[*resourcesresults.ResourceAssociatedControl]removalOutcome)
	for _, ac := range controls {
		var outcome removalOutcome
		for _, rule := range h.failingRules(ac).ResourceAssociatedRules {
			if !rule.GetStatus(nil).IsFailed() {
				continue
			}
			for _, p := range rule.Paths {
				expression := removalExpression(rfi.Resource, p.DeletePath, rfi.DocumentIndex)
				// A path can belong to a related object instead.
				if expression == "" || (p.ResourceID != "" && p.ResourceID != resourceID) {
					continue
				}
				if slices.ContainsFunc(written, func(fix plannedFix) bool {
					return yamlPathCovers(comparableFixPath(fix.Path), comparableFixPath(p.DeletePath))
				}) {
					continue
				}
				if slices.ContainsFunc(written, func(fix plannedFix) bool { return fixNeedsField(fix, p.DeletePath) }) {
					outcome.skipped = errFieldNeeded
					continue
				}
				if _, planned := rfi.YamlExpressions[expression]; !planned {
					if err := h.tryRemoval(ctx, rfi, p.DeletePath, expression, manifests); err != nil {
						logger.L().Ctx(ctx).Debug("not removing a field",
							helpers.String("path", p.DeletePath), helpers.String("file", sanitizeForLog(rfi.FilePath)), helpers.Error(err))
						switch {
						case errors.Is(err, errFieldNotScanned):
						case errors.Is(err, errFieldChanged):
							outcome.skipped = errFieldChanged
						case errors.Is(err, errFieldNeeded):
							outcome.skipped = errFieldNeeded
						default:
							outcome.skipped = errFieldNotEditable
						}
						continue
					}
					rfi.YamlExpressions[expression] = armotypes.FixPath{Path: p.DeletePath}
				}
				outcome.planned = true
			}
		}
		outcomes[ac] = outcome
	}
	return outcomes
}

// tryRemoval checks that the manifest still has the field that was scanned and
// that it can be removed.
func (h *FixHandler) tryRemoval(ctx context.Context, rfi *ResourceFixInfo, path, expression string, manifests map[string]*removalManifest) error {
	parts, err := parseYAMLPath(path)
	if err != nil {
		return err
	}
	if _, found := valueAtPath(rfi.Resource.GetObject(), parts); !found {
		return errFieldNotScanned
	}
	manifest := h.currentManifest(rfi.FilePath, manifests)
	if manifest.err != nil {
		return manifest.err
	}
	document, err := manifest.document(rfi.DocumentIndex)
	if err != nil {
		return err
	}
	if !sameField(rfi.Resource.GetObject(), document, parts) {
		return errFieldChanged
	}
	if fieldNeeded(document, path) {
		return errFieldNeeded
	}
	if manifest.yaml == nil {
		return nil
	}
	_, err = manifest.yaml.Apply(ctx, expression)
	return err
}

// removalManifest is a manifest file read once for all of its resources.
type removalManifest struct {
	err  error
	yaml *PreparedYAML
	// json is set instead of yaml for a JSON file the YAML editor cannot read.
	// Fixes re-encode such a file, which has no limits on what can be removed.
	json any
}

// currentManifest returns the manifest file at path as it is now, and reads it
// once for all callers that share manifests.
func (h *FixHandler) currentManifest(path string, manifests map[string]*removalManifest) *removalManifest {
	manifest, read := manifests[path]
	if !read {
		manifest = h.readRemovalManifest(path)
		manifests[path] = manifest
	}
	return manifest
}

func (h *FixHandler) readRemovalManifest(path string) *removalManifest {
	content, err := h.GetFileString(path)
	if err != nil {
		return &removalManifest{err: err}
	}
	text, err := textencoding.DecodeUTF16([]byte(content))
	if err != nil {
		return &removalManifest{err: err}
	}
	source := string(text)
	if isJSONSource(path) {
		_, source = cutUTF8BOM(source)
	}
	prepared := PrepareYAML(source)
	if prepared.docsErr != nil && isJSONSource(path) {
		manifest := &removalManifest{}
		manifest.err = json.Unmarshal([]byte(source), &manifest.json)
		return manifest
	}
	return &removalManifest{yaml: prepared, err: prepared.docsErr}
}

// document decodes the resource at a scan's document index.
func (m *removalManifest) document(index int) (any, error) {
	if m.yaml == nil {
		if index != 0 {
			return nil, errFieldChanged
		}
		return m.json, nil
	}
	targets, err := yamlWorkloadDocuments(m.yaml.docs)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(targets) {
		return nil, errFieldChanged
	}
	if targets[index].unsupportedErr != "" {
		return nil, errors.New(targets[index].unsupportedErr)
	}
	return targets[index].object, nil
}

// verifyRemovals checks the removals planned for a resource against the document
// they are about to be applied to, which can have changed since they were planned.
func verifyRemovals(fix ResourceFixInfo, document any) error {
	for expression := range fix.YamlExpressions {
		if !isRemoval(expression) {
			continue
		}
		path := removalPath(expression)
		parts, err := parseYAMLPath(path)
		if err != nil {
			return err
		}
		if !sameField(fix.Resource.GetObject(), document, parts) {
			return fmt.Errorf("%s: %w", path, errFieldChanged)
		}
		if fieldNeeded(document, path) {
			return fmt.Errorf("%s: %w", path, errFieldNeeded)
		}
	}
	return nil
}

// sameField reports whether path leads to the same field with the same value in
// the scanned resource and in the manifest. An index only says where an item
// was, so each item on the way has to be the scanned one too.
func sameField(scanned, current any, path []yamlPathPart) bool {
	for i, part := range path {
		scannedValue, inScanned := valueAtPath(scanned, path[i:i+1])
		currentValue, inCurrent := valueAtPath(current, path[i:i+1])
		if !inScanned || !inCurrent {
			return false
		}
		if part.sequence && !sameItem(scannedValue, currentValue, current.([]any)) {
			return false
		}
		scanned, current = scannedValue, currentValue
	}
	return sameValue(scanned, current)
}

// sameItem compares an item of a list with the scanned one. The name of a
// container identifies it, so its other fields may have changed. Everything
// else, such as a port, whose name is optional, has to be equal.
func sameItem(scanned, current any, list []any) bool {
	name := containerName(scanned)
	if name == "" {
		return sameValue(scanned, current)
	}
	named := 0
	for _, item := range list {
		if containerName(item) == name {
			named++
		}
	}
	return containerName(current) == name && (named == 1 || sameValue(scanned, current))
}

// containerName returns the name of item if it is a container, and an empty
// string for any other item.
func containerName(item any) string {
	fields, _ := item.(map[string]any)
	if _, isPort := fields["containerPort"]; isPort {
		return ""
	}
	name, _ := fields["name"].(string)
	return name
}

// sameValue compares a value of the report, which was decoded from JSON, with
// one from the manifest.
func sameValue(scanned, current any) bool {
	if on, ok := scanned.(bool); ok {
		// The scan reads YAML 1.1 booleans, and the editor keeps them as text.
		if text, ok := current.(string); ok {
			switch strings.ToLower(text) {
			case "y", "yes", "on":
				return on
			case "n", "no", "off":
				return !on
			}
		}
	}
	return fmt.Sprint(scanned) == fmt.Sprint(current)
}

func valueAtPath(value any, path []yamlPathPart) (any, bool) {
	for _, part := range path {
		if part.sequence {
			items, ok := value.([]any)
			if !ok || part.wildcard || part.index >= len(items) {
				return nil, false
			}
			value = items[part.index]
			continue
		}
		fields, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if value, ok = fields[part.key]; !ok {
			return nil, false
		}
	}
	return value, true
}
