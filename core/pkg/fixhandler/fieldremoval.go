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
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// removableField matches the delete paths fix acts on: pod settings that grant
// access to the node, are optional, and are off when they are left out. Removing
// one of them always leaves a manifest the API server accepts.
//
// Rules also report delete paths that need a decision, and those stay manual.
// Without a hostPath volume its volumeMounts are dangling, and without a
// credential in env the application has no credential.
var removableField = regexp.MustCompile(`^(?:spec|template\.spec|spec\.template\.spec|spec\.jobTemplate\.spec\.template\.spec)\.` +
	`(?:host(?:PID|IPC|Network)|(?:containers|initContainers|ephemeralContainers)\[\d+\]\.` +
	`(?:ports\[\d+\]\.hostPort|securityContext\.(?:privileged|capabilities\.add\[\d+\])))$`)

const removalPrefix = "del("

var (
	errFieldChanged     = errors.New("the field to remove is not in the manifest as it was scanned; re-scan and use the new report")
	errFieldNotScanned  = errors.New("the scanned resource does not have the field to remove")
	errFieldNotEditable = errors.New("the field to remove cannot be edited in place, for example because it is part of a YAML anchor or alias")
)

// CanRemoveField reports whether fix removes the field at a rule's delete path
// from a manifest file.
func CanRemoveField(deletePath string) bool {
	return removableField.MatchString(deletePath)
}

// removalExpression builds the expression that removes the field at deletePath
// from a document. It returns an empty string for a path fix does not act on,
// so nothing else in a report can become part of an expression.
func removalExpression(deletePath string, documentIndex int) string {
	if !CanRemoveField(deletePath) {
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
				expression := removalExpression(p.DeletePath, rfi.DocumentIndex)
				// A path can belong to a related object instead.
				if expression == "" || (p.ResourceID != "" && p.ResourceID != resourceID) {
					continue
				}
				if slices.ContainsFunc(written, func(fix plannedFix) bool { return yamlPathCovers(fix.Path, p.DeletePath) }) {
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
	scanned, found := valueAtPath(rfi.Resource.GetObject(), parts)
	if !found {
		return errFieldNotScanned
	}
	manifest, read := manifests[rfi.FilePath]
	if !read {
		manifest = h.readRemovalManifest(rfi.FilePath)
		manifests[rfi.FilePath] = manifest
	}
	if manifest.err != nil {
		return manifest.err
	}
	document, err := manifest.document(rfi.DocumentIndex)
	if err != nil {
		return err
	}
	value, found := valueAtPath(document, parts)
	if !found {
		return errFieldChanged
	}
	// An index names whatever is there now. Compare the value for the fields
	// where that decides what is lost.
	if strings.HasSuffix(path, "]") || strings.HasSuffix(path, ".hostPort") {
		if fmt.Sprint(scanned) != fmt.Sprint(value) {
			return errFieldChanged
		}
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
	var document any
	err = m.yaml.docs[targets[index].sourceIndex].Decode(&document)
	return document, err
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
