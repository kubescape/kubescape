package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/core"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/kubescape/v4/core/pkg/remediationverify"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/maruel/natural"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
)

const (
	defaultControlsListLimit = 100
	maxControlsListLimit     = 500
)

type controlsListResponse struct {
	Total      int                       `json:"total"`
	Returned   int                       `json:"returned"`
	Truncated  bool                      `json:"truncated"`
	NextOffset *int                      `json:"next_offset,omitempty"`
	Controls   []metav1.ControlListEntry `json:"controls"`
}

func (ksServer *KubescapeMcpserver) ListFrameworks(ctx context.Context, search string) ([]byte, error) {
	pg, err := ksServer.readyPolicyGetter(ctx)
	if err != nil {
		return nil, err
	}
	names, err := pg.ListFrameworks()
	if err != nil {
		names = getter.NativeFrameworks
	}
	sorted := make([]string, len(names))
	copy(sorted, names)
	sort.Slice(sorted, func(i, j int) bool {
		return natural.Less(sorted[i], sorted[j])
	})
	if term := strings.ToLower(strings.TrimSpace(search)); term != "" {
		filtered := make([]string, 0, len(sorted))
		for _, name := range sorted {
			if strings.Contains(strings.ToLower(name), term) {
				filtered = append(filtered, name)
			}
		}
		sorted = filtered
	}
	return json.Marshal(sorted)
}

// controlInputs serves control inputs that have already been read.
type controlInputs map[string][]string

func (c controlInputs) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	return c, nil
}

// clusterControlInputs reads the control inputs from the ControlInput resource
// of the cluster. It returns nil when there is no such resource; the inputs
// then come from the policy source.
//
// Listing the inputs and scanning the live cluster both use it, so that they
// read the same source.
func clusterControlInputs(ctx context.Context, client *k8sinterface.KubernetesApi) (controlInputs, error) {
	if client.DynamicClient == nil {
		return nil, nil
	}
	resource, err := getter.NewCRDControlInputsWithClient(client.DynamicClient)
	if err != nil {
		return nil, err
	}
	inputs, err := resource.GetControlsInputs(ctx, "")
	// Without the permission, the API server answers "forbidden" even when the
	// cluster does not have the CRD.
	if isMissingCRDErr(err) || (apierrors.IsForbidden(err) && !mayHaveControlInputCRD(ctx, client)) {
		return nil, nil
	}
	return inputs, err
}

// mayHaveControlInputCRD returns false only when the discovery API shows that
// the cluster does not have the ControlInput CRD.
func mayHaveControlInputCRD(ctx context.Context, client *k8sinterface.KubernetesApi) bool {
	if client.DiscoveryClient == nil {
		return true
	}
	served, err := discovery.ToDiscoveryInterfaceWithContext(client.DiscoveryClient).
		ServerResourcesForGroupVersionWithContext(ctx, "kubescape.io/v1")
	if err != nil {
		return !apierrors.IsNotFound(err)
	}
	return slices.ContainsFunc(served.APIResources, func(resource k8smetav1.APIResource) bool {
		return resource.Name == "controlinputs"
	})
}

// controlsConfigEntry adds to a listed parameter whether its source sets it. A
// parameter that is not set and one that is set to an empty list both have no
// values, but a rule can treat them differently.
type controlsConfigEntry struct {
	metav1.ControlConfigEntry
	SetBySource bool `json:"set_by_source"`
}

// ListControlsConfig lists configurable control parameters, their resolved
// values, descriptions, and the security controls that consume them. The values
// come from the source that scans of the live cluster use.
// A source that sets no input at all is listed with the bundled defaults,
// because a scan that reads this source falls back to them.
// Optional controlID filters to entries affecting a specific control;
// optional search filters across name, title, description, or control IDs.
func (ksServer *KubescapeMcpserver) ListControlsConfig(ctx context.Context, search, controlID string) ([]byte, error) {
	pg, err := ksServer.readyPolicyGetter(ctx)
	if err != nil {
		return nil, err
	}

	var values map[string][]string
	if client, err := ksServer.getDynamicK8sClient(); err == nil {
		values, err = clusterControlInputs(ctx, client)
		if err != nil {
			return nil, err
		}
	}
	if values == nil {
		if cig, ok := pg.(getter.IControlsInputsGetter); ok {
			v, err := cig.GetControlsInputs(ctx, "")
			if err != nil {
				return nil, err
			}
			values = v
		}
	}
	source := values
	if len(values) == 0 {
		// A scan that reads this source treats it as unavailable when it has no
		// input at all, and evaluates the controls with the bundled defaults (see
		// PolicyHandler.getControlInputs), so those are the values to list.
		defaults, err := getter.DefaultControlInputs()
		if err != nil {
			return nil, fmt.Errorf("failed to load bundled default control inputs: %w", err)
		}
		values = defaults
	}

	values, _, err = getter.ApplyCosignPolicy(values)
	if err != nil {
		return nil, err
	}

	frameworks, err := pg.GetFrameworks()
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(controlID) != "" {
		resolvedID, err := resolveControlsConfigID(controlID, frameworks)
		if err != nil {
			return nil, err
		}
		controlID = resolvedID
	}

	entries := core.BuildControlsConfigEntries(values, frameworks)
	if controlID != "" {
		entries = filterControlsConfigByControlID(entries, controlID)
	}
	if search != "" {
		entries = filterControlsConfigBySearch(entries, search)
	}

	cosignPolicy := getter.CosignPolicyInputs()
	listed := make([]controlsConfigEntry, 0, len(entries))
	for _, entry := range entries {
		// As in a scan, a parameter set to null is not set.
		set := source[entry.Name] != nil
		if slices.Contains(cosignPolicy, entry.Name) {
			set = values[entry.Name] != nil // the operator's file is the source of this one
		}
		listed = append(listed, controlsConfigEntry{ControlConfigEntry: entry, SetBySource: set})
	}
	return json.Marshal(listed)
}

func isMissingCRDErr(err error) bool {
	if err == nil {
		return false
	}
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return true
	}
	var noResMatch *meta.NoResourceMatchError
	if errors.As(err, &noResMatch) {
		return true
	}
	var noKindMatch *meta.NoKindMatchError
	return errors.As(err, &noKindMatch)
}

type ambiguousControlAliasError struct {
	input   string
	matches []string
}

func (e *ambiguousControlAliasError) Error() string {
	return fmt.Sprintf("control ID %q is ambiguous across catalog controls %s", e.input, strings.Join(e.matches, ", "))
}

// resolveControlsConfigID resolves controlID against the loaded frameworks,
// preserving exact catalog padding when an exact match exists and otherwise
// resolving a unique numeric padding alias (for example "C-1" -> "C-0001").
// Case variants of the same padded ID across frameworks (such as "C-0016" and
// "c-0016") identify the same control and are deduplicated, while ambiguous
// aliases across distinct padded controls (such as "C-013" and "C-0013") are
// rejected explicitly.
func resolveControlsConfigID(controlID string, frameworks []reporthandling.Framework) (string, error) {
	trimmed := strings.TrimSpace(controlID)
	if trimmed == "" {
		return "", nil
	}
	exactKey := remediationverify.NormalizeControlID(trimmed)
	canonKey := fixhandler.NormalizeControlID(trimmed)

	// Key alias candidates by their case-insensitive, padding-preserving
	// identity so repeated mixed-case spellings across frameworks collapse to
	// one control while distinct paddings remain ambiguous.
	aliasByExact := make(map[string]string)
	for i := range frameworks {
		for j := range frameworks[i].Controls {
			id := strings.TrimSpace(frameworks[i].Controls[j].ControlID)
			if id == "" {
				continue
			}
			idExact := remediationverify.NormalizeControlID(id)
			if idExact == exactKey {
				return id, nil
			}
			if fixhandler.NormalizeControlID(id) == canonKey {
				if prev, exists := aliasByExact[idExact]; !exists || id < prev {
					aliasByExact[idExact] = id
				}
			}
		}
	}

	if len(aliasByExact) == 1 {
		for _, id := range aliasByExact {
			return id, nil
		}
	}
	if len(aliasByExact) > 1 {
		matches := make([]string, 0, len(aliasByExact))
		for _, id := range aliasByExact {
			matches = append(matches, id)
		}
		sort.Strings(matches)
		return "", &ambiguousControlAliasError{input: trimmed, matches: matches}
	}
	return trimmed, nil
}

func filterControlsConfigByControlID(entries []metav1.ControlConfigEntry, controlID string) []metav1.ControlConfigEntry {
	normID := strings.TrimSpace(controlID)
	if normID == "" {
		return entries
	}
	filtered := make([]metav1.ControlConfigEntry, 0, len(entries))
	for _, entry := range entries {
		for _, cid := range entry.Controls {
			if strings.EqualFold(cid, normID) {
				filtered = append(filtered, entry)
				break
			}
		}
	}
	return filtered
}

func filterControlsConfigBySearch(entries []metav1.ControlConfigEntry, search string) []metav1.ControlConfigEntry {
	term := strings.ToLower(strings.TrimSpace(search))
	if term == "" {
		return entries
	}
	filtered := make([]metav1.ControlConfigEntry, 0, len(entries))
	for _, entry := range entries {
		if strings.Contains(strings.ToLower(entry.Name), term) ||
			strings.Contains(strings.ToLower(entry.Title), term) ||
			strings.Contains(strings.ToLower(entry.Description), term) {
			filtered = append(filtered, entry)
			continue
		}
		matchedControl := false
		for _, cid := range entry.Controls {
			if strings.Contains(strings.ToLower(cid), term) {
				matchedControl = true
				break
			}
		}
		if matchedControl {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

// ListControls lists a page of available controls, naturally sorted by ID. When
// framework is set, only the controls that belong to it are returned; an
// unknown framework is an *unknownFrameworkError. When search is set, only
// controls matching the query in ID, name, or framework tags are returned.
func (ksServer *KubescapeMcpserver) ListControls(ctx context.Context, framework, search string, limit, offset int) ([]byte, error) {
	if limit < 1 || limit > maxControlsListLimit {
		return nil, fmt.Errorf("limit must be between 1 and %d", maxControlsListLimit)
	}
	if offset < 0 {
		return nil, fmt.Errorf("offset must not be negative")
	}
	pg, err := ksServer.readyPolicyGetter(ctx)
	if err != nil {
		return nil, err
	}
	pipes, err := pg.ListControls()
	if err != nil {
		return nil, err
	}
	entries := make([]metav1.ControlListEntry, 0, len(pipes))
	for _, pipe := range pipes {
		entries = append(entries, parsePolicyPipe(pipe))
	}
	if framework != "" {
		// The catalog can name a framework that no control is tagged with
		// yet; that is an empty result, not an unknown framework.
		catalog, catalogErr := pg.ListFrameworks()
		if catalogErr != nil {
			catalog = getter.NativeFrameworks
		}
		entries, err = filterControlsByFramework(entries, framework, catalog)
		if err != nil {
			return nil, err
		}
	}
	if search = strings.TrimSpace(search); search != "" {
		entries = filterControlsBySearch(entries, search)
	}
	sort.Slice(entries, func(i, j int) bool {
		return natural.Less(entries[i].ID, entries[j].ID)
	})
	response := controlsListResponse{
		Total:    len(entries),
		Controls: []metav1.ControlListEntry{},
	}
	if offset < len(entries) {
		end := len(entries)
		if limit < len(entries)-offset {
			end = offset + limit
		}
		response.Controls = entries[offset:end]
		if end < len(entries) {
			response.Truncated = true
			next := end
			response.NextOffset = &next
		}
	}
	response.Returned = len(response.Controls)
	return json.Marshal(response)
}

// unknownFrameworkError reports a framework name that is neither in the
// catalog nor on any control.
type unknownFrameworkError struct {
	framework string
	supported []string
}

func (e *unknownFrameworkError) Error() string {
	return fmt.Sprintf("unknown framework %q; use one of: %s", e.framework, strings.Join(e.supported, ", "))
}

// filterControlsByFramework keeps the controls that belong to framework,
// matched case-insensitively. An empty framework keeps every control. A
// framework is known if the catalog lists it or a control is tagged with it:
// controls also carry tags such as ClusterScan that list_frameworks does not
// return. A known framework with no controls gives an empty list.
//
// AllControls is every control. It is not matched by tag, because the local
// policy getter used when the released bundle cannot be downloaded leaves the
// AllControls tag off its control entries.
func filterControlsByFramework(entries []metav1.ControlListEntry, framework string, catalog []string) ([]metav1.ControlListEntry, error) {
	if framework == "" || strings.EqualFold(framework, "allcontrols") {
		return entries, nil
	}
	known := map[string]bool{}
	for _, fw := range catalog {
		known[fw] = true
	}
	out := make([]metav1.ControlListEntry, 0)
	for _, e := range entries {
		matched := false
		for _, fw := range e.Frameworks {
			known[fw] = true
			if strings.EqualFold(fw, framework) {
				matched = true
			}
		}
		if matched {
			out = append(out, e)
		}
	}
	for fw := range known {
		if strings.EqualFold(fw, framework) {
			return out, nil
		}
	}
	supported := make([]string, 0, len(known))
	for fw := range known {
		supported = append(supported, fw)
	}
	sort.Strings(supported)
	return nil, &unknownFrameworkError{framework: framework, supported: supported}
}

// filterControlsBySearch filters control entries matching search in their ID,
// name, or framework tags, case-insensitively.
func filterControlsBySearch(entries []metav1.ControlListEntry, search string) []metav1.ControlListEntry {
	searchLower := strings.ToLower(strings.TrimSpace(search))
	if searchLower == "" {
		return entries
	}
	out := make([]metav1.ControlListEntry, 0, len(entries))
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.ID), searchLower) || strings.Contains(strings.ToLower(e.Name), searchLower) {
			out = append(out, e)
			continue
		}
		for _, fw := range e.Frameworks {
			if strings.Contains(strings.ToLower(fw), searchLower) {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

func parsePolicyPipe(pipe string) metav1.ControlListEntry {
	entry := metav1.ControlListEntry{Frameworks: []string{}}
	if pipe == "" {
		return entry
	}
	before, rest, ok := strings.Cut(pipe, "|")
	if !ok {
		entry.ID = pipe
		return entry
	}
	entry.ID = before
	last := strings.LastIndex(rest, "|")
	if last == -1 {
		entry.Name = rest
		return entry
	}
	entry.Name = rest[:last]
	for _, fw := range strings.Split(rest[last+1:], ",") {
		if fw = strings.TrimSpace(fw); fw != "" {
			entry.Frameworks = append(entry.Frameworks, fw)
		}
	}
	return entry
}
