package fixhandler

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listThenPod is a List of two Pods followed by a Pod in a document of its
// own. The scanner reads three workloads from it: api and web from the List
// (indexes 0 and 1) and solo (index 2).
const listThenPod = `apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: api
  spec:
    containers:
    - name: c
      image: nginx
- apiVersion: v1
  kind: Pod
  metadata:
    name: web
  spec:
    containers:
    - name: c
      image: nginx
---
apiVersion: v1
kind: Pod
metadata:
  name: solo
spec:
  containers:
  - name: c
    image: nginx
`

// A List in a file must not keep the separate documents next to it from being
// fixed: only the List's members are withdrawn.
func TestPrepareResourcesToFix_KeepsDocumentsBesideAList(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "mixed.yaml", listThenPod)
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 3)
	for i, name := range []string{"api", "web", "solo"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		results = append(results, resourcesresults.Result{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
			},
		})
	}

	h := newHandlerForResources(dir, results, nil, false)
	toFix := h.PrepareResourcesToFix(context.Background())

	require.Len(t, toFix, 1, "the Pod in its own document is still fixed")
	assert.Equal(t, 2, toFix[0].DocumentIndex)
	assert.Equal(t, "solo", toFix[0].Resource.GetName())
	assert.Equal(t, 1, h.FixedControlsCount())

	var withdrawn []string
	for _, u := range h.UnfixedControls() {
		if strings.Contains(u.Reason, "several resources in one document") {
			withdrawn = append(withdrawn, u.ResourceName)
		}
	}
	assert.ElementsMatch(t, []string{"api", "web"}, withdrawn, "the List's members stay withdrawn")
}

// A file whose resources the scanner can no longer read as recorded is still
// withdrawn as a whole: its workload indexes can't be matched to documents.
func TestPrepareResourcesToFix_WithdrawsAWholeFileThatNoLongerMatches(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "mixed.yaml", listThenPod)
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 4)
	for i, name := range []string{"api", "web", "solo", "gone"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		results = append(results, resourcesresults.Result{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
			},
		})
	}

	h := newHandlerForResources(dir, results, nil, false)
	assert.Empty(t, h.PrepareResourcesToFix(context.Background()))
	assert.Zero(t, h.FixedControlsCount())
}

func soloPodFix(documentIndex int) ResourceFixInfo {
	return ResourceFixInfo{
		YamlExpressions: map[string]armotypes.FixPath{
			FixPathToValidYamlExpression("spec.hostPID", "false", documentIndex): {Path: "spec.hostPID", Value: "false"},
		},
		Resource: &reporthandling.Resource{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]any{"name": "solo"},
		}},
		DocumentIndex: documentIndex,
	}
}

// The editor fixes the Pod beside a List, at the workload index the scanner
// gives it, and leaves the List untouched.
func TestYAMLTreeEditor_FixesADocumentBesideAList(t *testing.T) {
	fixed, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), listThenPod, []ResourceFixInfo{soloPodFix(2)})
	require.NoError(t, err)

	list, solo, found := strings.Cut(fixed, "---\n")
	require.True(t, found)
	assert.Equal(t, strings.SplitN(listThenPod, "---\n", 2)[0], list, "the List is not edited")
	assert.Contains(t, solo, "  hostPID: false\n")
}

// The same goes for a Pod beside a YAML list of manifests, whose items share
// one document.
func TestYAMLTreeEditor_FixesADocumentBesideAYAMLList(t *testing.T) {
	item := "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: %s\n  spec:\n    containers:\n    - name: c\n      image: nginx\n"
	sequence := strings.ReplaceAll(item, "%s", "a") + strings.ReplaceAll(item, "%s", "b")
	source := sequence + "---\n" + strings.SplitN(listThenPod, "---\n", 2)[1]

	fixed, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), source, []ResourceFixInfo{soloPodFix(2)})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(fixed, sequence), "the YAML list is not edited")
	assert.Contains(t, fixed, "  hostPID: false\n")
}

// A member of a List is still refused, whether an expression names it or a fix
// claims its index.
func TestYAMLTreeEditor_StillRefusesListMembers(t *testing.T) {
	for _, index := range []int{0, 1} {
		_, err := PrepareYAML(listThenPod).Apply(context.Background(), FixPathToValidYamlExpression("spec.hostPID", "false", index))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported YAML edit")
	}

	_, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), listThenPod, []ResourceFixInfo{soloPodFix(0)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "inside a List or YAML list")
}

// oneMemberListThenPod has as many documents as resources, so counting them
// can't tell that the first resource is inside a List.
const oneMemberListThenPod = `apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: api
  spec:
    containers:
    - name: c
      image: nginx
---
apiVersion: v1
kind: Pod
metadata:
  name: solo
spec:
  containers:
  - name: c
    image: nginx
`

// A one-member List beside a Pod: the member is withdrawn, so its fix doesn't
// make the editor refuse the file, and the Pod is fixed.
func TestPrepareResourcesToFix_WithdrawsAOneMemberListBesideAPod(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "mixed.yaml", oneMemberListThenPod)
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 2)
	for i, name := range []string{"api", "solo"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		results = append(results, resourcesresults.Result{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
			},
		})
	}

	h := newHandlerForResources(dir, results, nil, false)
	toFix := h.PrepareResourcesToFix(context.Background())

	require.Len(t, toFix, 1)
	assert.Equal(t, "solo", toFix[0].Resource.GetName())
	assert.Equal(t, 1, toFix[0].DocumentIndex)
	require.NotEmpty(t, h.UnfixedControls())
	assert.Equal(t, "api", h.UnfixedControls()[0].ResourceName)
	assert.Contains(t, h.UnfixedControls()[0].Reason, "several resources in one document")

	fix := toFix[0]
	fix.Resource = &reporthandling.Resource{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "solo"},
	}}
	fixed, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), oneMemberListThenPod, []ResourceFixInfo{fix})
	require.NoError(t, err)
	list, solo, _ := strings.Cut(fixed, "---\n")
	assert.Equal(t, strings.SplitN(oneMemberListThenPod, "---\n", 2)[0], list)
	assert.Contains(t, solo, "privileged: false")
}

// A wrapped resource can't be edited, but it still counts for the duplicate
// check: a fix for a Pod with a namesake inside a List or a YAML list beside it
// is refused, since applying the file would let the unfixed copy win.
func TestYAMLTreeEditor_RefusesADuplicateInsideAWrapper(t *testing.T) {
	soloDoc := strings.SplitN(listThenPod, "---\n", 2)[1]
	soloItem := "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: solo\n  spec:\n    hostPID: true\n"
	for name, source := range map[string]string{
		"List":      soloDoc + "---\napiVersion: v1\nkind: List\nitems:\n" + soloItem,
		"YAML list": soloDoc + "---\n" + soloItem,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), source, []ResourceFixInfo{soloPodFix(0)})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "duplicate identity")
		})
	}
}
