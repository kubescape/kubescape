package fixhandler

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- helpers --------------------------------------------------------------

func failedRuleWithFix(path, value string) resourcesresults.ResourceAssociatedRule {
	return resourcesresults.ResourceAssociatedRule{
		Name:   "rule-" + path,
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FixPath: armotypes.FixPath{Path: path, Value: value}},
		},
	}
}

func failedRuleNoFix() resourcesresults.ResourceAssociatedRule {
	// Failed rule with a FailedPath but no FixPath — this is the shape that
	// produces the silent-partial-remediation bug described in #2108.
	return resourcesresults.ResourceAssociatedRule{
		Name:   "rule-no-fix",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FailedPath: "spec.hostNetwork"},
		},
	}
}

func failedRuleNoFixAtPath(failedPath string) resourcesresults.ResourceAssociatedRule {
	return resourcesresults.ResourceAssociatedRule{
		Name:   "rule-no-fix-" + failedPath,
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FailedPath: failedPath},
		},
	}
}

func failedControl(id, name string, rules ...resourcesresults.ResourceAssociatedRule) resourcesresults.ResourceAssociatedControl {
	return resourcesresults.ResourceAssociatedControl{
		ControlID:               id,
		Name:                    name,
		Status:                  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: rules,
	}
}

// buildResource constructs a reporthandling.Resource backed by a local YAML file
// at <baseDir>/<filename>. documentIndex is encoded into sourcePath as required
// by the fixhandler.
func buildResource(t *testing.T, baseDir, filename, kind, name string, documentIndex int) *reporthandling.Resource {
	t.Helper()

	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": map[string]any{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath(filename + ":" + itoa(documentIndex))

	r := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: baseDir},
	}
	return r
}

func itoa(i int) string {
	switch i {
	case 0:
		return "0"
	case 1:
		return "1"
	case 2:
		return "2"
	}
	// good enough for tests
	return "0"
}

func writeManifest(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return p
}

// newHandlerForResources spins up a FixHandler whose report contains the
// provided Results pointing at files inside baseDir.
func newHandlerForResources(baseDir string, results []resourcesresults.Result, resources []reporthandling.Resource, skipUserValues bool) *FixHandler {
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: baseDir,
				},
			},
		},
		Results:   results,
		Resources: resources,
	}
	return &FixHandler{
		fixInfo:       &metav1.FixInfo{SkipUserValues: skipUserValues},
		reportObj:     report,
		localBasePath: baseDir,
	}
}

// --- addYamlExpressionsFromResourceAssociatedControl ---------------------

func TestAddYamlExpressions_PerPathClassification(t *testing.T) {
	t.Run("fully fixable rule", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-1", "fixable",
			failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
		)
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, false)
		assert.Equal(t, 1, added)
		assert.Empty(t, skipped)
		assert.Len(t, rfi.YamlExpressions, 1)
	})
	t.Run("rule with no fix path → no auto-fix skipped reason", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-2", "no-fix", failedRuleNoFix())
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, false)
		assert.Equal(t, 0, added)
		if assert.Len(t, skipped, 1) {
			assert.Contains(t, skipped[0], "no auto-fix")
		}
	})
	t.Run("YOUR_ value with skipUserValues → user-supplied-value skipped reason", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-3", "user-val",
			failedRuleWithFix("metadata.namespace", "YOUR_NAMESPACE"),
		)
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, true)
		assert.Equal(t, 0, added)
		if assert.Len(t, skipped, 1) {
			assert.Contains(t, skipped[0], "user-supplied value")
		}
	})
	t.Run("YOUR_ value without skipUserValues → added", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-3", "user-val",
			failedRuleWithFix("metadata.namespace", "YOUR_NAMESPACE"),
		)
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, false)
		assert.Equal(t, 1, added)
		assert.Empty(t, skipped)
	})
	t.Run("partial: concrete + YOUR_ under skipUserValues → 1 added AND 1 skipped", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-4", "mixed",
			failedRuleWithFix("metadata.namespace", "YOUR_NAMESPACE"),
			failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
		)
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, true)
		assert.Equal(t, 1, added, "the concrete rule produces a fix")
		if assert.Len(t, skipped, 1, "the YOUR_-gated rule must be reported as skipped") {
			assert.Contains(t, skipped[0], "user-supplied value")
		}
	})
	t.Run("partial: concrete + no-fix rule → 1 added AND 1 skipped", func(t *testing.T) {
		rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
		ac := failedControl("C-5", "concrete+nofix",
			failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
			failedRuleNoFix(),
		)
		added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, false)
		assert.Equal(t, 1, added)
		if assert.Len(t, skipped, 1) {
			assert.Contains(t, skipped[0], "no auto-fix")
		}
	})
}

// --- PrepareResourcesToFix / classification ------------------------------

func TestPrepareResourcesToFix_ClassifiesFixedAndUnfixed(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, err := filepath.Rel(dir, manifest)
	assert.NoError(t, err)

	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				// fixable
				failedControl("C-0057", "Privileged container",
					failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
				),
				// no auto-fix
				failedControl("C-0041", "HostNetwork access", failedRuleNoFix()),
				// passed control — must be ignored entirely
				{
					ControlID: "C-9999",
					Name:      "irrelevant",
					Status:    apis.StatusInfo{InnerStatus: apis.StatusPassed},
				},
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	rtf := h.PrepareResourcesToFix(context.Background())

	assert.Len(t, rtf, 1, "one resource has at least one fixable control")
	assert.Equal(t, 1, h.FixedControlsCount(), "C-0057 is auto-fixable")
	if assert.Len(t, h.UnfixedControls(), 1, "C-0041 must be reported as unfixed") {
		u := h.UnfixedControls()[0]
		assert.Equal(t, "C-0041", u.ControlID)
		assert.Equal(t, "Deployment", u.ResourceKind)
		assert.Equal(t, "demo", u.ResourceName)
		assert.Contains(t, u.Reason, "no auto-fix")
	}
}

// TestPrepareResourcesToFix_PartialControlClassification is the core #2108
// regression test: a single control containing one concrete fix plus one
// YOUR_-gated fix under --skip-user-values must appear in UnfixedControls()
// with a "partial:" reason, NOT be counted as fully fixed.
func TestPrepareResourcesToFix_PartialControlClassification(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				// Mixed control: one concrete fix + one YOUR_-gated fix.
				failedControl("C-1234", "Mixed control",
					failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
					failedRuleWithFix("metadata.labels.app", "YOUR_APP"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, true /* skipUserValues */)
	rtf := h.PrepareResourcesToFix(context.Background())

	assert.NotEmpty(t, rtf, "fixable portion should still produce a resource to fix")
	assert.Equal(t, 0, h.FixedControlsCount(), "partial control must not be counted as fully fixed")
	if assert.Len(t, h.UnfixedControls(), 1) {
		u := h.UnfixedControls()[0]
		assert.Equal(t, "C-1234", u.ControlID)
		assert.Equal(t, "Deployment", u.ResourceKind)
		assert.Equal(t, "demo", u.ResourceName)
		assert.Contains(t, strings.ToLower(u.Reason), "partial",
			"reason must indicate this is a partially-fixable control")
	}
}

func TestPrepareResourcesToFix_SkipUserValuesReason(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0076", "Label usage",
					failedRuleWithFix("metadata.labels.app", "YOUR_APP"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, true /* skipUserValues */)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 0, h.FixedControlsCount())
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Contains(t, h.UnfixedControls()[0].Reason, "user-supplied value")
	}
}

// TestPrepareResourcesToFix_PlaceholderDoesNotShadowChildFix: with
// --skip-user-values=false, a placeholder written at a parent path
// (seccompProfile = YOUR_VALUE) used to be applied before the concrete fix
// under it (seccompProfile.type = RuntimeDefault), turning the parent into a
// string so the child edit failed and the whole resource was left unfixed.
func TestPrepareResourcesToFix_PlaceholderDoesNotShadowChildFix(t *testing.T) {
	dir := t.TempDir()
	body := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        image: nginx\n"
	manifest := writeManifest(t, dir, "deploy.yaml", body)
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	const seccomp = "spec.template.spec.containers[0].securityContext.seccompProfile"
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0055", "Linux hardening", failedRuleWithFix(seccomp, "YOUR_VALUE")),
				failedControl("C-0210", "Set seccomp profile to RuntimeDefault", failedRuleWithFix(seccomp+".type", "RuntimeDefault")),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false /* skipUserValues */)
	rtf := h.PrepareResourcesToFix(context.Background())
	require.Len(t, rtf, 1)
	for _, fp := range rtf[0].YamlExpressions {
		assert.NotEqual(t, seccomp, fp.Path, "placeholder at the parent path must be dropped")
	}

	fixed, err := ApplyFixToContent(context.Background(), body, reduceYamlExpressions(&rtf[0]))
	require.NoError(t, err)
	assert.Contains(t, fixed, "type: RuntimeDefault")
}

func TestPrepareResourcesToFix_MissingFile(t *testing.T) {
	dir := t.TempDir()
	// note: we deliberately do NOT create the manifest
	res := buildResource(t, dir, "ghost.yaml", "Deployment", "ghost", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged",
					failedRuleWithFix("spec.privileged", "false"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	rtf := h.PrepareResourcesToFix(context.Background())
	assert.Empty(t, rtf)
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Contains(t, h.UnfixedControls()[0].Reason, "file not found")
	}
}

// TestPrepareResourcesToFix_UnresolvableResourceID guards against a panic
// (nil pointer dereference on resourceObj.GetObject()) when a failed Result's
// ResourceID has no backing resource — e.g. RawResource is nil and there is no
// matching entry in the report's top-level Resources list, which can happen
// with hand-edited or partially-trimmed report JSON. The fix must not merely
// avoid the panic: the failed controls have to still show up in
// UnfixedControls(), since dropping them silently reintroduces the
// under-reporting bug from #2108.
func TestPrepareResourcesToFix_UnresolvableResourceID(t *testing.T) {
	dir := t.TempDir()

	results := []resourcesresults.Result{
		{
			ResourceID: "no-such-resource",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged",
					failedRuleWithFix("spec.privileged", "false"),
				),
				failedControl("C-0041", "HostNetwork", failedRuleNoFix()),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)

	assert.NotPanics(t, func() {
		rtf := h.PrepareResourcesToFix(context.Background())
		assert.Empty(t, rtf)
	})

	if assert.Len(t, h.UnfixedControls(), 2) {
		for _, u := range h.UnfixedControls() {
			assert.Equal(t, "no-such-resource", u.ResourceName)
			assert.Contains(t, u.Reason, "resource data missing")
		}
	}
}

func TestPrepareResourcesToFix_UnsupportedSource(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "{}")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)
	res.Source.FileType = reporthandling.SourceTypeHelmChart

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged",
					failedRuleWithFix("spec.privileged", "false"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Contains(t, h.UnfixedControls()[0].Reason, "not a YAML or JSON")
	}
}

func TestPrepareResourcesToFix_PassedResultIgnored(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{ControlID: "C-0001", Status: apis.StatusInfo{InnerStatus: apis.StatusPassed}},
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	rtf := h.PrepareResourcesToFix(context.Background())
	assert.Empty(t, rtf)
	assert.Empty(t, h.UnfixedControls())
	assert.Equal(t, 0, h.FixedControlsCount())
}

func TestPrepareResourcesToFix_ResetsBetweenCalls(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0041", "HostNetwork", failedRuleNoFix()),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)

	_ = h.PrepareResourcesToFix(context.Background())
	assert.Len(t, h.UnfixedControls(), 1)
	_ = h.PrepareResourcesToFix(context.Background())
	assert.Len(t, h.UnfixedControls(), 1, "second call must not accumulate duplicates")
}

// --- PrintUnfixedControls dedup ------------------------------------------

func TestDedupUnfixedControlsForDisplay(t *testing.T) {
	input := []UnfixedControl{
		{ControlID: "C-0041", ControlName: "HostNetwork", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
		{ControlID: "C-0041", ControlName: "HostNetwork", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
		{ControlID: "C-0038", ControlName: "HostPID", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
	}

	deduped := dedupUnfixedControlsForDisplay(input)

	assert.Len(t, deduped, 2, "duplicate C-0041 entry must be collapsed")
	assert.Equal(t, "C-0041", deduped[0].ControlID)
	assert.Equal(t, "C-0038", deduped[1].ControlID)
	// Original input is unchanged.
	assert.Len(t, input, 3)
}

func TestPrintUnfixedControls_Dedups(t *testing.T) {
	h := &FixHandler{
		fixedControlsCount: 1,
		unfixedControls: []UnfixedControl{
			{ControlID: "C-0041", ControlName: "HostNetwork", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
			{ControlID: "C-0041", ControlName: "HostNetwork", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
			{ControlID: "C-0038", ControlName: "HostPID", ResourceKind: "Deployment", ResourceName: "x", FilePath: "/f.yaml", Reason: "no auto-fix"},
		},
	}

	// Verify PrintUnfixedControls doesn't panic and the backing slice is unchanged.
	h.PrintUnfixedControls(PhaseApplied)
	assert.Len(t, h.unfixedControls, 3)
}

// --- NewFixHandler input validation --------------------------------------

func TestNewFixHandler_RejectsYamlManifest(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: x}\n")

	_, err := NewFixHandler(&metav1.FixInfo{ReportFile: manifest})
	if assert.Error(t, err) {
		assert.Contains(t, strings.ToLower(err.Error()), "does not look like a kubescape json scan report")
	}
}

func TestNewFixHandler_RejectsMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	bad := writeManifest(t, dir, "bad.json", `{"this": "is broken"`) // unterminated
	_, err := NewFixHandler(&metav1.FixInfo{ReportFile: bad})
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "failed to parse")
	}
}

func TestNewFixHandler_RejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	_, err := NewFixHandler(&metav1.FixInfo{ReportFile: dir})
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "directory")
	}
}

// --- ApplyChanges accounting --------------------------------------------

func TestApplyChanges_OnlyCountsSuccessfulWrites(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml",
		"apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: c\n    image: nginx\n")

	// Make the file read-only so writeFixesToFile will fail even after the
	// in-memory fix succeeds. This is the exact corner the accounting bug hid:
	// pre-fix, the file was marked "updated" before the write was attempted.
	if err := os.Chmod(manifest, 0444); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// Make the directory read-only too, otherwise os.WriteFile on Linux can
	// truncate-and-rewrite via the parent dir's perms on some filesystems.
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0755) })

	h := &FixHandler{fixInfo: &metav1.FixInfo{}, reportObj: &reporthandlingv2.PostureReport{}, localBasePath: dir}
	rfi := ResourceFixInfo{
		Resource:        podResource("x"),
		FilePath:        manifest,
		YamlExpressions: map[string]armotypes.FixPath{},
		DocumentIndex:   0,
	}
	rfi.YamlExpressions["select(di==0).spec.containers[0].image |= \"nginx:1.25\""] = armotypes.FixPath{
		Path: "spec.containers[0].image", Value: "nginx:1.25",
	}

	count, errs := h.ApplyChanges(context.Background(), []ResourceFixInfo{rfi})
	assert.Equal(t, 0, count, "write failed → file must not be counted as updated")
	assert.NotEmpty(t, errs)
}

func TestUnfixedControls_ReturnsCopy(t *testing.T) {
	h := &FixHandler{
		unfixedControls: []UnfixedControl{
			{ControlID: "C-0001", ControlName: "orig"},
		},
	}
	got := h.UnfixedControls()
	got[0].ControlName = "mutated"
	assert.Equal(t, "orig", h.unfixedControls[0].ControlName,
		"caller mutation must not leak into internal state")
}

func TestDropShadowedPlaceholders(t *testing.T) {
	const sc = "spec.containers[0].securityContext"
	cases := []struct {
		name  string
		exprs map[string]armotypes.FixPath
		want  []string
	}{
		{
			name: "placeholder above a concrete fix is dropped",
			exprs: map[string]armotypes.FixPath{
				"parent": {Path: sc + ".seccompProfile", Value: "YOUR_VALUE"},
				"child":  {Path: sc + ".seccompProfile.type", Value: "RuntimeDefault"},
			},
			want: []string{"child"},
		},
		{
			name: "placeholder above a list item is dropped",
			exprs: map[string]armotypes.FixPath{
				"parent": {Path: sc + ".capabilities.drop", Value: "YOUR_VALUE"},
				"child":  {Path: sc + ".capabilities.drop[0]", Value: "NET_RAW"},
			},
			want: []string{"child"},
		},
		{
			name: "placeholder above another placeholder: only the parent is dropped",
			exprs: map[string]armotypes.FixPath{
				"parent": {Path: "spec.containers[0].resources", Value: "YOUR_VALUE"},
				"child":  {Path: "spec.containers[0].resources.limits.cpu", Value: "YOUR_VALUE"},
			},
			want: []string{"child"},
		},
		{
			name: "placeholder at the same path as a concrete fix is dropped",
			exprs: map[string]armotypes.FixPath{
				"placeholder": {Path: sc + ".seccompProfile.type", Value: "YOUR_VALUE"},
				"concrete":    {Path: sc + ".seccompProfile.type", Value: "RuntimeDefault"},
			},
			want: []string{"concrete"},
		},
		{
			name: "two placeholders at the same path are both kept",
			exprs: map[string]armotypes.FixPath{
				"a": {Path: "metadata.namespace", Value: "YOUR_NAMESPACE"},
				"b": {Path: "metadata.namespace", Value: "YOUR_VALUE"},
			},
			want: []string{"a", "b"},
		},
		{
			name: "placeholder next to a sibling with a shared prefix is kept",
			exprs: map[string]armotypes.FixPath{
				"placeholder": {Path: sc + ".seccompProfile", Value: "YOUR_VALUE"},
				"sibling":     {Path: sc + ".seccompProfileX", Value: "x"},
			},
			want: []string{"placeholder", "sibling"},
		},
		{
			name: "placeholder below a concrete fix is kept",
			exprs: map[string]armotypes.FixPath{
				"parent": {Path: sc, Value: "{}"},
				"child":  {Path: sc + ".seLinuxOptions", Value: "YOUR_VALUE"},
			},
			want: []string{"parent", "child"},
		},
		{
			name: "concrete fixes are never dropped",
			exprs: map[string]armotypes.FixPath{
				"parent": {Path: sc + ".capabilities.drop", Value: `["ALL"]`},
				"child":  {Path: sc + ".capabilities.drop[0]", Value: "NET_RAW"},
			},
			want: []string{"parent", "child"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dropShadowedPlaceholders(tc.exprs)
			got := make([]string, 0, len(tc.exprs))
			for expr := range tc.exprs {
				got = append(got, expr)
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

// --- cross-control reconciliation (#2279) --------------------------------

func TestYamlPathCovers(t *testing.T) {
	cases := []struct {
		name            string
		planned, failed string
		want            bool
	}{
		{"exact match", "spec.containers[0].securityContext.privileged", "spec.containers[0].securityContext.privileged", true},
		{"planned is parent (.)", "spec.containers[0].securityContext", "spec.containers[0].securityContext.privileged", true},
		{"planned is parent ([)", "spec.containers", "spec.containers[0].securityContext", true},
		{"failed is parent of planned — NOT covered", "spec.containers[0].securityContext.privileged", "spec.containers[0].securityContext", false},
		{"sibling with shared prefix — NOT covered", "spec.host", "spec.hostNetwork", false},
		{"unrelated path", "metadata.labels.app", "spec.hostNetwork", false},
		{"empty planned", "", "spec.hostNetwork", false},
		{"empty failed", "spec.hostNetwork", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, yamlPathCovers(tc.planned, tc.failed))
		})
	}
}

// plannedPathsFromExpressions must NOT dedup by Path alone: two entries can
// legitimately share a Path with different Values (see
// TestPlannedPathsFromExpressions_PreservesBothValuesAtSameConflictingPath),
// so this only pins that an identical (Path, Value) pair surviving twice is
// harmless, and that a genuinely empty Path is skipped.
func TestPlannedPathsFromExpressions_KeepsDuplicatesAndSkipsEmpty(t *testing.T) {
	exprs := map[string]armotypes.FixPath{
		"e1": {Path: "spec.a", Value: "1"},
		"e2": {Path: "spec.b", Value: "2"},
		"e3": {Path: "spec.a", Value: "1"}, // identical (path, value) under a different expression key
		"e4": {Path: "", Value: ""},        // empty — must be skipped
	}
	got := plannedPathsFromExpressions(exprs)
	assert.ElementsMatch(t, []plannedFix{
		{Path: "spec.a", Value: "1"},
		{Path: "spec.b", Value: "2"},
		{Path: "spec.a", Value: "1"},
	}, got)
}

// TestPlannedPathsFromExpressions_PreservesBothValuesAtSameConflictingPath is
// the direct regression test for the bug this fixes: a Path-only dedup
// silently discarded whichever of two DIFFERENT Values at the same Path the
// (unordered) map iteration visited second. Both must survive so
// controlIsCoveredByPlannedPaths can still find whichever one actually
// matches a given failed check's expected value.
func TestPlannedPathsFromExpressions_PreservesBothValuesAtSameConflictingPath(t *testing.T) {
	exprs := map[string]armotypes.FixPath{
		"expr-all":      {Path: "spec.a", Value: `["ALL"]`},
		"expr-sysadmin": {Path: "spec.a", Value: `["SYS_ADMIN"]`},
	}
	got := plannedPathsFromExpressions(exprs)
	assert.ElementsMatch(t, []plannedFix{
		{Path: "spec.a", Value: `["ALL"]`},
		{Path: "spec.a", Value: `["SYS_ADMIN"]`},
	}, got, "both conflicting values at the same path must survive, not just whichever the map iteration visited first")
}

func TestPlannedPathsFromExpressions_EmptyInput(t *testing.T) {
	assert.Nil(t, plannedPathsFromExpressions(nil))
	assert.Nil(t, plannedPathsFromExpressions(map[string]armotypes.FixPath{}))
}

// The headline bug: C-0016 owns a FixPath for `…privileged = false`. C-0057
// (Privileged container) has a FailedPath on the same field but no FixPath of
// its own. After reconciliation, C-0057 must be counted as fixed, not listed
// under "no auto-fix available for this control".
func TestPrepareResourcesToFix_PromotesCrossControlCoveredControl(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				// C-0016: owns the FixPath that toggles privileged=false.
				failedControl("C-0016", "Allow privilege escalation",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
				),
				// C-0057: fails on the same field but exposes no FixPath. Must
				// be promoted to fixed because the planned edit covers it.
				failedControl("C-0057", "Privileged container",
					failedRuleNoFixAtPath("spec.template.spec.containers[0].securityContext.privileged"),
				),
				// C-0041: genuinely unfixed — failedPath not touched by any planned edit.
				failedControl("C-0041", "HostNetwork access",
					failedRuleNoFixAtPath("spec.template.spec.hostNetwork"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 2, h.FixedControlsCount(), "C-0016 fully fixed + C-0057 promoted by reconciliation")
	if assert.Len(t, h.UnfixedControls(), 1, "only C-0041 must remain unfixed") {
		assert.Equal(t, "C-0041", h.UnfixedControls()[0].ControlID)
	}
}

// The value-conflict bug this fixes: C-DROP-ALL owns a FixPath that sets
// capabilities.drop to ["ALL"]. C-DROP-SPECIFIC fails on the exact same
// field but expects a DIFFERENT value (["SYS_ADMIN","NET_ADMIN"], encoded in
// its FailedPath's "=<expected>" suffix) and has no FixPath of its own.
// Before this fix, path overlap alone promoted C-DROP-SPECIFIC to fixed even
// though the file now contains a value its own check never expected --
// reporting "fixed" for a control a rescan would still show failing.
func TestPrepareResourcesToFix_DoesNotPromoteControlWhenCoveringFixWritesADifferentValue(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-DROP-ALL", "drop all capabilities",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.capabilities.drop", `["ALL"]`),
				),
				failedControl("C-DROP-SPECIFIC", "drop only SYS_ADMIN and NET_ADMIN",
					failedRuleNoFixAtPath(`spec.template.spec.containers[0].securityContext.capabilities.drop=["SYS_ADMIN","NET_ADMIN"]`),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount(), "only C-DROP-ALL is genuinely fixed")
	if assert.Len(t, h.UnfixedControls(), 1, "C-DROP-SPECIFIC must not be promoted: the covering fix writes a different value than its check expected") {
		assert.Equal(t, "C-DROP-SPECIFIC", h.UnfixedControls()[0].ControlID)
	}
}

// End-to-end regression test for the dedup-drops-a-conflicting-value bug:
// two controls each own a concrete FixPath at the identical location with
// DIFFERENT values (C-A writes "1", C-B writes "2"). C-THIRD has only a
// FailedPath expecting "2" and no FixPath of its own. C-THIRD must still be
// promoted, because C-B's planned value genuinely matches -- this must not
// depend on which of C-A/C-B's entries an internal dedup step happened to
// keep.
func TestPrepareResourcesToFix_PromotesControlWhenAnyOfSeveralConflictingPlannedValuesMatches(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-A", "owns fix writing 1",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.runAsUser", "1"),
				),
				failedControl("C-B", "owns fix writing 2",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.runAsUser", "2"),
				),
				failedControl("C-THIRD", "expects 2, no fix of its own",
					failedRuleNoFixAtPath("spec.template.spec.containers[0].securityContext.runAsUser=2"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 3, h.FixedControlsCount(), "C-A, C-B genuinely fixed, and C-THIRD promoted because C-B's value matches what it expected")
	assert.Empty(t, h.UnfixedControls())
}

func TestYamlValuesEqual(t *testing.T) {
	cases := []struct {
		name  string
		a, b  string
		equal bool
	}{
		{"identical scalars", "true", "true", true},
		{"identical lists, different spacing", `["ALL"]`, `[ "ALL" ]`, true},
		{"different lists", `["ALL"]`, `["SYS_ADMIN","NET_ADMIN"]`, false},
		{"same list, different order", `["A","B"]`, `["B","A"]`, false},
		{"unparsable falls back to literal equality", "not: [valid: yaml:", "not: [valid: yaml:", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.equal, yamlValuesEqual(tc.a, tc.b))
		})
	}
}

func TestExpectedValueSuffix(t *testing.T) {
	value, ok := expectedValueSuffix(`spec.a=["ALL"]`)
	assert.True(t, ok)
	assert.Equal(t, `["ALL"]`, value)

	_, ok = expectedValueSuffix("spec.a")
	assert.False(t, ok, "a path with no '=' carries no expected value to compare against")

	value, ok = expectedValueSuffix(`spec.options."a=b"=true`)
	assert.True(t, ok)
	assert.Equal(t, "true", value)
}

// Parent-path coverage: planned edit sets `securityContext = {...}`, failed
// path is `securityContext.privileged`. The parent overwrites the child, so
// the control must be promoted.
func TestPrepareResourcesToFix_ParentPathCoversChildFailedPath(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-PARENT", "owns parent fix",
					failedRuleWithFix("spec.containers[0].securityContext", "{}"),
				),
				failedControl("C-CHILD", "fails on child",
					failedRuleNoFixAtPath("spec.containers[0].securityContext.privileged"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 2, h.FixedControlsCount())
	assert.Empty(t, h.UnfixedControls())
}

// Reverse direction: planned edit is on the CHILD, failed path is on the
// PARENT. We don't know what other parent fields the check observed, so the
// control must remain unfixed (no false promotion).
func TestPrepareResourcesToFix_ChildPlannedDoesNotCoverParentFailed(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-CHILD", "owns child fix",
					failedRuleWithFix("spec.containers[0].securityContext.privileged", "false"),
				),
				failedControl("C-PARENT", "fails on parent",
					failedRuleNoFixAtPath("spec.containers[0].securityContext"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount(), "only C-CHILD; C-PARENT must NOT be promoted")
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-PARENT", h.UnfixedControls()[0].ControlID)
	}
}

// Lookalike-prefix safety: planned `spec.host` must not cover failed
// `spec.hostNetwork`. The promotion check is on YAML segments, not raw string
// prefix.
func TestPrepareResourcesToFix_LookalikePrefixDoesNotPromote(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-A", "owns spec.host fix",
					failedRuleWithFix("spec.host", "something"),
				),
				failedControl("C-0041", "HostNetwork access",
					failedRuleNoFixAtPath("spec.hostNetwork"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount(), "only C-A; C-0041 must remain unfixed")
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-0041", h.UnfixedControls()[0].ControlID)
	}
}

// A control whose rules have NO FailedPath data at all (only DeletePath or
// ReviewPath, or nothing) must not be silently promoted just because some
// planned edits exist — without a concrete failed location we can't prove
// coverage.
func TestPrepareResourcesToFix_NoFailedPathDoesNotPromote(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	noPathRule := resourcesresults.ResourceAssociatedRule{
		Name:   "rule-only-delete",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{DeletePath: "spec.something"},
		},
	}
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-OTHER", "owns a fix",
					failedRuleWithFix("spec.unrelated", "x"),
				),
				failedControl("C-NOFAIL", "no failed paths", noPathRule),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount())
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-NOFAIL", h.UnfixedControls()[0].ControlID)
	}
}

// Multi-resource: planned paths on resource A must not promote unfixed
// controls on resource B.
func TestPrepareResourcesToFix_PromotionIsScopedPerResource(t *testing.T) {
	dir := t.TempDir()
	mA := writeManifest(t, dir, "a.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	mB := writeManifest(t, dir, "b.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	relA, _ := filepath.Rel(dir, mA)
	relB, _ := filepath.Rel(dir, mB)
	resA := buildResource(t, dir, relA, "Deployment", "demo-a", 0)
	resB := buildResource(t, dir, relB, "Deployment", "demo-b", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  resA.GetID(),
			RawResource: resA,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0016", "Allow privilege escalation",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
				),
			},
		},
		{
			ResourceID:  resB.GetID(),
			RawResource: resB,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				// Same failedPath, different resource — must NOT be promoted
				// by resource A's planned edit.
				failedControl("C-0057", "Privileged container",
					failedRuleNoFixAtPath("spec.template.spec.containers[0].securityContext.privileged"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount(), "only C-0016 on resource A")
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-0057", h.UnfixedControls()[0].ControlID)
		assert.Equal(t, "demo-b", h.UnfixedControls()[0].ResourceName)
	}
}

// A partial control whose remaining (skipped) paths are covered by another
// control's planned edits should be promoted to fixed by the reconciliation
// pass.
func TestPrepareResourcesToFix_PartialPromotedWhenRemainderCovered(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	// C-MIXED has one concrete fix (privileged) and one rule with only a
	// FailedPath (hostNetwork). C-NET separately owns the FixPath for
	// hostNetwork. Together they cover all of C-MIXED's failed paths.
	mixed := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-MIXED",
		Name:      "mixed",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "fix-priv",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						FailedPath: "spec.template.spec.containers[0].securityContext.privileged",
						FixPath:    armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"},
					},
				},
			},
			failedRuleNoFixAtPath("spec.template.spec.hostNetwork"),
		},
	}
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				mixed,
				failedControl("C-NET", "owns hostNetwork fix",
					failedRuleWithFix("spec.template.spec.hostNetwork", "false"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 2, h.FixedControlsCount(), "C-NET fully fixed + C-MIXED promoted (all failed paths covered)")
	assert.Empty(t, h.UnfixedControls())
}

// --- blocker regressions -------------------------------------------------

// Some FailedPath values in the wild carry an "=<expected>" suffix
// (e.g. "spec.…runAsNonRoot=true", as in resourcetable_test.go). Coverage
// must compare against the normalized path; otherwise a planned edit on the
// same field is silently rejected because the next char after the planned
// prefix is '=' rather than '.'/'['.
func TestPrepareResourcesToFix_FailedPathWithEqualsSuffix(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-FIX", "owns runAsNonRoot fix",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.runAsNonRoot", "true"),
				),
				failedControl("C-OBS", "fails on same field with =<value> suffix",
					failedRuleNoFixAtPath("spec.template.spec.containers[0].securityContext.runAsNonRoot=true"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 2, h.FixedControlsCount(), "normalized FailedPath must match planned FixPath even with =<value> suffix")
	assert.Empty(t, h.UnfixedControls())
}

func TestNormalizeFailedPath(t *testing.T) {
	cases := map[string]string{
		"spec.a.b":                           "spec.a.b",
		"spec.a.b=true":                      "spec.a.b",
		"spec.a[0].b=null":                   "spec.a[0].b",
		"":                                   "",
		"=onlyValue":                         "",
		"spec.containers[0].image=nginx:1.0": "spec.containers[0].image",
		`spec.options."a=b"=true`:            `spec.options."a=b"`,
		`spec.options."a=b"`:                 `spec.options."a=b"`,
	}
	for in, want := range cases {
		assert.Equal(t, want, normalizeFailedPath(in), in)
	}
}

// A control whose rule emits an outstanding DeletePath that another planned
// edit does NOT touch must remain unfixed — covering only an unrelated
// FailedPath in the same rule must not be enough to promote.
func TestPrepareResourcesToFix_OutstandingDeletePathBlocksPromotion(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	// C-MIXED has two path entries: a FailedPath that another control will
	// cover, and a DeletePath at a completely different location that nothing
	// covers. The control must NOT be promoted.
	mixed := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-MIXED",
		Name:      "mixed-with-delete",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "rule-mixed",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{FailedPath: "spec.template.spec.containers[0].image"},
					{DeletePath: "spec.template.spec.hostNetwork"},
				},
			},
		},
	}
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				mixed,
				failedControl("C-IMG", "owns image fix",
					failedRuleWithFix("spec.template.spec.containers[0].image", "nginx:1.25"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount(), "only C-IMG; C-MIXED has an unsatisfied DeletePath")
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-MIXED", h.UnfixedControls()[0].ControlID)
	}
}

// Same shape with ReviewPath: an outstanding ReviewPath at a location no
// planned edit touches must keep the control unfixed.
func TestPrepareResourcesToFix_OutstandingReviewPathBlocksPromotion(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	mixed := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-MIXED",
		Name:      "mixed-with-review",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "rule-mixed",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{FailedPath: "spec.template.spec.containers[0].image"},
					{ReviewPath: "spec.template.spec.serviceAccountName"},
				},
			},
		},
	}
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				mixed,
				failedControl("C-IMG", "owns image fix",
					failedRuleWithFix("spec.template.spec.containers[0].image", "nginx:1.25"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount())
	if assert.Len(t, h.UnfixedControls(), 1) {
		assert.Equal(t, "C-MIXED", h.UnfixedControls()[0].ControlID)
	}
}

// The headline reproducer's exact path shape: C-0057 has TWO path entries
// for the SAME YAML location — one carrying FailedPath, the other carrying
// DeletePath. C-0016's planned FixPath covers that location, so BOTH entries
// are covered and C-0057 must be promoted. (This is the canonical regolibrary
// shape and the original bug.)
func TestPrepareResourcesToFix_DeletePathAtSameLocationStillPromoted(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Deployment", "demo", 0)

	c0057 := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0057",
		Name:      "Privileged container",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "rule-privilege-escalation",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{FailedPath: "spec.template.spec.containers[0].securityContext.privileged"},
					{DeletePath: "spec.template.spec.containers[0].securityContext.privileged"},
				},
			},
		},
	}
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				c0057,
				failedControl("C-0016", "Allow privilege escalation",
					failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false"),
				),
			},
		},
	}
	h := newHandlerForResources(dir, results, nil, false)
	_ = h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 2, h.FixedControlsCount(), "both C-0016 and C-0057 promoted (delete & failed at same location both covered)")
	assert.Empty(t, h.UnfixedControls())
}

func TestNewFixHandler_AcceptsValidReport(t *testing.T) {
	dir := t.TempDir()
	report := reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: dir,
				},
			},
		},
	}
	b, err := json.Marshal(report)
	assert.NoError(t, err)
	reportFile := filepath.Join(dir, "scan.json")
	assert.NoError(t, os.WriteFile(reportFile, b, 0600))

	h, err := NewFixHandler(&metav1.FixInfo{ReportFile: reportFile})
	assert.NoError(t, err)
	assert.NotNil(t, h)
}

// TestPrepareResourcesToFix_JsonSource covers the format the scan reads and
// reports fix paths for, but the fix engine used to refuse: the resource is
// prepared for fixing rather than listed as unfixed.
func TestPrepareResourcesToFix_JsonSource(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.json", `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"demo"},"spec":{"privileged":true}}`)
	rel, _ := filepath.Rel(dir, manifest)
	res := buildResource(t, dir, rel, "Pod", "demo", 0)
	res.Source.FileType = reporthandling.SourceTypeJson

	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged",
					failedRuleWithFix("spec.privileged", "false"),
				),
			},
		},
	}

	h := newHandlerForResources(dir, results, nil, false)
	toFix := h.PrepareResourcesToFix(context.Background())

	require.Len(t, toFix, 1)
	assert.Equal(t, manifest, toFix[0].FilePath)
	assert.Empty(t, h.UnfixedControls())
}

// TestPrepareResourcesToFix_JsonFileWithSeveralResources covers a JSON manifest
// that wraps its resources, kind: List being the common case. A JSON file is a
// single document, so every fix path in it resolves against the wrapper rather
// than the resource it belongs to.
func TestPrepareResourcesToFix_JsonFileWithSeveralResources(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "list.json", `{"apiVersion":"v1","kind":"List","items":[]}`)
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 2)
	for i, name := range []string{"api", "web"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		res.Source.FileType = reporthandling.SourceTypeJson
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

	assert.Empty(t, toFix, "a wrapped JSON manifest must not be rewritten")
	require.NotEmpty(t, h.UnfixedControls())
	assert.Contains(t, h.UnfixedControls()[0].Reason, "several resources in one document")
}

// A list of one item has one document and one resource, so counting them does
// not tell it apart from a plain manifest. It used to reach the apply step,
// which refused the edit and made the whole run fail.
func TestPrepareResourcesToFix_ListWithSingleItem(t *testing.T) {
	const pod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"api"}}`
	tests := []struct {
		name, file, content string
		wrapped             bool
	}{
		{"yaml List", "list.yaml", "apiVersion: v1\nkind: List\nitems:\n- " + pod + "\n", true},
		{"yaml typed list", "list.yaml", "apiVersion: v1\nkind: PodList\nitems:\n- " + pod + "\n", true},
		{"yaml sequence", "list.yaml", "- " + pod + "\n", true},
		{"json List", "list.json", `{"apiVersion":"v1","kind":"List","items":[` + pod + `]}`, true},
		{"json typed list", "list.json", `{"apiVersion":"v1","kind":"PodList","metadata":{},"items":[` + pod + `]}`, true},
		{"json typed list with a null name", "list.json", `{"apiVersion":"v1","kind":"PodList","metadata":{"name":null},"items":[` + pod + `]}`, true},
		{"yaml typed list with a null name", "list.yaml", "apiVersion: v1\nkind: PodList\nmetadata:\n  name: null\nitems:\n- " + pod + "\n", true},
		{"json array", "list.json", "[" + pod + "]", true},
		{"yaml plain manifest", "pod.yaml", pod + "\n", false},
		{"json plain manifest", "pod.json", pod, false},
		{"json named kind ending in List", "a.json", `{"apiVersion":"x.io/v1","kind":"AllowList","metadata":{"name":"api"}}`, false},
		{"json name repeated after a null", "a.json", `{"apiVersion":"x.io/v1","kind":"AllowList","metadata":{"name":null,"name":"api"}}`, false},
		{"json null repeated after a name", "a.json", `{"apiVersion":"x.io/v1","kind":"AllowList","metadata":{"name":"api","name":null}}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := writeManifest(t, dir, tt.file, tt.content)
			res := buildResource(t, dir, filepath.Base(manifest), "Pod", "api", 0)
			if strings.HasSuffix(tt.file, ".json") {
				res.Source.FileType = reporthandling.SourceTypeJson
			}
			h := newHandlerForResources(dir, []resourcesresults.Result{{
				ResourceID:  res.GetID(),
				RawResource: res,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
				},
			}}, nil, false)

			toFix := h.PrepareResourcesToFix(context.Background())

			if !tt.wrapped {
				assert.Len(t, toFix, 1)
				assert.Empty(t, h.UnfixedControls())
				return
			}
			assert.Empty(t, toFix, "a list must not reach the apply step")
			require.Len(t, h.UnfixedControls(), 1)
			assert.Contains(t, h.UnfixedControls()[0].Reason, "item of a list")
		})
	}
}

// TestPrepareResourcesToFix_MultiDocumentYamlIsUnaffected keeps the guard from
// over-reaching: each YAML document is a resource in its own right.
func TestPrepareResourcesToFix_MultiDocumentYamlIsUnaffected(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "multi.yaml", "kind: Pod\n---\nkind: Pod\n")
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 2)
	for i, name := range []string{"api", "web"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		res.Source.FileType = reporthandling.SourceTypeYaml
		results = append(results, resourcesresults.Result{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
			},
		})
	}

	h := newHandlerForResources(dir, results, nil, false)

	assert.Len(t, h.PrepareResourcesToFix(context.Background()), 2)
}

// TestPrepareResourcesToFix_YamlListIsNotRewritten covers the same wrapper in
// YAML. One document, several resources: their fix paths resolve against the
// List rather than the workloads, so the file is left alone.
func TestPrepareResourcesToFix_YamlListIsNotRewritten(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "list.yaml", "apiVersion: v1\nkind: List\nitems:\n  - kind: Pod\n  - kind: Pod\n")
	rel, _ := filepath.Rel(dir, manifest)

	results := make([]resourcesresults.Result, 0, 2)
	for i, name := range []string{"api", "web"} {
		res := buildResource(t, dir, rel, "Pod", name, i)
		res.Source.FileType = reporthandling.SourceTypeYaml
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

	assert.Empty(t, toFix)
	require.NotEmpty(t, h.UnfixedControls())
	assert.Contains(t, h.UnfixedControls()[0].Reason, "several resources in one document")
}

// TestPrepareResourcesToFix_ListWithStandaloneDocument verifies that a kind: List
// in one document does not cause standalone resources in separate documents of
// the same file to be skipped (#6509).
func TestPrepareResourcesToFix_ListWithStandaloneDocument(t *testing.T) {
	dir := t.TempDir()
	content := strings.Join([]string{
		"apiVersion: v1",
		"kind: List",
		"items:",
		"- apiVersion: v1",
		"  kind: Pod",
		"  metadata:",
		"    name: a",
		"- apiVersion: v1",
		"  kind: Pod",
		"  metadata:",
		"    name: b",
		"---",
		"apiVersion: apps/v1",
		"kind: Pod",
		"metadata:",
		"  name: c",
		"  namespace: default",
	}, "\n") + "\n"
	manifest := writeManifest(t, dir, "mixed.yaml", content)
	rel, _ := filepath.Rel(dir, manifest)

	podA := buildResource(t, dir, rel, "Pod", "a", 0)
	podA.Source.FileType = reporthandling.SourceTypeYaml
	podB := buildResource(t, dir, rel, "Pod", "b", 1)
	podB.Source.FileType = reporthandling.SourceTypeYaml
	podC := buildResource(t, dir, rel, "Pod", "c", 2)
	podC.Source.FileType = reporthandling.SourceTypeYaml

	results := make([]resourcesresults.Result, 0, 3)
	for _, res := range []*reporthandling.Resource{podA, podB, podC} {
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
	assert.Equal(t, 2, toFix[0].DocumentIndex)
	assert.Equal(t, podC.GetID(), toFix[0].Resource.GetID())
	require.Len(t, h.UnfixedControls(), 2)
	for _, u := range h.UnfixedControls() {
		assert.Contains(t, u.Reason, "several resources in one document")
	}

	patched, _, err := YAMLTreeEditor{}.ApplyFixes(context.Background(), content, toFix)
	require.NoError(t, err)
	assert.Contains(t, patched, "kind: List")
	assert.Contains(t, patched, "privileged: false")
}

// TestPrepareResourcesToFix_TypedListWithInheritedMetaAndStandaloneDocument
// verifies the loader-to-apply flow when a v1/PodList contains items that omit
// kind/apiVersion (inherited from the PodList envelope) followed by a standalone Pod.
func TestPrepareResourcesToFix_TypedListWithInheritedMetaAndStandaloneDocument(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	content := strings.Join([]string{
		"apiVersion: v1",
		"kind: PodList",
		"items:",
		"- metadata:",
		"    name: a",
		"    namespace: default",
		"  spec:",
		"    containers:",
		"    - name: c",
		"      image: nginx",
		"- metadata:",
		"    name: b",
		"    namespace: default",
		"  spec:",
		"    containers:",
		"    - name: c",
		"      image: nginx",
		"---",
		"apiVersion: v1",
		"kind: Pod",
		"metadata:",
		"  name: c",
		"  namespace: default",
		"spec:",
		"  containers:",
		"  - name: c",
		"    image: nginx",
	}, "\n") + "\n"
	manifest := writeManifest(t, dir, "typed_mixed.yaml", content)
	rel, err := filepath.Rel(dir, manifest)
	require.NoError(t, err)

	loaded, _, err := cautils.LoadResourcesFromFiles(ctx, manifest, dir, nil)
	require.NoError(t, err)
	require.Len(t, loaded[manifest], 3)

	results := make([]resourcesresults.Result, 0, len(loaded[manifest]))
	for i, workload := range loaded[manifest] {
		res := reporthandling.NewResource(workload.GetObject())
		res.Source = &reporthandling.Source{
			Path:         dir,
			RelativePath: fmt.Sprintf("%s:%d", rel, i),
			FileType:     reporthandling.SourceTypeYaml,
		}
		results = append(results, resourcesresults.Result{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.containers[0].securityContext.privileged", "false")),
			},
		})
	}

	h := newHandlerForResources(dir, results, nil, false)
	toFix := h.PrepareResourcesToFix(ctx)

	require.Len(t, toFix, 1)
	assert.Equal(t, 2, toFix[0].DocumentIndex)
	assert.Equal(t, "c", toFix[0].Resource.GetName())
	require.Len(t, h.UnfixedControls(), 2)

	patched, _, err := YAMLTreeEditor{}.ApplyFixes(ctx, content, toFix)
	require.NoError(t, err)
	assert.Contains(t, patched, "kind: PodList")
	assert.Contains(t, patched, "privileged: false")
}

// TestPrepareResourcesToFix_ListWithOneFixableChild covers a wrapper whose other
// members produced no fixes. Counting only the fixable resources would see one
// resource, miss the wrapper and write its fix paths to the List.
func TestPrepareResourcesToFix_ListWithOneFixableChild(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "list.json", `{"apiVersion":"v1","kind":"List","items":[]}`)
	rel, _ := filepath.Rel(dir, manifest)

	failing := buildResource(t, dir, rel, "Pod", "bad", 0)
	failing.Source.FileType = reporthandling.SourceTypeJson
	passing := buildResource(t, dir, rel, "ConfigMap", "cfg", 1)
	passing.Source.FileType = reporthandling.SourceTypeJson

	h := newHandlerForResources(dir, []resourcesresults.Result{
		{
			ResourceID:  failing.GetID(),
			RawResource: failing,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0057", "Privileged", failedRuleWithFix("spec.privileged", "false")),
			},
		},
	}, nil, false)
	h.reportObj.Resources = append(h.reportObj.Resources, *failing, *passing)

	toFix := h.PrepareResourcesToFix(context.Background())

	assert.Empty(t, toFix, "the wrapper must be detected from every scanned resource, not only the fixable ones")
	assert.Zero(t, h.FixedControlsCount(), "a withdrawn resource must give back its fixed tally")
	require.NotEmpty(t, h.UnfixedControls())
	assert.Equal(t, "C-0057", h.UnfixedControls()[0].ControlID)
	assert.Equal(t, "Privileged", h.UnfixedControls()[0].ControlName)
	assert.Contains(t, h.UnfixedControls()[0].Reason, "several resources in one document")
}
