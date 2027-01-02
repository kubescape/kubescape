package configurationprinter

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failedCtrl is a tiny helper that returns a ControlSummary that the rendering
// code will treat as a failing control belonging to the given category /
// sub-category.
func failedCtrl(id, name, catID, catName, subCatID, subCatName string) reportsummary.ControlSummary {
	cat := &reporthandling.Category{ID: catID, Name: catName}
	if subCatID != "" {
		cat.SubCategory = &reporthandling.SubCategory{ID: subCatID, Name: subCatName}
	}
	return reportsummary.ControlSummary{
		ControlID: id,
		Name:      name,
		Status:    apis.StatusFailed,
		StatusCounters: reportsummary.StatusCounters{
			FailedResources: 1,
		},
		Category: cat,
	}
}

func TestBucketControlsByCategory_UsesControlOwnCategory(t *testing.T) {
	// Two controls whose IDs are NOT in any legacy hardcoded allowlist; the
	// previous implementation dropped both. They carry valid category metadata
	// so the new bucketing function must surface them.
	c270 := failedCtrl("C-0270", "Ensure CPU limits are set", "Cat-5", "Workload", "Cat-7", "Resource management")
	c260 := failedCtrl("C-0260", "Missing network policy", "Cat-4", "Network", "", "")
	sd := reportsummary.SummaryDetails{
		Controls: map[string]reportsummary.ControlSummary{
			"C-0270": c270,
			"C-0260": c260,
		},
	}

	got := bucketControlsByCategory(sd.ListControls())

	if _, ok := got["Cat-7"]; !ok {
		t.Errorf("expected sub-category Cat-7 (resource management) to be bucketed, got keys: %v", keys(got))
	}
	if _, ok := got["Cat-4"]; !ok {
		t.Errorf("expected top-level Cat-4 (network) to be bucketed, got keys: %v", keys(got))
	}
	if got["Cat-7"].CategoryName != "Resource management" {
		t.Errorf("expected sub-category name to be used, got %q", got["Cat-7"].CategoryName)
	}
}

func TestBucketControlsByCategory_NilCategoryIsBucketedAsOther(t *testing.T) {
	sd := reportsummary.SummaryDetails{
		Controls: map[string]reportsummary.ControlSummary{
			"C-1": {ControlID: "C-1", Status: apis.StatusFailed},
		},
	}
	got := bucketControlsByCategory(sd.ListControls())
	if len(got) != 1 || got[otherCategoryID].CategoryName != otherCategoryName || len(got[otherCategoryID].controlSummaries) != 1 {
		t.Errorf("expected the control to be bucketed under %q, got %v", otherCategoryName, got)
	}
	if got[otherCategoryID].Status != apis.StatusFailed {
		t.Errorf("expected a failed control to fail its bucket, got %q", got[otherCategoryID].Status)
	}
}

// A failed control without a category used to be dropped, and a path scan where
// it was the only failure reported "All controls passed".
func TestPrintCategoriesTables_ShowsFailedControlWithoutCategory(t *testing.T) {
	passed := failedCtrl("C-0013", "Non-root containers", "Cat-5", "Workload", "", "")
	passed.Status = apis.StatusPassed
	passed.StatusCounters = reportsummary.StatusCounters{PassedResources: 1}
	uncategorized := failedCtrl("C-0263", "Ingress uses TLS", "", "", "", "")
	uncategorized.Category = nil
	sd := &reportsummary.SummaryDetails{Controls: map[string]reportsummary.ControlSummary{
		"C-0013": passed,
		"C-0263": uncategorized,
	}}

	printers := map[string]TablePrinter{
		"repo":     NewRepoPrinter([]string{"ingress.yaml"}),
		"cluster":  NewClusterPrinter(),
		"workload": NewWorkloadPrinter(),
	}
	for name, printer := range printers {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			printer.PrintCategoriesTables(&buf, sd, nil)
			assert.Contains(t, buf.String(), otherCategoryName)
			assert.Contains(t, buf.String(), "Ingress uses TLS")
			assert.NotContains(t, buf.String(), "All controls passed")
		})
	}
}

func TestCategoryRenderOrder_PreservesPreferredAndAppendsExtras(t *testing.T) {
	categories := map[string]CategoryControls{
		"Cat-1":   {},
		"Cat-99":  {},
		"Cat-2":   {},
		"Cat-3":   {},
		"Cat-XYZ": {},
	}
	got := categoryRenderOrder([]string{"Cat-1", "Cat-2", "Cat-3"}, categories)
	want := []string{"Cat-1", "Cat-2", "Cat-3", "Cat-99", "Cat-XYZ"}
	if !equalStrings(got, want) {
		t.Errorf("expected order %v, got %v", want, got)
	}
}

func TestCategoryRenderOrder_SkipsMissingPreferred(t *testing.T) {
	categories := map[string]CategoryControls{
		"Cat-2": {},
		"Cat-7": {},
	}
	got := categoryRenderOrder([]string{"Cat-1", "Cat-2", "Cat-3"}, categories)
	want := []string{"Cat-2", "Cat-7"}
	if !equalStrings(got, want) {
		t.Errorf("expected order %v, got %v", want, got)
	}
}

// End-to-end-ish: render the repo printer against a SummaryDetails that
// reproduces the bug scenario (C-0270 in resource-management, an upstream
// addition past the August-2023 allowlist) and assert the rendered output
// includes the control. Before the fix this fails because the control is
// silently dropped at the rendering layer.
func TestRepoPrinter_RendersControlsBeyondLegacyAllowlist(t *testing.T) {
	ctrls := map[string]reportsummary.ControlSummary{
		"C-0270": failedCtrl("C-0270", "Ensure CPU limits are set", "Cat-5", "Workload", "Cat-7", "Resource management"),
		"C-0260": failedCtrl("C-0260", "Missing network policy", "Cat-4", "Network", "", ""),
		"C-0013": failedCtrl("C-0013", "Non-root containers", "Cat-5", "Workload", "", ""),
	}
	sd := &reportsummary.SummaryDetails{Controls: ctrls}

	var buf bytes.Buffer
	NewRepoPrinter([]string{"/tmp/chart-test"}).PrintCategoriesTables(&buf, sd, nil)
	out := buf.String()

	for _, want := range []string{
		"Ensure CPU limits are set", // C-0270, was previously dropped
		"Missing network policy",    // C-0260
		"Non-root containers",       // C-0013, was already in the legacy allowlist
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected rendered output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestWorkloadPrinter_RendersControlsBeyondLegacyAllowlist(t *testing.T) {
	ctrls := map[string]reportsummary.ControlSummary{
		"C-0270": failedCtrl("C-0270", "Ensure CPU limits are set", "Cat-5", "Workload", "Cat-7", "Resource management"),
		"C-0271": failedCtrl("C-0271", "Ensure memory limits are set", "Cat-5", "Workload", "Cat-7", "Resource management"),
	}
	sd := &reportsummary.SummaryDetails{Controls: ctrls}

	var buf bytes.Buffer
	NewWorkloadPrinter().PrintCategoriesTables(&buf, sd, nil)
	out := buf.String()

	for _, want := range []string{"Ensure CPU limits are set", "Ensure memory limits are set"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected rendered output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestClusterPrinter_RendersControlsInUnknownCategory(t *testing.T) {
	// A control sitting in a brand-new category that isn't part of any
	// preferred-order list. It must still surface in the output.
	ctrls := map[string]reportsummary.ControlSummary{
		"C-9999": failedCtrl("C-9999", "Brand new control", "Cat-NEW", "New category", "", ""),
	}
	sd := &reportsummary.SummaryDetails{Controls: ctrls}

	var buf bytes.Buffer
	NewClusterPrinter().PrintCategoriesTables(&buf, sd, nil)
	out := buf.String()

	if !strings.Contains(out, "Brand new control") {
		t.Errorf("expected unknown-category control to be rendered, got:\n%s", out)
	}
}

func keys(m map[string]CategoryControls) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestCategoryPrintersAndHelpers_NilSafety(t *testing.T) {
	var buf bytes.Buffer

	// Category table printers: test each nil guard independently (summaryDetails, writer, receiver)
	nonNilSummary := &reportsummary.SummaryDetails{}
	assert.NotPanics(t, func() {
		NewClusterPrinter().PrintCategoriesTables(&buf, nil, nil)
		assert.Empty(t, buf.String())
		NewClusterPrinter().PrintCategoriesTables(nil, nonNilSummary, nil)
		var cp *ClusterPrinter
		cp.PrintCategoriesTables(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
		cp.PrintSummaryTable(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
	})
	assert.NotPanics(t, func() {
		NewRepoPrinter(nil).PrintCategoriesTables(&buf, nil, nil)
		assert.Empty(t, buf.String())
		NewRepoPrinter(nil).PrintCategoriesTables(nil, nonNilSummary, nil)
		var rp *RepoPrinter
		rp.PrintCategoriesTables(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
		rp.PrintSummaryTable(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
	})
	assert.NotPanics(t, func() {
		NewWorkloadPrinter().PrintCategoriesTables(&buf, nil, nil)
		assert.Empty(t, buf.String())
		NewWorkloadPrinter().PrintCategoriesTables(nil, nonNilSummary, nil)
		var wp *WorkloadPrinter
		wp.PrintCategoriesTables(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
		wp.PrintSummaryTable(&buf, nonNilSummary, nil)
		assert.Empty(t, buf.String())
	})

	// Helpers with nil controlSummary
	assert.NotPanics(t, func() {
		assert.Nil(t, generateCategoryStatusRow(nil))
	})
	assert.NotPanics(t, func() {
		assert.Equal(t, "", getDocsForControl(nil))
	})
	assert.NotPanics(t, func() {
		assert.Equal(t, "", getRunCommandForControl(nil))
	})

	// ControlSummary with nil Status and nil NumberOfResources
	ctrlWithNilStatusAndResources := &reportsummary.ControlSummary{}
	assert.NotPanics(t, func() {
		assert.Nil(t, generateCategoryStatusRow(ctrlWithNilStatusAndResources))
	})
	assert.NotPanics(t, func() {
		row := NewClusterPrinter().generateCountingCategoryRow(nil)
		assert.Equal(t, table.Row{}, row)
	})
	assert.NotPanics(t, func() {
		row := NewClusterPrinter().generateCountingCategoryRow(ctrlWithNilStatusAndResources)
		assert.Equal(t, "0", row[1])
	})
	ctrlWithNilResources := &mockNilResourcesControlSummary{}
	assert.NotPanics(t, func() {
		row := NewClusterPrinter().generateCountingCategoryRow(ctrlWithNilResources)
		assert.Equal(t, "0", row[1])
	})
	assert.NotPanics(t, func() {
		row := NewRepoPrinter(nil).generateCountingCategoryRow(nil, nil)
		assert.Equal(t, table.Row{}, row)
	})
	assert.NotPanics(t, func() {
		row := NewRepoPrinter(nil).generateCountingCategoryRow(ctrlWithNilStatusAndResources, nil)
		assert.Equal(t, "0", row[1])
	})
	assert.NotPanics(t, func() {
		row := NewRepoPrinter(nil).generateCountingCategoryRow(ctrlWithNilResources, nil)
		assert.Equal(t, "0", row[1])
	})

	// Slice with nil elements and uninitialized controls
	mixedControls := []reportsummary.IControlSummary{nil, ctrlWithNilStatusAndResources}
	assert.NotPanics(t, func() {
		sortControlSummaries(mixedControls)
	})
	assert.NotPanics(t, func() {
		bucketControlsByCategory(mixedControls)
	})
	assert.NotPanics(t, func() {
		mapCategoryToSummary(mixedControls, map[string]string{"C-1": "cat"})
	})
}

func TestSortControlSummaries_DeterministicTieBreaking(t *testing.T) {
	c1 := failedCtrl("C-0020", "Same Name", "Cat-1", "Cat", "", "")
	c2 := failedCtrl("C-0010", "Same Name", "Cat-1", "Cat", "", "")
	ctrls := []reportsummary.IControlSummary{&c1, &c2}
	sortControlSummaries(ctrls)
	assert.Equal(t, "C-0010", ctrls[0].GetID())
	assert.Equal(t, "C-0020", ctrls[1].GetID())
}

func TestCategoryRenderOrder_OtherLast(t *testing.T) {
	categories := map[string]CategoryControls{
		"Cat-1": {}, "Cat-2": {}, "A-custom": {}, "Z-custom": {}, otherCategoryID: {},
	}
	got := categoryRenderOrder([]string{"Cat-2", "Cat-1"}, categories)
	t.Logf("category order: %v", got)
	assert.Equal(t, []string{"Cat-2", "Cat-1", "A-custom", "Z-custom", otherCategoryID}, got)
}

func TestPrintCategoriesTables_OmitsUnsupportedCustomRuleGuidance(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "require-owner.rego")
	require.NoError(t, os.WriteFile(policy, []byte("package armo_builtins\n\nimport rego.v1\n\ndeny contains msg if {\n not input.metadata.labels.owner\n msg := \"set an owner label\"\n}\n"), 0600))
	framework, err := getter.LoadCustomRules(policy)
	require.NoError(t, err)
	require.Len(t, framework.Controls, 1)
	ctrl := failedCtrl(framework.Controls[0].ControlID, "Require owner label", "", "", "", "")
	ctrl.Category = nil
	sd := &reportsummary.SummaryDetails{Controls: map[string]reportsummary.ControlSummary{ctrl.ControlID: ctrl}}
	for _, tc := range []struct {
		name    string
		printer TablePrinter
	}{
		{"repo", NewRepoPrinter([]string{"deployment.yaml"})},
		{"cluster", NewClusterPrinter()},
		{"workload", NewWorkloadPrinter()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			tc.printer.PrintCategoriesTables(&out, sd, nil)
			t.Logf("rendered:\n%s", out.String())
			assert.Contains(t, out.String(), ctrl.Name)
			assert.NotContains(t, out.String(), "scan control "+ctrl.ControlID)
			assert.NotContains(t, out.String(), docsPrefix+"/"+ctrl.ControlID)
			assert.NotContains(t, out.String(), "Rerun this scan")
		})
	}
}

func TestGenerateTableNextSteps_PreservesBuiltInControlGuidance(t *testing.T) {
	ctrl := failedCtrl("C-0016", "Built-in control", "", "", "", "")
	input := []string{"deployment.yaml"}
	assert.Equal(t, "$ kubescape scan control C-0016 deployment.yaml -v", NewRepoPrinter(input).generateTableNextSteps(&ctrl, input))
	assert.Equal(t, scanControlPrefix+" C-0016 -v", NewClusterPrinter().generateTableNextSteps(&ctrl))
}

// Without any evaluated control, a green "All controls passed" would hide that
// nothing was checked, e.g. when --include-controls names no applicable control.
func TestRepoPrinter_NoControlsIsNotAPass(t *testing.T) {
	var buf bytes.Buffer
	NewRepoPrinter([]string{"pod.yaml"}).PrintCategoriesTables(&buf, &reportsummary.SummaryDetails{}, nil)
	assert.Contains(t, buf.String(), "No controls were evaluated")
	assert.NotContains(t, buf.String(), "All controls passed")
}
