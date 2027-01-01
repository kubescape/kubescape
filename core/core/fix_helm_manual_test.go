package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildHelmReportWithFixPaths is buildFixableHelmReport with its one rule
// suggesting the given edits instead.
func buildHelmReportWithFixPaths(t *testing.T, dir string, fixPaths ...armotypes.FixPath) *reporthandlingv2.PostureReport {
	t.Helper()
	data, err := os.ReadFile(buildFixableHelmReport(t, dir))
	require.NoError(t, err)
	report := &reporthandlingv2.PostureReport{}
	require.NoError(t, json.Unmarshal(data, report))

	paths := make([]armotypes.PosturePaths, 0, len(fixPaths))
	for _, fp := range fixPaths {
		paths = append(paths, armotypes.PosturePaths{FixPath: fp})
	}
	report.Results[0].AssociatedControls[0].ResourceAssociatedRules[0].Paths = paths
	return report
}

// A Helm resource whose only suggested edit needs a value from the user used to
// be dropped altogether under --skip-user-values: "No issues to fix."
func TestFix_HelmPlaceholderOnlyResourceKeepsManualGuidance(t *testing.T) {
	dir := t.TempDir()
	report := buildHelmReportWithFixPaths(t, dir, armotypes.FixPath{Path: "spec.externalName", Value: "YOUR_EXTERNAL_NAME"})
	reportPath := writeReportFile(t, dir, report)
	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, SkipUserValues: true, NoConfirm: true}))

	logs := readLog()
	assert.Contains(t, logs, "Chart: demo-chart")
	assert.Contains(t, logs, "Template: templates/service.yaml")
	assert.Contains(t, logs, "spec.externalName = YOUR_EXTERNAL_NAME")
	assert.Contains(t, logs, ".Values.service.type")
	assert.Contains(t, logs, onlyManualHelmFixes)
	assert.NotContains(t, logs, noResourcesToFix)
}

func TestFix_HelmPlaceholderOnlyResourceExportsNothing(t *testing.T) {
	dir := t.TempDir()
	report := buildHelmReportWithFixPaths(t, dir, armotypes.FixPath{Path: "spec.externalName", Value: "YOUR_EXTERNAL_NAME"})
	reportPath := writeReportFile(t, dir, report)
	valuesFile := filepath.Join(t.TempDir(), "values-fix.yaml")
	kustomizeDir := filepath.Join(t.TempDir(), "kustomize")
	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, SkipUserValues: true, NoConfirm: true, HelmValuesFile: valuesFile, KustomizeDir: kustomizeDir})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "the report holds no fixes to export")
	assert.NoFileExists(t, valuesFile)
	assert.NoDirExists(t, kustomizeDir)
	assert.Contains(t, readLog(), "spec.externalName = YOUR_EXTERNAL_NAME", "the guidance is printed even when the export is refused")
}

func TestFix_HelmMixedFixPathsExportOnlyKnownValues(t *testing.T) {
	dir := t.TempDir()
	report := buildHelmReportWithFixPaths(t, dir,
		armotypes.FixPath{Path: "spec.type", Value: "NodePort"},
		armotypes.FixPath{Path: "spec.externalName", Value: "YOUR_EXTERNAL_NAME"},
	)

	// A value is only written when its .Values key matches two trailing segments.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("spec:\n  type: ClusterIP\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "service.yaml"),
		[]byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: demo-service\n  namespace: default\n  labels:\n    app: demo\nspec:\n  type: {{ .Values.spec.type }}\n  ports:\n  - port: 80\n"), 0600))
	report.Resources[0].Source.HelmValuesPaths = []string{"spec.type"}

	// A placeholder-only resource from another chart must not make the export
	// look like it spans two charts.
	other := report.Resources[0]
	otherSource := *other.Source
	otherSource.HelmPath = t.TempDir()
	otherSource.HelmChartName = "other-chart"
	other.Source = &otherSource
	other.Object = map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "other", "namespace": "default"}}
	other.ResourceID = ""
	other.ResourceID = other.GetID()
	otherData, err := json.Marshal(report.Results[0])
	require.NoError(t, err)
	otherResult := resourcesresults.Result{} // a deep copy, so Results[0] keeps its own paths
	require.NoError(t, json.Unmarshal(otherData, &otherResult))
	otherResult.ResourceID = other.ResourceID
	otherResult.AssociatedControls[0].ResourceAssociatedRules[0].Paths = []armotypes.PosturePaths{
		{FixPath: armotypes.FixPath{Path: "spec.externalName", Value: "YOUR_EXTERNAL_NAME"}},
	}
	report.Resources = append(report.Resources, other)
	report.Results = append(report.Results, otherResult)

	reportPath := writeReportFile(t, dir, report)
	valuesFile := filepath.Join(t.TempDir(), "values-fix.yaml")
	kustomizeDir := filepath.Join(t.TempDir(), "kustomize")
	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, SkipUserValues: true, NoConfirm: true, HelmValuesFile: valuesFile, KustomizeDir: kustomizeDir}))

	files, err := os.ReadDir(kustomizeDir)
	require.NoError(t, err)
	var kustomized strings.Builder
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(kustomizeDir, f.Name()))
		require.NoError(t, err)
		kustomized.Write(data)
	}
	assert.Contains(t, kustomized.String(), "NodePort")
	assert.NotContains(t, kustomized.String(), "YOUR_EXTERNAL_NAME")

	written, err := os.ReadFile(valuesFile)
	require.NoError(t, err)
	assert.Contains(t, string(written), "type: NodePort")
	assert.NotContains(t, string(written), "YOUR_EXTERNAL_NAME")

	logs := readLog()
	assert.Contains(t, logs, "spec.type = NodePort")
	assert.Contains(t, logs, "spec.externalName = YOUR_EXTERNAL_NAME")
	assert.Contains(t, logs, "Chart: other-chart")
}

func TestFix_HelmManualOnlyWarnsAboutEarlierKustomizeFiles(t *testing.T) {
	dir := t.TempDir()
	report := buildHelmReportWithFixPaths(t, dir, armotypes.FixPath{Path: "spec.externalName", Value: "YOUR_EXTERNAL_NAME"})
	reportPath := writeReportFile(t, dir, report)
	kustomizeDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(kustomizeDir, "kustomization.yaml"), []byte("resources: []\n"), 0600))
	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, SkipUserValues: true, NoConfirm: true, KustomizeDir: kustomizeDir}))

	assert.Contains(t, readLog(), "nothing was written to "+kustomizeDir+"; the files already there are not from this run")
}
