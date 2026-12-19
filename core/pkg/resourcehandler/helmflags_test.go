package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helm rendering flags only affect a rendered Helm chart. A scan whose input
// has none warns, instead of reporting the plain manifests as if the overrides
// had applied.
func TestGetResourcesWarnsHelmFlagsWithoutChart(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "app.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"), 0o600))
	chartDir := filepath.Join(root, "chart")
	require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 0.1.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("name: default\nenabled: true\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "configmap.yaml"), []byte("{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.name }}\n{{- end }}\n"), 0o600))

	const warning = "Helm flags have no effect, as no Helm chart was rendered from the scan input: "
	for _, tc := range []struct {
		name        string
		input       string
		scanInfo    cautils.ScanInfo
		wantWarning string
		wantName    string
	}{
		{name: "--set on a plain manifest", input: manifest, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}}, wantWarning: warning + "--set\n", wantName: "settings"},
		{name: "several flags on a plain manifest", input: manifest, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}, HelmReleaseName: "r", HelmKubeVersion: "1.31"}, wantWarning: warning + "--set, --release-name, --kube-version\n", wantName: "settings"},
		{name: "--set on a chart", input: chartDir, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}}, wantName: "override"},
		{name: "--set leaves a chart next to a manifest no resources", input: root, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"enabled=false"}}, wantName: "settings"},
		{name: "no Helm flags", input: manifest, wantName: "settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logFile, err := os.Create(filepath.Join(t.TempDir(), "log"))
			require.NoError(t, err)
			prev := logger.L().GetWriter()
			logger.L().SetWriter(logFile)
			t.Cleanup(func() { logger.L().SetWriter(prev); _ = logFile.Close() })

			framework := *mockFramework("test-framework", []reporthandling.Control{
				mockControl("test-control", []reporthandling.PolicyRule{
					mockRule("test-rule", []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"configmaps"}}}, ""),
				}),
			})
			scanInfo := tc.scanInfo
			scanInfo.InputPatterns = []string{tc.input}
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, &scanInfo, nil)

			_, allResources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, &scanInfo)
			require.NoError(t, err)
			var names []string
			for _, r := range allResources {
				names = append(names, r.GetName())
			}
			assert.Equal(t, []string{tc.wantName}, names)

			require.NoError(t, logFile.Sync())
			out, err := os.ReadFile(logFile.Name())
			require.NoError(t, err)
			if tc.wantWarning != "" {
				assert.Contains(t, string(out), tc.wantWarning)
			} else {
				assert.NotContains(t, string(out), warning)
			}
		})
	}
}
