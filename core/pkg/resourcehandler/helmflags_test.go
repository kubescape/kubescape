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

	// The chart renders, but the invalid root Terraform file fails the input.
	brokenDir := filepath.Join(t.TempDir(), "broken")
	require.NoError(t, os.CopyFS(filepath.Join(brokenDir, "chart"), os.DirFS(chartDir)))
	require.NoError(t, os.WriteFile(filepath.Join(brokenDir, "main.tf"), []byte("resource \"kubernetes_config_map\" {\n"), 0o600))

	const warning = "Helm flags have no effect, as no Helm chart was rendered from the scan input: "
	for _, tc := range []struct {
		name        string
		inputs      []string
		wantSkipped string
		scanInfo    cautils.ScanInfo
		wantWarning string
		wantName    string
	}{
		{name: "--set on a plain manifest", inputs: []string{manifest}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}}, wantWarning: warning + "--set\n", wantName: "settings"},
		{name: "several flags on a plain manifest", inputs: []string{manifest}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}, HelmReleaseName: "r", HelmKubeVersion: "1.31"}, wantWarning: warning + "--set, --release-name, --kube-version\n", wantName: "settings"},
		{name: "--set on a chart", inputs: []string{chartDir}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}}, wantName: "override"},
		{name: "--set leaves a chart next to a manifest no resources", inputs: []string{root}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"enabled=false"}}, wantName: "settings"},
		{name: "--set on a skipped input with a chart and a plain manifest", inputs: []string{brokenDir, manifest}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=override"}}, wantWarning: warning + "--set\n", wantName: "settings", wantSkipped: brokenDir},
		{name: "--set leaves a chart input no resources beside a manifest input", inputs: []string{chartDir, manifest}, scanInfo: cautils.ScanInfo{HelmSetValues: []string{"enabled=false"}}, wantName: "settings"},
		{name: "no Helm flags", inputs: []string{manifest}, wantName: "settings"},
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
			scanInfo.InputPatterns = tc.inputs
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, &scanInfo, nil)

			_, allResources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, &scanInfo)
			require.NoError(t, err)
			var names []string
			for _, r := range allResources {
				names = append(names, r.GetName())
			}
			assert.Equal(t, []string{tc.wantName}, names)
			if tc.wantSkipped != "" {
				var skipped []string
				for _, s := range session.SkippedManifests {
					skipped = append(skipped, s.Path)
				}
				assert.Contains(t, skipped, tc.wantSkipped)
			}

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

func TestGetResourcesKustomizeHelmPrecedenceAndUnusedFlags(t *testing.T) {
	installFakeHelm(t)

	root := t.TempDir()
	kustomizeDir := filepath.Join(root, "kustomize")
	ownedChart := filepath.Join(kustomizeDir, "charts", "owned")
	require.NoError(t, os.MkdirAll(filepath.Join(ownedChart, "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ownedChart, "Chart.yaml"), []byte("apiVersion: v2\nname: owned\nversion: 0.1.0\n"), 0o600))
	// Use the same default ConfigMap name ("owned") as Kustomize's releaseName so
	// an unexcluded standalone render would produce an equivalent resource.
	require.NoError(t, os.WriteFile(filepath.Join(ownedChart, "values.yaml"), []byte("ownedName: owned\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(ownedChart, "templates", "configmap.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.ownedName }}\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(kustomizeDir, "chart-generator.yaml"), []byte(`apiVersion: builtin
kind: HelmChartInflationGenerator
metadata:
  name: owned
name: owned
releaseName: owned
`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(kustomizeDir, "kustomization.yaml"), []byte(`apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
generators:
  - chart-generator.yaml
`), 0o600))

	standaloneDir := filepath.Join(root, "standalone")
	require.NoError(t, os.MkdirAll(filepath.Join(standaloneDir, "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(standaloneDir, "Chart.yaml"), []byte("apiVersion: v2\nname: standalone\nversion: 0.1.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(standaloneDir, "values.yaml"), []byte("name: standalone-default\nenabled: true\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(standaloneDir, "templates", "configmap.yaml"), []byte("{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.name }}\n{{- end }}\n"), 0o600))
	valuesFile := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(valuesFile, []byte("name: from-values-file\n"), 0o600))

	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"configmaps"}}}, ""),
		}),
	})

	for _, tc := range []struct {
		name           string
		inputs         []string
		scanInfo       cautils.ScanInfo
		wantCounts     map[string]int
		wantSourceType map[string]string
		wantWarning    string
	}{
		{
			name:     "broad scan applies --set to standalone chart while Kustomize-owned chart keeps generator precedence",
			inputs:   []string{root},
			scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=standalone-override"}},
			wantCounts: map[string]int{
				"owned":               1,
				"standalone-override": 1,
			},
			wantSourceType: map[string]string{
				"owned":               reporthandling.SourceTypeKustomizeDirectory,
				"standalone-override": reporthandling.SourceTypeHelmChart,
			},
		},
		{
			name:     "standalone chart render does not suppress warning for --set targeting Kustomize-owned chart",
			inputs:   []string{root},
			scanInfo: cautils.ScanInfo{HelmSetValues: []string{"ownedName=override"}},
			wantCounts: map[string]int{
				"owned":              1,
				"standalone-default": 1,
			},
			wantSourceType: map[string]string{
				"owned":              reporthandling.SourceTypeKustomizeDirectory,
				"standalone-default": reporthandling.SourceTypeHelmChart,
			},
			wantWarning: "Helm flags have no effect on any rendered standalone Helm chart: --set\n",
		},
		{
			name:     "standalone chart render warns only for flags that were not applied",
			inputs:   []string{root},
			scanInfo: cautils.ScanInfo{HelmSetValues: []string{"name=standalone-override"}, HelmReleaseName: "unused-release"},
			wantCounts: map[string]int{
				"owned":               1,
				"standalone-override": 1,
			},
			wantWarning: "Helm flags have no effect on any rendered standalone Helm chart: --release-name\n",
		},
		{
			name:     "shadowed --values and --set interaction does not emit false unused warning",
			inputs:   []string{root},
			scanInfo: cautils.ScanInfo{HelmValueFiles: []string{valuesFile}, HelmSetValues: []string{"name=standalone-override"}},
			wantCounts: map[string]int{
				"owned":               1,
				"standalone-override": 1,
			},
			wantSourceType: map[string]string{
				"owned":               reporthandling.SourceTypeKustomizeDirectory,
				"standalone-override": reporthandling.SourceTypeHelmChart,
			},
		},
		{
			name:     "Kustomize-owned chart alone does not count as consuming standalone Helm flags",
			inputs:   []string{kustomizeDir},
			scanInfo: cautils.ScanInfo{HelmSetValues: []string{"ownedName=override"}},
			wantCounts: map[string]int{
				"owned": 1,
			},
			wantSourceType: map[string]string{
				"owned": reporthandling.SourceTypeKustomizeDirectory,
			},
			wantWarning: "Helm flags have no effect, as no Helm chart was rendered from the scan input: --set\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logFile, err := os.Create(filepath.Join(t.TempDir(), "log"))
			require.NoError(t, err)
			prev := logger.L().GetWriter()
			logger.L().SetWriter(logFile)
			t.Cleanup(func() { logger.L().SetWriter(prev); _ = logFile.Close() })

			scanInfo := tc.scanInfo
			scanInfo.InputPatterns = tc.inputs
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, &scanInfo, nil)

			_, allResources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, &scanInfo)
			require.NoError(t, err)

			counts := map[string]int{}
			sourceTypes := map[string]string{}
			for id, r := range allResources {
				counts[r.GetName()]++
				sourceTypes[r.GetName()] = session.ResourceSource[id].FileType
			}
			assert.Equal(t, tc.wantCounts, counts)
			for name, wantType := range tc.wantSourceType {
				assert.Equal(t, wantType, sourceTypes[name], "unexpected source type for %s", name)
			}

			require.NoError(t, logFile.Sync())
			out, err := os.ReadFile(logFile.Name())
			require.NoError(t, err)
			if tc.wantWarning != "" {
				assert.Contains(t, string(out), tc.wantWarning)
			} else {
				assert.NotContains(t, string(out), "Helm flags have no effect")
			}
		})
	}
}
