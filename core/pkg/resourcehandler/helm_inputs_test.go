package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadHelmPods(t *testing.T, dir string, inputs ...string) *cautils.OPASessionObj {
	t.Helper()
	patterns := make([]string, len(inputs))
	for i, input := range inputs {
		patterns[i] = filepath.Join(dir, input)
	}
	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{
				APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
			}}, ""),
		}),
	})
	scanInfo := &cautils.ScanInfo{InputPatterns: patterns}
	session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
	_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	session.AllResources = resources
	return session
}

// parseOptionalTrailingDocIndex mirrors sarifprinter.getDocIndex and
// fixhandler's document-index extraction (splitting on the last colon after
// VolumeName).
func parseOptionalTrailingDocIndex(workloadPath string) (int, bool) {
	vol := filepath.VolumeName(workloadPath)
	rest := workloadPath[len(vol):]
	colon := strings.LastIndex(rest, ":")
	if colon < 0 {
		return 0, false
	}
	idx, err := strconv.Atoi(rest[colon+1:])
	if err != nil {
		return 0, false
	}
	return idx, true
}

func TestGetResources_HelmChartAndSubchartRenderedByTwoInputs(t *testing.T) {
	writeChartFixture := func(t *testing.T, withStaticMultiDoc bool) string {
		t.Helper()
		dir := t.TempDir()
		template := `apiVersion: v1
kind: Pod
metadata:
  name: web-pod
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: {{ .Values.privileged }}
`
		files := map[string]string{
			"shop/Chart.yaml":                  "apiVersion: v2\nname: shop\nversion: 0.1.0\n",
			"shop/values.yaml":                 "web:\n  privileged: true\n",
			"shop/charts/web/Chart.yaml":       "apiVersion: v2\nname: web\nversion: 0.1.0\n",
			"shop/charts/web/values.yaml":      "privileged: false\n",
			"shop/charts/web/templates/p.yaml": template,
		}
		if withStaticMultiDoc {
			// A static template (no Go template actions) receives explicit
			// ":<docIndex>" suffixes from HelmChart.GetWorkloadsWithCapabilities.
			files["shop/charts/web/templates/static.yaml"] = `apiVersion: v1
kind: Pod
metadata:
  name: static-first
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: false
---
apiVersion: v1
kind: Pod
metadata:
  name: static-second
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: false
`
		}
		for rel, content := range files {
			full := filepath.Join(dir, rel)
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
			require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
		}
		return dir
	}

	type observedPod struct {
		chartName   string
		helmPath    string
		relPath     string
		privileged  bool
		docIndex    int
		hasDocIndex bool
	}

	inspect := func(t *testing.T, session *cautils.OPASessionObj) map[string]observedPod {
		t.Helper()
		out := make(map[string]observedPod, len(session.AllResources))
		for id, res := range session.AllResources {
			assert.Equal(t, id, res.GetID())
			src, ok := session.ResourceSource[id]
			require.True(t, ok, "missing source for resource %s", id)
			assert.Equal(t, reporthandling.SourceTypeHelmChart, src.FileType)

			lw, ok := res.(*localworkload.LocalWorkload)
			require.True(t, ok, "expected LocalWorkload for %s", id)
			docIdx, hasDocIdx := parseOptionalTrailingDocIndex(lw.GetPath())

			containers, err := workloadinterface.NewWorkloadObj(res.GetObject()).GetContainers()
			require.NoError(t, err)
			require.Len(t, containers, 1)
			priv := containers[0].SecurityContext != nil &&
				containers[0].SecurityContext.Privileged != nil &&
				*containers[0].SecurityContext.Privileged

			out[id] = observedPod{
				chartName:   src.HelmChartName,
				helmPath:    src.HelmPath,
				relPath:     filepath.ToSlash(src.RelativePath),
				privileged:  priv,
				docIndex:    docIdx,
				hasDocIndex: hasDocIdx,
			}
		}
		assert.Len(t, session.ResourceSource, len(session.AllResources))
		return out
	}

	t.Run("parent then subchart preserves both renders", func(t *testing.T) {
		dir := writeChartFixture(t, false)
		session := loadHelmPods(t, dir, "shop", filepath.Join("shop", "charts", "web"))
		pods := inspect(t, session)
		require.Len(t, pods, 2, "both parent and standalone subchart renders must be preserved")

		byChart := map[string]observedPod{}
		for _, p := range pods {
			byChart[p.chartName] = p
		}
		require.Contains(t, byChart, "shop")
		require.Contains(t, byChart, "web")
		assert.True(t, byChart["shop"].privileged, "parent chart override privileged=true must be preserved")
		assert.False(t, byChart["web"].privileged, "standalone subchart default privileged=false must be preserved")
		assert.False(t, byChart["shop"].hasDocIndex)
		assert.False(t, byChart["web"].hasDocIndex)
		assert.Equal(t, filepath.Join(dir, "shop"), byChart["shop"].helmPath)
		assert.Equal(t, filepath.Join(dir, "shop", "charts", "web"), byChart["web"].helmPath)
		assert.Equal(t, "charts/web/templates/p.yaml", byChart["shop"].relPath)
		assert.Equal(t, "charts/web/templates/p.yaml", byChart["web"].relPath)
	})

	t.Run("subchart then parent preserves both renders", func(t *testing.T) {
		dir := writeChartFixture(t, false)
		session := loadHelmPods(t, dir, filepath.Join("shop", "charts", "web"), "shop")
		pods := inspect(t, session)
		require.Len(t, pods, 2, "both standalone subchart and parent renders must be preserved regardless of input order")

		byChart := map[string]observedPod{}
		for _, p := range pods {
			byChart[p.chartName] = p
		}
		require.Contains(t, byChart, "shop")
		require.Contains(t, byChart, "web")
		assert.True(t, byChart["shop"].privileged)
		assert.False(t, byChart["web"].privileged)
		assert.False(t, byChart["shop"].hasDocIndex)
		assert.False(t, byChart["web"].hasDocIndex)
	})

	t.Run("same chart passed twice is still deduplicated", func(t *testing.T) {
		dir := writeChartFixture(t, false)
		session := loadHelmPods(t, dir, "shop", "shop")
		pods := inspect(t, session)
		require.Len(t, pods, 1, "identical renders from the same chart must stay deduplicated")
		for _, p := range pods {
			assert.Equal(t, "shop", p.chartName)
			assert.True(t, p.privileged)
		}
	})

	t.Run("static multi-document subchart template preserves exact document indices 0 and 1 across both charts", func(t *testing.T) {
		dir := writeChartFixture(t, true)
		session := loadHelmPods(t, dir, "shop", filepath.Join("shop", "charts", "web"))
		pods := inspect(t, session)
		require.Len(t, pods, 6, "all 6 rendered pods (templated + 2 static docs x 2 charts) must be preserved")

		type key struct {
			chart string
			name  string
		}
		seen := map[key]observedPod{}
		for id, p := range pods {
			seen[key{chart: p.chartName, name: session.AllResources[id].GetName()}] = p
		}
		for _, chart := range []string{"shop", "web"} {
			first := seen[key{chart, "static-first"}]
			second := seen[key{chart, "static-second"}]
			assert.True(t, first.hasDocIndex, "%s static-first must keep its document index", chart)
			assert.Equal(t, 0, first.docIndex, "%s static-first must keep document index 0 (not renumbered)", chart)
			assert.True(t, second.hasDocIndex, "%s static-second must keep its document index", chart)
			assert.Equal(t, 1, second.docIndex, "%s static-second must keep document index 1 (not renumbered)", chart)
		}
		assert.True(t, seen[key{"shop", "web-pod"}].privileged)
		assert.False(t, seen[key{"web", "web-pod"}].privileged)
	})
}

func TestHelmRenderDigest_OrderIndependentAndPreservesMultiplicity(t *testing.T) {
	newPod := func(privileged bool) *localworkload.LocalWorkload {
		return localworkload.NewLocalWorkload(map[string]any{
			"apiVersion":          "v1",
			"kind":                "Pod",
			localworkload.PathKey: "charts/web/templates/p.yaml",
			"metadata":            map[string]any{"name": "web-pod"},
			"spec": map[string]any{
				"containers": []any{
					map[string]any{
						"name":            "app",
						"image":           "nginx:1.25",
						"securityContext": map[string]any{"privileged": privileged},
					},
				},
			},
		})
	}

	src := reporthandling.Source{
		FileType:      reporthandling.SourceTypeHelmChart,
		HelmPath:      "/repo/shop",
		HelmChartName: "shop",
		RelativePath:  "charts/web/templates/p.yaml",
	}

	rAB := &helmRender{basePath: "charts/web/templates/p.yaml", workloads: []*localworkload.LocalWorkload{newPod(true), newPod(false)}}
	rBA := &helmRender{basePath: "charts/web/templates/p.yaml", workloads: []*localworkload.LocalWorkload{newPod(false), newPod(true)}}
	dAB, err := rAB.digest("/repo/shop", src)
	require.NoError(t, err)
	dBA, err := rBA.digest("/repo/shop", src)
	require.NoError(t, err)
	assert.Equal(t, dAB, dBA, "workload slice order must not change the render digest")

	rAAB := &helmRender{basePath: "charts/web/templates/p.yaml", workloads: []*localworkload.LocalWorkload{newPod(true), newPod(true), newPod(false)}}
	rABB := &helmRender{basePath: "charts/web/templates/p.yaml", workloads: []*localworkload.LocalWorkload{newPod(true), newPod(false), newPod(false)}}
	dAAB, err := rAAB.digest("/repo/shop", src)
	require.NoError(t, err)
	dABB, err := rABB.digest("/repo/shop", src)
	require.NoError(t, err)
	assert.NotEqual(t, dAB, dAAB, "duplicate entries must not be deduplicated in digest")
	assert.NotEqual(t, dAAB, dABB, "duplicate multiplicity must remain distinct")
}

func TestSeparateHelmRenders_RemoteCloneDistinctChartIDs(t *testing.T) {
	newRemotePod := func(image string) *localworkload.LocalWorkload {
		return localworkload.NewLocalWorkload(map[string]any{
			"apiVersion":          "v1",
			"kind":                "Pod",
			localworkload.PathKey: "templates/pod.yaml",
			"metadata":            map[string]any{"name": "app-pod"},
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": image}},
			},
		})
	}

	const repoURL = "https://github.com/example/monorepo"

	t.Run("distinct charts in one remote clone sharing HelmPath and HelmChartName stay separated", func(t *testing.T) {
		podA := newRemotePod("nginx:1.25")
		podB := newRemotePod("nginx:1.25")
		idA, idB := podA.GetID(), podB.GetID()
		require.Equal(t, idA, idB)

		inputs := []loadedInput{
			{
				remote:    remoteAnchor{qualified: "github.com/example/monorepo@main"},
				workloads: []workloadinterface.IMetadata{podA},
				sources: map[string]reporthandling.Source{
					idA: {
						FileType:      reporthandling.SourceTypeHelmChart,
						HelmPath:      repoURL,
						HelmChartName: "app",
						RelativePath:  "env/dev/app/templates/pod.yaml",
					},
				},
				helmChartIDs: map[string]string{idA: repoURL + "/env/dev/app"},
			},
			{
				remote:    remoteAnchor{qualified: "github.com/example/monorepo@main"},
				workloads: []workloadinterface.IMetadata{podB},
				sources: map[string]reporthandling.Source{
					idB: {
						FileType:      reporthandling.SourceTypeHelmChart,
						HelmPath:      repoURL,
						HelmChartName: "app",
						RelativePath:  "env/prod/app/templates/pod.yaml",
					},
				},
				helmChartIDs: map[string]string{idB: repoURL + "/env/prod/app"},
			},
		}

		separateHelmRenders(inputs)
		assert.NotEqual(t, podA.GetID(), podB.GetID(), "two different charts in one remote clone must not collapse onto one ID")
		assert.Contains(t, podB.GetPath(), "env/prod/app", "disambiguated qualifier must name the chart inside the remote clone")
		assert.Equal(t, "env/dev/app/templates/pod.yaml", inputs[0].sources[podA.GetID()].RelativePath)
		assert.Equal(t, "env/prod/app/templates/pod.yaml", inputs[1].sources[podB.GetID()].RelativePath)
	})
}
