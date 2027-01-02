package webhook

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

const sampleValidatingWebhook = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: pod-policy
webhooks:
- name: require-labels.example.com
  admissionReviewVersions: ["v1"]
  sideEffects: None
  matchPolicy: Exact
  namespaceSelector:
    matchLabels:
      env: prod
  rules:
  - apiGroups: ["apps"]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["deployments"]
    scope: Namespaced
`

const sampleMutatingWebhook = `apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: sidecar-injector
webhooks:
- name: inject.example.com
  admissionReviewVersions: ["v1"]
  sideEffects: None
  matchPolicy: Exact
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["pods"]
    scope: Namespaced
`

const sampleWorkloads = `apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    env: prod
---
apiVersion: v1
kind: Namespace
metadata:
  name: dev
  labels:
    env: dev
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: dev
---
apiVersion: v1
kind: Pod
metadata:
  name: standalone
  namespace: unknown-ns
`

func TestAnalyzeLocalInputs_YAMLAndWebhookMatching(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "webhooks.yaml"), []byte(sampleValidatingWebhook+"\n---\n"+sampleMutatingWebhook), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "workloads.yaml"), []byte(sampleWorkloads), 0o600))

	report, files, err := analyzeLocalInputs(nil, []string{dir}, nil)
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.NotNil(t, report)
	require.NotNil(t, report.Analysis)

	a := report.Analysis
	assert.True(t, a.Complete())
	assert.Equal(t, 1, a.ValidatingConfigurations)
	assert.Equal(t, 1, a.MutatingConfigurations)
	require.Len(t, a.Workloads, 3)

	// Verify source lines were recorded for workloads.
	lines := map[string]int{}
	for _, wl := range a.Workloads {
		lines[wl.Kind+"/"+wl.Name] = report.source(wl).Line
	}
	assert.Equal(t, 15, lines["Deployment/api"])

	// Verify verdicts by workload.
	verdictOf := func(kind, name, wh string) webhookcoverage.Verdict {
		for _, wl := range a.Workloads {
			if wl.Kind == kind && wl.Name == name {
				for _, r := range wl.Results {
					if r.Webhook == wh {
						return r.Verdict
					}
				}
			}
		}
		t.Fatalf("missing verdict for %s/%s -> %s", kind, name, wh)
		return ""
	}

	assert.Equal(t, webhookcoverage.Matched, verdictOf("Deployment", "api", "require-labels.example.com"))
	assert.Equal(t, webhookcoverage.NotMatched, verdictOf("Deployment", "worker", "require-labels.example.com"))
	assert.Equal(t, webhookcoverage.Matched, verdictOf("Pod", "standalone", "inject.example.com"))
}

func TestAnalyzeLocalInputs_SeparateWebhooksDir(t *testing.T) {
	appsDir := t.TempDir()
	whDir := t.TempDir()

	// Put a Deployment inside whDir too — --webhooks must NOT add workloads as subjects.
	require.NoError(t, os.WriteFile(filepath.Join(whDir, "wh.yaml"), []byte(sampleValidatingWebhook+"\n---\n"+sampleWorkloads), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(appsDir, "app.yaml"), []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: only-app
  namespace: prod
`), 0o600))

	report, _, err := analyzeLocalInputs(nil, []string{appsDir}, []string{whDir})
	require.NoError(t, err)
	require.Len(t, report.Analysis.Workloads, 1)
	assert.Equal(t, "only-app", report.Analysis.Workloads[0].Name)
	require.Len(t, report.Analysis.Workloads[0].Results, 1)
	assert.Equal(t, webhookcoverage.Matched, report.Analysis.Workloads[0].Results[0].Verdict)
}

func TestAnalyzeLocalInputs_JSONStreamAndList(t *testing.T) {
	dir := t.TempDir()
	jsonContent := "\ufeff" + `{"apiVersion":"v1","kind":"List","items":[` +
		`{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingWebhookConfiguration","metadata":{"name":"wh"},"webhooks":[{"name":"v.example.com","admissionReviewVersions":["v1"],"sideEffects":"None","matchPolicy":"Exact","rules":[{"apiGroups":[""],"apiVersions":["v1"],"operations":["CREATE"],"resources":["pods"],"scope":"Namespaced"}]}]},` +
		`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1","namespace":"default"}}` +
		`]}` + "\n" + `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"default"}}`
	p := filepath.Join(dir, "bundle.json")
	require.NoError(t, os.WriteFile(p, []byte(jsonContent), 0o600))

	report, _, err := analyzeLocalInputs(nil, []string{p}, nil)
	require.NoError(t, err)
	require.Len(t, report.Analysis.Workloads, 1)
	assert.Equal(t, "p1", report.Analysis.Workloads[0].Name)
	require.Len(t, report.Analysis.Skipped, 1)
	assert.Equal(t, "ConfigMap", report.Analysis.Skipped[0].Kind)
}

func TestAnalyzeLocalInputs_CustomKindEndingInListIsNotAListWrapper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access-list.yaml")
	require.NoError(t, os.WriteFile(p, []byte(`apiVersion: security.example.com/v1
kind: AccessList
metadata:
  name: production
  namespace: default
`), 0o600))

	report, _, err := analyzeLocalInputs(nil, []string{p}, nil)
	require.NoError(t, err)
	require.Len(t, report.Analysis.Skipped, 1)
	assert.Equal(t, "security.example.com/v1", report.Analysis.Skipped[0].APIVersion)
	assert.Equal(t, "AccessList", report.Analysis.Skipped[0].Kind)
	assert.Equal(t, 1, report.Analysis.Skipped[0].Count)
}

func TestAnalyzeLocalInputs_CustomKindEndingInListWithIdentityAndItemsIsNotAListWrapper(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity string
	}{
		{name: "name", identity: "name: production"},
		{name: "generateName", identity: "generateName: prod-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "access-list.yaml")
			require.NoError(t, os.WriteFile(p, []byte(fmt.Sprintf(`apiVersion: security.example.com/v1
kind: AccessList
metadata:
  %s
  namespace: default
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: nested
      namespace: default
`, tc.identity)), 0o600))

			report, _, err := analyzeLocalInputs(nil, []string{p}, nil)
			require.NoError(t, err)
			require.Len(t, report.Analysis.Workloads, 0)
			require.Len(t, report.Analysis.Skipped, 1)
			assert.Equal(t, "security.example.com/v1", report.Analysis.Skipped[0].APIVersion)
			assert.Equal(t, "AccessList", report.Analysis.Skipped[0].Kind)
			assert.Equal(t, 1, report.Analysis.Skipped[0].Count)
		})
	}
}

func TestAnalyzeLocalInputs_Errors(t *testing.T) {
	t.Run("empty directory", func(t *testing.T) {
		_, _, err := analyzeLocalInputs(nil, []string{t.TempDir()}, nil)
		require.ErrorContains(t, err, "no Kubernetes manifests found")
	})

	t.Run("unsupported extension", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "notes.txt")
		require.NoError(t, os.WriteFile(p, []byte("hello"), 0o600))
		_, _, err := analyzeLocalInputs(nil, []string{p}, nil)
		require.ErrorContains(t, err, "unsupported file extension")
	})

	t.Run("malformed yaml", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "bad.yaml")
		require.NoError(t, os.WriteFile(p, []byte(":\n  : ["), 0o600))
		_, _, err := analyzeLocalInputs(nil, []string{p}, nil)
		require.ErrorContains(t, err, "failed to parse")
	})

	t.Run("nil stdin", func(t *testing.T) {
		_, _, err := analyzeLocalInputs(nil, []string{"-"}, nil)
		require.ErrorContains(t, err, "stdin reader is nil")
	})

	t.Run("typed PodList infers item kind and apiVersion", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "wh.yaml"), []byte(sampleMutatingWebhook), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "pods.json"), []byte(`{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"from-list","namespace":"default"}}]}`), 0o600))
		rep, _, err := analyzeLocalInputs(nil, []string{dir}, nil)
		require.NoError(t, err)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "Pod", rep.Analysis.Workloads[0].Kind)
		assert.Equal(t, "from-list", rep.Analysis.Workloads[0].Name)
	})

	t.Run("rejects malformed List items", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "bad-list.yaml")
		require.NoError(t, os.WriteFile(p, []byte("apiVersion: v1\nkind: List\nitems:\n  bad: map\n"), 0o600))
		_, _, err := analyzeLocalInputs(nil, []string{p}, nil)
		require.ErrorContains(t, err, "invalid List items")
	})
}

func TestYamlDocumentStartLines(t *testing.T) {
	doc := "kind: Namespace\n---\nkind: Pod\n---\nkind: Deployment\n"
	assert.Equal(t, []int{1, 3, 5}, yamlDocumentStartLines(doc))
	assert.Equal(t, []int{1}, yamlDocumentStartLines(strings.TrimSpace("kind: Pod")))

	// Each case must give one start per document the YAML reader yields.
	for _, tc := range []struct {
		name string
		doc  string
		want []int
	}{
		{name: "leading separator", doc: "---\nkind: A\n---\nkind: B\n", want: []int{2, 4}},
		{name: "repeated separators", doc: "kind: A\n---\n---\nkind: B\n", want: []int{1, 4}},
		{name: "separator with a comment", doc: "kind: A\n--- # b\nkind: B\n", want: []int{1, 3}},
		{name: "indented separator in a block scalar", doc: "kind: A\ndata: |\n    ---\n    x\n---\nkind: B\n", want: []int{1, 6}},
		{name: "trailing separator", doc: "kind: A\n---\n", want: []int{1}},
		{name: "comment and blank line before content", doc: "---\n# Source: a.yaml\n\nkind: A\n", want: []int{4}},
		{name: "comment-only document keeps its slot", doc: "kind: A\n---\n# nothing\n---\nkind: B\n", want: []int{1, 3, 5}},
		{name: "CRLF", doc: "---\r\nkind: A\r\n---\r\nkind: B\r\n", want: []int{2, 4}},
		{name: "separator-only document before content", doc: "--- # empty\n---\nkind: Pod\nmetadata:\n  name: example\n", want: []int{1, 3}},
		{name: "two leading separators", doc: "---\n---\nkind: B\n", want: []int{1, 3}},
		{name: "three separators between documents", doc: "kind: A\n---\n---\n---\nkind: B\n", want: []int{1, 3, 5}},
		{name: "two trailing separators", doc: "kind: A\n---\n---\n", want: []int{1, 3}},
		{name: "two trailing separators without a final newline", doc: "kind: A\n---\n---", want: []int{1, 3}},
		{name: "JSON object, then YAML", doc: "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"x\"}}\n---\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n", want: []int{1, 2, 4}},
		{name: "JSON stream", doc: "{\"kind\":\"A\"}\n{\"kind\":\"B\"}\n", want: []int{1, 2}},
		{name: "JSON stream on one line", doc: "{\"kind\":\"A\"}{\"kind\":\"B\"}", want: []int{1, 1}},
		{name: "indented JSON object, then YAML", doc: "\n\n{\n  \"kind\": \"A\"\n}\n---\nkind: B\n", want: []int{3, 7}},
		{name: "JSON object, then YAML on the next line", doc: "{\"kind\":\"A\"}  \nkind: B\n", want: []int{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, yamlDocumentStartLines(tc.doc))

			// The same documents as the decoder parseBytes uses.
			decoder := k8syaml.NewYAMLOrJSONDecoder(strings.NewReader(tc.doc), 4096)
			decoded := 0
			for {
				var raw map[string]any
				err := decoder.Decode(&raw)
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(t, err)
				decoded++
			}
			assert.Len(t, tc.want, decoded, "one start line per decoded document")
		})
	}
}

func TestParseBytes_SourceLinesFollowTheDecodedDocuments(t *testing.T) {
	// helm template output: a leading separator and a "# Source:" comment in
	// every document.
	manifest := `---
# Source: app/templates/api.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
--- # worker
# Source: app/templates/worker.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: dev
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: script
  namespace: dev
data:
  run.sh: |
    ---
    echo hi
---
apiVersion: v1
kind: Pod
metadata:
  name: job
  namespace: dev
`
	p := newLocalParsedInputs()
	require.NoError(t, p.parseBytes("app.yaml", []byte(manifest), true))
	lines := sourceLines(p)
	for name, want := range map[string]int{"api": 3, "worker": 10, "job": 26} {
		assert.Equal(t, want, lines[name], name)
	}
}

// sourceLines returns the source line of each subject in p by name.
func sourceLines(p *localParsedInputs) map[string]int {
	lines := make(map[string]int, len(p.subjects))
	for _, s := range p.subjects {
		lines[s.Name] = p.sources[s.Ref].Line
	}
	return lines
}

func TestParseBytes_SeparatorOnlyDocumentKeepsLaterLines(t *testing.T) {
	// The reader yields "--- # empty" as an empty document, which parseBytes
	// counts, so the Pod is the second document.
	p := newLocalParsedInputs()
	require.NoError(t, p.parseBytes("pod.yaml", []byte("--- # empty\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: example\n  namespace: default\n"), true))
	assert.Equal(t, 3, sourceLines(p)["example"])
}

func TestParseBytes_JSONThenYAMLKeepsLaterLines(t *testing.T) {
	// The decoder reads the JSON object, then switches to YAML, which yields
	// an empty document and the Pod.
	p := newLocalParsedInputs()
	manifest := "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"x\"}}\n---\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: x\n"
	require.NoError(t, p.parseBytes("mixed.yaml", []byte(manifest), true))
	assert.Equal(t, 4, sourceLines(p)["p"])
}

// Every combination of these fragments that the decoder reads must get one
// start line per decoded document, and each document with a kind must start on
// the line that holds its kind.
func TestYamlDocumentStartLines_FollowsTheDecoder(t *testing.T) {
	fragments := []string{
		"{\"kind\":\"JSONLine\"}\n",
		"{\"kind\":\"JSONNoNewline\"}",
		"{\n  \"kind\": \"JSONIndented\"\n}\n",
		"---\n",
		"--- # c\n",
		"kind: YAMLKind\n",
		"# comment\n",
		"\n",
	}
	var check func(doc string, depth int)
	checked := 0
	check = func(doc string, depth int) {
		if depth == 0 {
			return
		}
		for _, fragment := range fragments {
			input := doc + fragment
			decoder := k8syaml.NewYAMLOrJSONDecoder(strings.NewReader(input), manifestDecoderBufferSize)
			var kinds []string
			ok := true
			for {
				var raw map[string]any
				err := decoder.Decode(&raw)
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					ok = false // parseBytes rejects the file
					break
				}
				kind, _ := raw["kind"].(string)
				kinds = append(kinds, kind)
			}
			if ok {
				checked++
				starts := yamlDocumentStartLines(input)
				if assert.Len(t, starts, len(kinds), "%q", input) {
					lines := strings.Split(input, "\n")
					for i, kind := range kinds {
						if kind != "" {
							// An indented JSON object starts on its "{" line, with the kind on the next.
							startText := strings.Join(lines[starts[i]-1:min(starts[i]+1, len(lines))], "\n")
							assert.Contains(t, startText, kind, "document %d of %q", i, input)
						}
					}
				}
			}
			check(input, depth-1)
		}
	}
	check("", 4)
	assert.Greater(t, checked, 1000)
}

func TestAnalyzeLocalInputs_SymlinkWebhookDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink directory test skipped on Windows")
	}

	root := t.TempDir()
	wlDir := filepath.Join(root, "workloads")
	whTarget := filepath.Join(root, "webhooks-target")
	whLink := filepath.Join(root, "webhooks-link")
	require.NoError(t, os.MkdirAll(wlDir, 0o755))
	require.NoError(t, os.MkdirAll(whTarget, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(wlDir, "workloads.yaml"), []byte(sampleWorkloads), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(whTarget, "wh.yaml"), []byte(sampleValidatingWebhook), 0o600))
	require.NoError(t, os.Symlink(whTarget, whLink))

	rep, _, err := analyzeLocalInputs(nil, []string{wlDir}, []string{whLink})
	require.NoError(t, err)
	assert.True(t, rep.Analysis.Complete())
	assert.Equal(t, 1, rep.Analysis.ValidatingConfigurations)
	require.Len(t, rep.Analysis.Workloads, 3)
}

func TestAnalyzeLocalInputs_InvalidWebhookMarksIncomplete(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "workloads.yaml"), []byte(sampleWorkloads), 0o600))
	// webhooks must be an array, not a string, so typed decoding fails.
	badWebhook := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: broken-webhook
webhooks: "not-a-list"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad-webhook.yaml"), []byte(badWebhook), 0o600))

	rep, _, err := analyzeLocalInputs(nil, []string{dir}, nil)
	require.NoError(t, err)
	assert.False(t, rep.Analysis.Complete())
	assert.False(t, rep.Analysis.ValidatingSource.Complete())
	require.Len(t, rep.Analysis.ValidatingSource.DecodeErrs, 1)
	assert.Contains(t, rep.Analysis.ValidatingSource.DecodeErrs[0].Error(), "broken-webhook")
}

func TestAnalyzeLocalInputs_DeduplicatesSymlinkAndAliasPaths(t *testing.T) {
	t.Run("directory and symlink alias count workloads once", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink directory test skipped on Windows")
		}
		root := t.TempDir()
		manifestsDir := filepath.Join(root, "manifests")
		linkDir := filepath.Join(root, "manifests-link")
		require.NoError(t, os.MkdirAll(manifestsDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(manifestsDir, "webhooks.yaml"), []byte(sampleValidatingWebhook), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(manifestsDir, "workloads.yaml"), []byte(sampleWorkloads), 0o600))
		require.NoError(t, os.Symlink(manifestsDir, linkDir))

		// Pass one relative path and one symlink alias to the same directory.
		t.Chdir(root)
		rep, files, err := analyzeLocalInputs(nil, []string{"manifests", linkDir}, nil)
		require.NoError(t, err)
		assert.Len(t, files, 2, "expected deduplicated manifest file list")
		assert.Len(t, rep.Analysis.Workloads, 3, "expected workloads counted once across directory aliases")
		matched, notMatched, _ := countVerdicts(rep.Analysis)
		assert.Equal(t, 1, matched)
		assert.Equal(t, 2, notMatched)
	})

	t.Run("relative, absolute, symlink, and hardlink file aliases count workloads once", func(t *testing.T) {
		root := t.TempDir()
		whPath := filepath.Join(root, "wh.yaml")
		podPath := filepath.Join(root, "pod.yaml")
		hardlinkPath := filepath.Join(root, "pod-hardlink.yaml")
		require.NoError(t, os.WriteFile(whPath, []byte(sampleMutatingWebhook), 0o600))
		require.NoError(t, os.WriteFile(podPath, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.Link(podPath, hardlinkPath))

		inputs := []string{"wh.yaml", "pod.yaml", podPath, hardlinkPath}
		if runtime.GOOS != "windows" {
			symlinkPath := filepath.Join(root, "pod-symlink.yaml")
			require.NoError(t, os.Symlink(podPath, symlinkPath))
			inputs = append(inputs, symlinkPath)
		}

		t.Chdir(root)
		rep, files, err := analyzeLocalInputs(nil, inputs, nil)
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "web", rep.Analysis.Workloads[0].Name)
	})
}

func TestAnalyzeLocalInputs_EmptyListWithNullItems(t *testing.T) {
	t.Run("List with items: null does not abort loading other workloads", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "empty-list.yaml"), []byte("apiVersion: v1\nkind: List\nitems: null\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "wh.yaml"), []byte(sampleMutatingWebhook), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\n"), 0o600))

		rep, _, err := analyzeLocalInputs(nil, []string{dir}, nil)
		require.NoError(t, err)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "web", rep.Analysis.Workloads[0].Name)
	})

	t.Run("standalone PodList with items: null succeeds as empty list", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty-pods.json")
		require.NoError(t, os.WriteFile(p, []byte(`{"apiVersion":"v1","kind":"PodList","items":null}`), 0o600))

		rep, _, err := analyzeLocalInputs(nil, []string{p}, nil)
		require.NoError(t, err)
		assert.Empty(t, rep.Analysis.Workloads)
	})
}

func TestAnalyzeLocalInputs_SymlinkParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" lexically before following symlinks")
	}

	t.Run("file and webhook directory resolved through symlink followed by ..", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		whDir := filepath.Join(realDir, "webhooks")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(whDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		require.NoError(t, os.WriteFile(filepath.Join(realDir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: decoy-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(whDir, "wh.yaml"), []byte(sampleValidatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		podViaLink := linkPath + "/../pod.yaml"
		whDirViaLink := linkPath + "/../webhooks"
		rep, files, err := analyzeLocalInputs(nil, []string{podViaLink}, []string{whDirViaLink})
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "real-web", rep.Analysis.Workloads[0].Name)
		assert.Equal(t, 1, rep.Analysis.ValidatingConfigurations)
	})

	t.Run("deduplicates symlink/.. alias against direct manifest path", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-web\n  namespace: default\n"), 0o600))
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(whFile, []byte(sampleValidatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		rep, files, err := analyzeLocalInputs(nil, []string{realPod, linkPath + "/../pod.yaml"}, []string{whFile})
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "real-web", rep.Analysis.Workloads[0].Name)
	})
}

func jsonStream(objects int) string {
	var b strings.Builder
	for i := 0; i < objects; i++ {
		fmt.Fprintf(&b, "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"cm-%06d\"}}\n", i)
	}
	return b.String()
}

func TestYamlDocumentStartLines_LongJSONStream(t *testing.T) {
	// About 7 MB, well within the default file size limit.
	starts := yamlDocumentStartLines(jsonStream(100000))
	require.Len(t, starts, 100000)
	for i, line := range starts {
		if line != i+1 {
			t.Fatalf("object %d: line %d, want %d", i, line, i+1)
		}
	}
}

// go test ./cmd/webhook/ -run '^$' -bench BenchmarkYamlDocumentStartLines_JSONStream
// Each doubling of the stream should about double the time per operation.
func BenchmarkYamlDocumentStartLines_JSONStream(b *testing.B) {
	for _, objects := range []int{12500, 25000, 50000, 100000} {
		stream := jsonStream(objects)
		b.Run(fmt.Sprintf("objects=%d", objects), func(b *testing.B) {
			b.SetBytes(int64(len(stream)))
			for i := 0; i < b.N; i++ {
				yamlDocumentStartLines(stream)
			}
		})
	}
}
