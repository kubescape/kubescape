package webhook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	apiKey := subjectKey("apps/v1", "Deployment", "prod", "api")
	assert.Equal(t, 15, report.Sources[apiKey].Line)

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
