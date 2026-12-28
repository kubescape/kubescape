package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

func TestSeverityOf(t *testing.T) {
	tests := []struct {
		factor float32
		want   protocol.DiagnosticSeverity
	}{
		{10, protocol.DiagnosticSeverityError}, // critical
		{9, protocol.DiagnosticSeverityError},
		{8, protocol.DiagnosticSeverityError}, // high
		{7, protocol.DiagnosticSeverityError},
		{6, protocol.DiagnosticSeverityWarning}, // medium
		{4, protocol.DiagnosticSeverityWarning},
		{3, protocol.DiagnosticSeverityInformation}, // low
		{1, protocol.DiagnosticSeverityInformation},
		{0, protocol.DiagnosticSeverityInformation}, // unknown
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, severityOf(tt.factor), "score factor %v", tt.factor)
	}
}

func TestToPositionConvertsToZeroBasedUTF16(t *testing.T) {
	m := &manifest{lines: splitLines("kind: Pod\n  name: nginx\n\tname: tab\nname: héllo wörld\nname: 😀 emoji\n")}
	tests := []struct {
		name string
		loc  locationresolver.Location
		want protocol.Position
	}{
		{"first column of the first line", locationresolver.Location{Line: 1, Column: 1}, protocol.Position{Line: 0, Character: 0}},
		{"1-based column becomes 0-based", locationresolver.Location{Line: 2, Column: 3}, protocol.Position{Line: 1, Character: 2}},
		{"a tab is one character", locationresolver.Location{Line: 3, Column: 2}, protocol.Position{Line: 2, Character: 1}},
		{"a two-byte rune is one UTF-16 unit", locationresolver.Location{Line: 4, Column: 12}, protocol.Position{Line: 3, Character: 11}},
		{"a character outside the BMP is two units", locationresolver.Location{Line: 5, Column: 8}, protocol.Position{Line: 4, Character: 8}},
		{"the column after an emoji counts it as two units", locationresolver.Location{Line: 5, Column: 9}, protocol.Position{Line: 4, Character: 9}},
		{"a column past the end is clamped to the line", locationresolver.Location{Line: 1, Column: 99}, protocol.Position{Line: 0, Character: 9}},
		{"a line past the end is clamped to the last", locationresolver.Location{Line: 99, Column: 1}, protocol.Position{Line: 5, Character: 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, m.toPosition(tt.loc))
		})
	}
}

func TestToPosition_EmptyLinesDoesNotPanic(t *testing.T) {
	m := &manifest{lines: []string{}}
	pos := m.toPosition(locationresolver.Location{Line: 1, Column: 1})
	assert.Equal(t, protocol.Position{}, pos)
}

func TestFindingsOf_NilReportDoesNotPanic(t *testing.T) {
	session := &cautils.OPASessionObj{}
	findings := findingsOf(session, cautils.ScanCoverage{})
	assert.Empty(t, findings.byFile)
	assert.Empty(t, findings.unreliable)
}

func TestUTF16Offset(t *testing.T) {
	assert.Equal(t, uint32(0), utf16Offset("abc", 0))
	assert.Equal(t, uint32(2), utf16Offset("abc", 2))
	assert.Equal(t, uint32(3), utf16Offset("abc", 10), "past the end is the end")
	assert.Equal(t, uint32(3), utf16Offset("a😀b", 2), "an emoji is two units")
	assert.Equal(t, uint32(2), utf16Offset("éé", 2), "é is one unit though two bytes")
	assert.Equal(t, uint32(4), utf16Len("a😀b"))
}

func TestSplitLines(t *testing.T) {
	assert.Equal(t, []string{"a", "b", "c", "d", ""}, splitLines("a\nb\r\nc\rd\n"))
}

func TestSortDiagnosticsIsStable(t *testing.T) {
	d := func(line, ch uint32, code, msg string) protocol.Diagnostic {
		return protocol.Diagnostic{
			Range:   protocol.Range{Start: protocol.Position{Line: line, Character: ch}},
			Code:    protocol.String(code),
			Message: protocol.String(msg),
		}
	}
	got := []protocol.Diagnostic{d(5, 0, "C-2", "b"), d(1, 4, "C-9", "z"), d(1, 4, "C-1", "z"), d(1, 0, "C-5", "a"), d(1, 4, "C-1", "a")}
	sortDiagnostics(got)
	var order []string
	for _, x := range got {
		order = append(order, codeString(x)+messageString(x))
	}
	assert.Equal(t, []string{"C-5a", "C-1a", "C-1z", "C-9z", "C-2b"}, order)
}

func TestDocumentIndex(t *testing.T) {
	assert.Equal(t, 0, mustIndex(t, fakeWorkload{"/repo/pod.yaml:0"}))
	assert.Equal(t, 3, mustIndex(t, fakeWorkload{"/repo/pod.yaml:3"}))
	_, ok := documentIndex(fakeWorkload{"/repo/pod.yaml"})
	assert.False(t, ok)
	_, ok = documentIndex(fakeWorkload{"/repo/pod.yaml:abc"})
	assert.False(t, ok)
	_, ok = documentIndex(nil)
	assert.False(t, ok)
}

func mustIndex(t *testing.T, w fakeWorkload) int {
	t.Helper()
	i, ok := documentIndex(w)
	require.True(t, ok)
	return i
}

// The scanner's real output, converted: where a finding is, how severe, and
// what it says.
func TestFindingsOfARealScan(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(podManifest("web", false)), 0o600))

	findings := scanForTest(t, dir)
	require.True(t, findings.complete)
	diagnostics := findings.byFile[manifestPath]
	require.Len(t, diagnostics, 1, "the one control that was asked for fails once")
	d := diagnostics[0]

	assert.Equal(t, protocol.String("C-0017"), d.Code)
	assert.Equal(t, protocol.NewOptional("kubescape"), d.Source)
	assert.Equal(t, protocol.DiagnosticSeverityInformation, d.Severity, "C-0017 has a low score factor (3) in the test policies")
	assert.Contains(t, messageString(d), "Immutable container filesystem")
	assert.Contains(t, messageString(d), "Pod/web")
	assert.NotContains(t, messageString(d), dir, "no filesystem path in a message")
	assert.Equal(t, d.Range.Start, d.Range.End, "the resolver gives a start and no end, so the range is zero-width")

	// The position is the container that fails the control: line 8 of the
	// manifest, "  - name: c", which is zero-based line 7.
	lines := splitLines(podManifest("web", false))
	require.Less(t, int(d.Range.Start.Line), len(lines))
	assert.Equal(t, "  - name: c", lines[d.Range.Start.Line])
}

func TestFindingsOfAScanWithNothingToReport(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(podManifest("web", true)), 0o600))
	findings := scanForTest(t, dir)
	assert.True(t, findings.complete)
	assert.Empty(t, findings.byFile, "a clean manifest has no diagnostics, and the scan is complete")
}

func TestFindingsOfAMalformedManifestAreUnreliableNotResolved(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "pod.yaml")
	bad := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(good, []byte(podManifest("web", false)), 0o600))
	require.NoError(t, os.WriteFile(bad, []byte("kind: Pod\n  : : not yaml [\n"), 0o600))

	findings := scanForTest(t, dir)
	assert.Contains(t, findings.unreliable, pathKey(bad), "a manifest the scan could not load is not a clean one")
	assert.Len(t, findings.byFile[good], 1, "the other manifests are still reported")
	assert.True(t, findings.complete, "a skipped manifest is unreliable on its own; it doesn't make the rest of the scan incomplete")
}

// podManifest is a pod that fails C-0017 unless it sets a read-only root filesystem.
func podManifest(name string, readOnly bool) string {
	manifest := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\n  namespace: default\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	if readOnly {
		manifest += "    securityContext:\n      readOnlyRootFilesystem: true\n"
	}
	return manifest
}

// realScanner is the real scanner, with one control and the policies in the
// repository's testdata, so that no network is needed.
func realScanner(t *testing.T) *core.LocalScanner {
	t.Helper()
	return realScannerFor(t, "C-0017")
}

// realScannerFor is realScanner with the given controls.
func realScannerFor(t *testing.T, controlIDs ...string) *core.LocalScanner {
	t.Helper()
	return realScannerFrom(t, filepath.Join("..", "..", "cautils", "getter", "testdata", "NSA.json"), controlIDs...)
}

// realScannerFrom is realScannerFor with the policies in the given file.
func realScannerFrom(t *testing.T, policies string, controlIDs ...string) *core.LocalScanner {
	t.Helper()
	abs := func(parts ...string) string {
		p, err := filepath.Abs(filepath.Join(parts...))
		require.NoError(t, err)
		return p
	}
	info := &cautils.ScanInfo{
		UseFrom:         []string{abs(policies)},
		UseExceptions:   abs("..", "..", "core", "testdata", "empty_exceptions.json"),
		ControlsInputs:  abs("..", "..", "cautils", "getter", "testdata", "controls-inputs.json"),
		Local:           true,
		NoClusterAccess: true,
	}
	info.SetScanType(cautils.ScanTypeControl)
	scanner, err := (&core.Kubescape{Ctx: context.Background()}).NewLocalScanner(info, cautils.BuildPolicyIdentifiers(controlIDs, apisv1.KindControl))
	require.NoError(t, err)
	return scanner
}

func scanForTest(t *testing.T, dir string) scanFindings {
	t.Helper()
	findings, err := scanWith(realScanner(t))(context.Background(), []string{dir})
	require.NoError(t, err)
	return findings
}

const rbacManifest = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: everything
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: everything
subjects:
- kind: ServiceAccount
  name: robot
  namespace: prod
- kind: User
  name: alice
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: everything
  apiGroup: rbac.authorization.k8s.io
`

// RBAC controls fail on the subject, which the scan builds from the binding and
// the role, so it has no source of its own. Its finding is shown in the
// binding's file and document, as the printers report it. The test policies'
// C-0035 reports no paths the binding can resolve, so the diagnostic is on the
// binding's kind (the regolibrary rules point at the subject's entry).
func TestFindingsOfAnRBACSubjectAreInTheBindingsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rbac.yaml")
	require.NoError(t, os.WriteFile(path, []byte(rbacManifest), 0o600))
	lines := splitLines(rbacManifest)

	findings, err := scanWith(realScannerFor(t, "C-0035"))(context.Background(), []string{dir})
	require.NoError(t, err)
	require.True(t, findings.complete)

	const bindingKindLine = 10 // "kind: ClusterRoleBinding", in the second document
	require.Equal(t, "kind: ClusterRoleBinding", lines[bindingKindLine])
	tests := []struct {
		subject string
	}{
		{subject: "(ServiceAccount/robot)"},
		{subject: "(User/alice)"},
	}
	ds := findings.byFile[path]
	require.Len(t, ds, len(tests), "one diagnostic per subject")
	for _, tt := range tests {
		t.Run(tt.subject, func(t *testing.T) {
			var found *protocol.Diagnostic
			for i := range ds {
				if strings.Contains(messageString(ds[i]), tt.subject) {
					found = &ds[i]
				}
			}
			require.NotNil(t, found, "a diagnostic for %s", tt.subject)
			assert.Equal(t, protocol.String("C-0035"), found.Code)
			assert.Equal(t, uint32(bindingKindLine), found.Range.Start.Line, "in the binding's document, not the role's")
		})
	}
	require.Len(t, findings.findings[path], len(tests), "each diagnostic has a finding for hover and code actions")
}

// rbacPathsControl reports the paths the regolibrary's RBAC rules report: the
// role's fields, then the subject's entry and the roleRef of the binding.
const rbacPathsControl = `{
  "controlID": "C-0035",
  "name": "Administrative Roles",
  "baseScore": 6,
  "rules": [{
    "name": "rule-list-all-cluster-admins-v1",
    "ruleLanguage": "Rego",
    "match": [{
      "apiGroups": ["rbac.authorization.k8s.io"],
      "apiVersions": ["v1"],
      "resources": ["Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"]
    }],
    "attributes": {"resourcesAggregator": "subject-role-rolebinding", "useFromKubescapeVersion": "v1.0.133"},
    "rule": %q
  }]
}`

const rbacPathsRule = `package armo_builtins

import rego.v1

deny contains msg if {
	vector := input[_]
	role := vector.relatedObjects[i]
	binding := vector.relatedObjects[j]
	endswith(role.kind, "Role")
	endswith(binding.kind, "Binding")
	role.rules[p].verbs[v] == "*"
	subject := binding.subjects[k]
	subject.kind == vector.kind
	subject.name == vector.name
	paths := [
		sprintf("relatedObjects[%d].rules[%d].verbs[%d]", [i, p, v]),
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	]
	msg := {
		"alertMessage": "high privileges",
		"alertScore": 3,
		"fixPaths": [],
		"reviewPaths": paths,
		"failedPaths": paths,
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [], "externalObjects": vector},
	}
}
`

// With the paths the regolibrary's rules report, an RBAC subject's diagnostic is
// on its own entry in the binding, and its hover names paths that exist there.
func TestAnRBACSubjectsPathsAreInItsBinding(t *testing.T) {
	policies := filepath.Join(t.TempDir(), "control.json")
	require.NoError(t, os.WriteFile(policies, fmt.Appendf(nil, rbacPathsControl, rbacPathsRule), 0o600))
	dir := t.TempDir()
	path := filepath.Join(dir, "rbac.yaml")
	require.NoError(t, os.WriteFile(path, []byte(rbacManifest), 0o600))
	lines := splitLines(rbacManifest)

	findings, err := scanWith(realScannerFrom(t, policies, "C-0035"))(context.Background(), []string{dir})
	require.NoError(t, err)

	tests := []struct {
		subject string
		line    string
		entry   string
	}{
		{subject: "robot", line: "- kind: ServiceAccount", entry: "subjects[0]"},
		{subject: "alice", line: "- kind: User", entry: "subjects[1]"},
	}
	require.Len(t, findings.findings[path], len(tests))
	for _, tt := range tests {
		t.Run(tt.subject, func(t *testing.T) {
			i := slices.IndexFunc(findings.findings[path], func(f fileFinding) bool { return f.ResourceName == tt.subject })
			require.GreaterOrEqual(t, i, 0)
			finding := findings.findings[path][i]
			assert.Equal(t, tt.line, lines[finding.Diagnostic.Range.Start.Line])
			assert.Equal(t, []string{tt.entry, "roleRef.name", "ClusterRole/everything: rules[0].verbs[0]"}, finding.FailedPaths)
			assert.Empty(t, finding.FixPaths)
			assert.True(t, finding.RBACSubject)
			assert.NotContains(t, formatHoverMarkdown([]fileFinding{finding}), "relatedObjects")
		})
	}
	assert.Contains(t, string(findings.reportBytes), "relatedObjects[0].subjects[0]", "the fix planner still gets the original evidence")
}

// The hover's fix paths are mapped like its failed paths. The RBAC rule above
// reports none, so the evidence is given here.
func TestBuildFileFindingMapsAnRBACSubjectsFixPaths(t *testing.T) {
	object := func(kind string) map[string]any {
		return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": map[string]any{"name": "admin"}}
	}
	subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"kind": "User", "name": "alice", "apiGroup": "rbac.authorization.k8s.io",
		"relatedObjects": []any{object("ClusterRoleBinding"), object("ClusterRole")},
	})
	require.NotNil(t, subject)
	fix := func(path string) armotypes.PosturePaths {
		return armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: path, Value: "x"}}
	}
	evidence := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Paths: []armotypes.PosturePaths{fix("relatedObjects[1].rules[0].verbs[0]"), fix("relatedObjects[0].roleRef.name")},
		}},
	}

	finding := buildFileFinding(protocol.Diagnostic{}, &reportsummary.ControlSummary{}, subject, evidence, 0, true)

	assert.Equal(t, []string{"roleRef.name", "ClusterRole/admin: rules[0].verbs[0]"}, finding.FixPaths)
	assert.Equal(t, []string{"roleRef.name=x", "ClusterRole/admin: rules[0].verbs[0]=x"}, finding.FailedPaths)
	assert.Equal(t, "relatedObjects[1].rules[0].verbs[0]", evidence.ResourceAssociatedRules[0].Paths[0].FixPath.Path, "the evidence is unchanged")
}

func TestSubjectDisplayPaths(t *testing.T) {
	object := func(kind, name string) map[string]any {
		return map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
			"metadata": map[string]any{"name": name},
		}
	}
	// The role comes first here: the binding is found by its kind.
	subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"kind": "User", "name": "alice", "apiGroup": "rbac.authorization.k8s.io",
		"relatedObjects": []any{object("ClusterRole", "admin"), object("ClusterRoleBinding", "admins")},
	})
	require.NotNil(t, subject)
	tests := []struct {
		name  string
		paths []string
		want  []string
	}{
		{name: "no paths"},
		{
			name:  "the binding's paths come first",
			paths: []string{"relatedObjects[0].rules[0].verbs[0]", "relatedObjects[1].subjects[0]"},
			want:  []string{"subjects[0]", "ClusterRole/admin: rules[0].verbs[0]"},
		},
		{
			name:  "paths it can't map are kept",
			paths: []string{"relatedObjects[7].kind", "relatedObjects[x].kind", "relatedObjects[1]", "metadata.name"},
			want:  []string{"relatedObjects[7].kind", "relatedObjects[x].kind", "relatedObjects[1]", "metadata.name"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, subjectDisplayPaths(subject, tt.paths))
		})
	}
}

// A finding after an empty or comment-only document in the same file is put on
// its own resource, not on the one before it.
func TestAFindingAfterAnEmptyDocumentIsOnItsOwnResource(t *testing.T) {
	for name, between := range map[string]string{
		"an empty document":       "---\n---\n",
		"a comment-only document": "---\n# disabled\n---\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "pods.yaml")
			content := podManifest("a", true) + between + podManifest("b", true) + "---\n" + podManifest("c", false)
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			podC := strings.Count(content[:strings.LastIndex(content, "apiVersion: v1")], "\n") // Pod/c's first line

			ds := scanForTest(t, dir).byFile[path]

			require.Len(t, ds, 1)
			assert.Contains(t, ds[0].Message, "(Pod/c)")
			assert.GreaterOrEqual(t, int(ds[0].Range.Start.Line), podC, "the finding is on Pod/c's lines")
		})
	}
}

type externalScannerFunc func(context.Context, core.LocalInput) (*core.ScanResult, error)

func (f externalScannerFunc) Scan(ctx context.Context, in core.LocalInput) (*core.ScanResult, error) {
	return f(ctx, in)
}

func TestScanWith_ExternalScannerWithoutFinalizerRetainsDiagnostics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(path, []byte(podManifest("a", false)), 0o600))

	realRes, err := realScanner(t).Scan(context.Background(), core.LocalInput{Paths: []string{dir}})
	require.NoError(t, err)

	// Simulate an external Scanner implementation that returns a ScanResult
	// with populated Session/Coverage without setting the unexported finalize.
	custom := externalScannerFunc(func(context.Context, core.LocalInput) (*core.ScanResult, error) {
		return &core.ScanResult{
			Session:  realRes.Session,
			Coverage: realRes.Coverage,
		}, nil
	})

	out, err := scanWith(custom)(context.Background(), []string{dir})
	require.NoError(t, err)
	assert.NotEmpty(t, out.byFile[path], "diagnostics must be retained")
	assert.NotEmpty(t, out.findings[path], "hover findings must be retained")
	assert.Nil(t, out.reportBytes, "quick-fix report bytes must be omitted when serialization fails")
	require.ErrorContains(t, out.reportErr, "missing finalizer")

	_, jsonErr := (&core.ScanResult{Session: realRes.Session}).JSON()
	require.ErrorContains(t, jsonErr, "missing finalizer")
}

func TestSession_ExternalScannerWithoutFinalizer_SurfacesWarningAndSkipsCodeActions(t *testing.T) {
	scanner := realScanner(t)
	custom := externalScannerFunc(func(ctx context.Context, in core.LocalInput) (*core.ScanResult, error) {
		res, scanErr := scanner.Scan(ctx, in)
		if scanErr != nil {
			return nil, scanErr
		}
		return &core.ScanResult{
			Session:  res.Session,
			Coverage: res.Coverage,
		}, nil
	})

	s := startSessionWith(t, scanWith(custom), nil)
	s.start()
	path, docURI := s.manifest("pod.yaml")
	content := podManifest("a", false)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	s.openWith(docURI, 1, content)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})

	var gotDiags, gotWarning bool
	for !gotDiags || !gotWarning {
		m := s.next()
		switch m["method"] {
		case "textDocument/publishDiagnostics":
			params := m["params"].(map[string]any)
			if params["uri"] == docURI {
				diags := params["diagnostics"].([]any)
				assert.NotEmpty(t, diags)
				gotDiags = true
			}
		case "window/showMessage":
			params := m["params"].(map[string]any)
			assert.EqualValues(t, protocol.MessageTypeWarning, params["type"])
			assert.Contains(t, params["message"], "quick fixes are unavailable")
			assert.Contains(t, params["message"], "missing finalizer")
			gotWarning = true
		}
	}

	resp := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range": map[string]any{
			"start": map[string]any{"line": 0, "character": 0},
			"end":   map[string]any{"line": 0, "character": 0},
		},
		"context": map[string]any{"diagnostics": []any{}},
	})
	assert.Nil(t, resp["error"])
	assert.Empty(t, resp["result"])
}

func TestSession_ExternalScannerWithoutFinalizer_WarnsOnceAcrossRepeatedScans(t *testing.T) {
	scanner := realScanner(t)
	custom := externalScannerFunc(func(ctx context.Context, in core.LocalInput) (*core.ScanResult, error) {
		res, scanErr := scanner.Scan(ctx, in)
		if scanErr != nil {
			return nil, scanErr
		}
		return &core.ScanResult{
			Session:  res.Session,
			Coverage: res.Coverage,
		}, nil
	})
	baseScan := scanWith(custom)

	// Scans 1 and 2 return the same "missing finalizer" serialization error.
	// Scan 3 returns a distinct serialization error; because the coordinator
	// runs scans sequentially on one goroutine and notifications arrive FIFO,
	// receiving scan 3's warning guarantees scan 2's warning decision has
	// already completed and flushed before we assert.
	var scanCount atomic.Int32
	scanFn := func(ctx context.Context, paths []string) (scanFindings, error) {
		out, err := baseScan(ctx, paths)
		if err != nil {
			return out, err
		}
		if scanCount.Add(1) >= 3 {
			out.reportErr = errors.New("distinct serialization failure")
		}
		return out, nil
	}

	s := startSessionWith(t, scanFn, nil)
	s.start()
	path, docURI := s.manifest("pod.yaml")
	content := podManifest("a", false)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	s.openWith(docURI, 1, content)

	// First save produces diagnostics and one "missing finalizer" warning.
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	missingFinalizerWarnings := 0
	var gotFirstDiags bool
	for !gotFirstDiags || missingFinalizerWarnings == 0 {
		m := s.next()
		switch m["method"] {
		case "textDocument/publishDiagnostics":
			params := m["params"].(map[string]any)
			if params["uri"] == docURI {
				assert.NotEmpty(t, params["diagnostics"].([]any))
				gotFirstDiags = true
			}
		case "window/showMessage":
			params := m["params"].(map[string]any)
			assert.EqualValues(t, protocol.MessageTypeWarning, params["type"])
			assert.Contains(t, params["message"], "missing finalizer")
			missingFinalizerWarnings++
		}
	}
	require.Equal(t, 1, missingFinalizerWarnings)

	// Second save hits the same "missing finalizer" error: diagnostics are
	// republished, and no duplicate warning should be emitted.
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	var gotSecondDiags bool
	for !gotSecondDiags {
		m := s.next()
		switch m["method"] {
		case "textDocument/publishDiagnostics":
			params := m["params"].(map[string]any)
			if params["uri"] == docURI {
				assert.NotEmpty(t, params["diagnostics"].([]any))
				gotSecondDiags = true
			}
		case "window/showMessage":
			params := m["params"].(map[string]any)
			if strings.Contains(params["message"].(string), "missing finalizer") {
				missingFinalizerWarnings++
			}
		}
	}

	// Third save triggers a distinct serialization error to fence completion of
	// scan 2's reportSerializationFailure before checking warning counts.
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	var gotFenceWarning bool
	for !gotFenceWarning {
		m := s.next()
		if m["method"] != "window/showMessage" {
			continue
		}
		params := m["params"].(map[string]any)
		msg := params["message"].(string)
		switch {
		case strings.Contains(msg, "missing finalizer"):
			missingFinalizerWarnings++
		case strings.Contains(msg, "distinct serialization failure"):
			assert.EqualValues(t, protocol.MessageTypeWarning, params["type"])
			gotFenceWarning = true
		}
	}
	assert.Equal(t, 1, missingFinalizerWarnings, "repeated identical serialization errors must produce only one client warning")
}

func TestCoordinator_SerializationWarningDeduplicatedAndResetsAfterSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(path, []byte("kind: Pod\n"), 0o600))
	docs := newDocumentStore()
	docs.open(uriFromPath(path), path, 1, false)

	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 0, Character: 0}},
		Code:  protocol.String("C-0017"),
	}
	steps := []scanFindings{
		{
			complete:  true,
			byFile:    map[string][]protocol.Diagnostic{path: {diag}},
			findings:  map[string][]fileFinding{path: {{Diagnostic: diag, ControlID: "C-0017"}}},
			reportErr: errors.New("missing finalizer"),
		},
		{
			complete:  true,
			byFile:    map[string][]protocol.Diagnostic{path: {diag}},
			findings:  map[string][]fileFinding{path: {{Diagnostic: diag, ControlID: "C-0017"}}},
			reportErr: errors.New("missing finalizer"), // identical error: suppressed
		},
		{
			complete:  true,
			byFile:    map[string][]protocol.Diagnostic{path: {diag}},
			findings:  map[string][]fileFinding{path: {{Diagnostic: diag, ControlID: "C-0017"}}},
			reportErr: errors.New("marshal failed"), // distinct error: shown
		},
		{
			complete:    true,
			byFile:      map[string][]protocol.Diagnostic{path: {diag}},
			findings:    map[string][]fileFinding{path: {{Diagnostic: diag, ControlID: "C-0017"}}},
			reportBytes: []byte(`{}`), // finalized report succeeds: resets deduplication
		},
		{
			complete:  true,
			byFile:    map[string][]protocol.Diagnostic{path: {diag}},
			findings:  map[string][]fileFinding{path: {{Diagnostic: diag, ControlID: "C-0017"}}},
			reportErr: errors.New("marshal failed"), // recurs after success: shown again
		},
	}

	var shown []*protocol.ShowMessageParams
	idx := 0
	coord := newCoordinator(docs, []string{filepath.Dir(path)}, func(context.Context, []string) (scanFindings, error) {
		f := steps[idx]
		idx++
		return f, nil
	}, func(context.Context, *protocol.PublishDiagnosticsParams) error { return nil })
	coord.notify = func(_ context.Context, p *protocol.ShowMessageParams) error {
		shown = append(shown, p)
		return nil
	}

	want := []struct {
		shown   bool
		message string
	}{
		{true, "missing finalizer"},
		{false, ""},
		{true, "marshal failed"},
		{false, ""},
		{true, "marshal failed"},
	}
	for i, w := range want {
		before := len(shown)
		coord.scanOnce(context.Background())
		if !w.shown {
			assert.Len(t, shown, before, "scan %d: no duplicate warning should be shown", i)
			continue
		}
		require.Len(t, shown, before+1, "scan %d: one warning should be shown", i)
		assert.Equal(t, protocol.MessageTypeWarning, shown[before].Type, "scan %d", i)
		assert.Contains(t, shown[before].Message, w.message, "scan %d", i)
	}
}

func TestChangedManifestLocations(t *testing.T) {
	for _, tc := range []struct {
		name            string
		list, duplicate bool
	}{
		{name: "documents"},
		{name: "list", list: true},
		{name: "duplicate identity", duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "pods.yaml")
			bad, good := podManifest("web", false), podManifest("other", true)
			if tc.duplicate {
				good = podManifest("web", true)
			}
			write := func(first, second string) {
				t.Helper()
				data := first + "---\n" + second
				if tc.list {
					item := func(s string) string {
						return "- " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n  ") + "\n"
					}
					data = "apiVersion: v1\nkind: List\nitems:\n" + item(first) + item(second)
				}
				require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
			}
			write(bad, good)
			ctx := context.Background()
			result, err := realScanner(t).Scan(ctx, core.LocalInput{Paths: []string{dir}})
			require.NoError(t, err)
			reportLine := func() int {
				t.Helper()
				output := filepath.Join(t.TempDir(), "issues.json")
				p := printerv2.NewGitLabCodeQualityPrinter(false)
				require.NoError(t, p.SetWriter(ctx, output))
				require.NoError(t, p.ActionPrint(ctx, result.Session, nil))
				require.NoError(t, p.CloseWriter())
				raw, err := os.ReadFile(output)
				require.NoError(t, err)
				var issues []struct {
					Location struct{ Lines struct{ Begin int } }
				}
				require.NoError(t, json.Unmarshal(raw, &issues))
				require.Len(t, issues, 1)
				t.Logf("GitLab Code Quality report: %s", raw)
				return issues[0].Location.Lines.Begin
			}
			before := findingsOf(result.Session, result.Coverage)
			require.Len(t, before.byFile[path], 1)
			require.Positive(t, before.byFile[path][0].Range.Start.Line)
			initialLine := reportLine()
			t.Logf("GitLab Code Quality report before edit: begin=%d", initialLine)
			require.Greater(t, initialLine, 1)

			write(good, bad)
			after := findingsOf(result.Session, result.Coverage)
			changedLine := reportLine()
			t.Logf("GitLab Code Quality report after reorder: begin=%d", changedLine)
			require.Len(t, after.byFile[path], 1)
			assert.Equal(t, protocol.String("Manifest changed or its scan snapshot is unavailable; finding locations are unavailable. Scan again."), after.byFile[path][0].Message)
			assert.NotContains(t, after.unreliable, pathKey(path))
			assert.Equal(t, 1, changedLine, "use the report's file-level fallback")
		})
	}
}
