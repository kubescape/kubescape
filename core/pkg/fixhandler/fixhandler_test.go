package fixhandler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	gitv5 "github.com/go-git/go-git/v5"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/internal/testutils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/mikefarah/yq/v4/pkg/yqlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type indentationTestCase struct {
	inputFile      string
	yamlExpression string
	expectedFile   string
}

func NewFixHandlerMock() (*FixHandler, error) {
	yqlib.GetLogger().SetLevel(slog.LevelError)

	return &FixHandler{
		fixInfo:       &metav1.FixInfo{},
		reportObj:     &reporthandlingv2.PostureReport{},
		localBasePath: "",
	}, nil
}

func getTestCases() []indentationTestCase {
	indentationTestCases := []indentationTestCase{
		// Insertion Scenarios
		{
			"inserts/tc-01-00-input-mapping-insert-mapping.yaml",
			"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
			"inserts/tc-01-01-expected.yaml",
		},
		{
			"inserts/tc-02-00-input-mapping-insert-mapping-with-list.yaml",
			"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
			"inserts/tc-02-01-expected.yaml",
		},
		{
			"inserts/tc-03-00-input-list-append-scalar.yaml",
			"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"SYS_ADM\"]",
			"inserts/tc-03-01-expected.yaml",
		},
		{
			"inserts/tc-04-00-input-multiple-inserts.yaml",

			`select(di==0).spec.template.spec.securityContext.allowPrivilegeEscalation |= false |
			 select(di==0).spec.template.spec.containers[0].securityContext.capabilities.drop += ["NET_RAW"] |
			 select(di==0).spec.template.spec.containers[0].securityContext.seccompProfile.type |= "RuntimeDefault" |
			 select(di==0).spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation |= false |
			 select(di==0).spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem |= true`,

			"inserts/tc-04-01-expected.yaml",
		},
		{
			"inserts/tc-05-00-input-comment-blank-line-single-insert.yaml",
			"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
			"inserts/tc-05-01-expected.yaml",
		},
		{
			"inserts/tc-06-00-input-list-append-scalar-oneline.yaml",
			"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"SYS_ADM\"]",
			"inserts/tc-06-01-expected.yaml",
		},
		{
			"inserts/tc-07-00-input-multiple-documents.yaml",

			`select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false |
			 select(di==1).spec.containers[0].securityContext.allowPrivilegeEscalation |= false`,

			"inserts/tc-07-01-expected.yaml",
		},
		{
			"inserts/tc-08-00-input-mapping-insert-mapping-indented.yaml",
			"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
			"inserts/tc-08-01-expected.yaml",
		},
		{
			"inserts/tc-09-00-input-list-insert-new-mapping-indented.yaml",
			`select(di==0).spec.containers += {"name": "redis", "image": "redis"}`,
			"inserts/tc-09-01-expected.yaml",
		},
		{
			"inserts/tc-10-00-input-list-insert-new-mapping.yaml",
			`select(di==0).spec.containers += {"name": "redis", "image": "redis"}`,
			"inserts/tc-10-01-expected.yaml",
		},

		// Starts with ---
		{
			"inserts/tc-12-00-begin-with-document-separator.yaml",
			"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
			"inserts/tc-12-01-expected.yaml",
		},
		// InitContainers Scenario
		{
			"inserts/tc-13-00-input-initcontainers-insert.yaml",
			"select(di==0).spec.initContainers[0].securityContext.allowPrivilegeEscalation |= false",
			"inserts/tc-13-01-expected.yaml",
		},
		// Multi-container Scenario
		{
			"inserts/tc-14-00-input-multicontainer-insert.yaml",
			`select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false |
			 select(di==0).spec.containers[1].securityContext.readOnlyRootFilesystem |= true`,
			"inserts/tc-14-01-expected.yaml",
		},

		// Removal Scenarios
		{
			"removals/tc-01-00-input.yaml",
			"del(select(di==0).spec.containers[0].securityContext)",
			"removals/tc-01-01-expected.yaml",
		},
		{
			"removals/tc-02-00-input.yaml",
			"del(select(di==0).spec.containers[1])",
			"removals/tc-02-01-expected.yaml",
		},
		{
			"removals/tc-03-00-input.yaml",
			"del(select(di==0).spec.containers[0].securityContext.capabilities.drop[1])",
			"removals/tc-03-01-expected.yaml",
		},
		{
			"removals/tc-04-00-input.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 del(select(di==1).spec.containers[1])`,
			"removals/tc-04-01-expected.yaml",
		},

		// Replace Scenarios
		{
			"replaces/tc-01-00-input.yaml",
			"select(di==0).spec.containers[0].securityContext.runAsRoot |= false",
			"replaces/tc-01-01-expected.yaml",
		},
		{
			"replaces/tc-02-00-input.yaml",
			`select(di==0).spec.containers[0].securityContext.capabilities.drop[0] |= "SYS_ADM" |
			 select(di==0).spec.containers[0].securityContext.capabilities.add[0] |= "NET_RAW"`,
			"replaces/tc-02-01-expected.yaml",
		},

		// Hybrid Scenarios
		{
			"hybrids/tc-01-00-input.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 select(di==0).spec.securityContext.runAsRoot |= false`,
			"hybrids/tc-01-01-expected.yaml",
		},
		{
			"hybrids/tc-02-00-input-indented-list.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 select(di==0).spec.securityContext.runAsRoot |= false`,
			"hybrids/tc-02-01-expected.yaml",
		},
		{
			"hybrids/tc-03-00-input-comments.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 select(di==0).spec.securityContext.runAsRoot |= false`,
			"hybrids/tc-03-01-expected.yaml",
		},
		{
			"hybrids/tc-04-00-input-separated-keys.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 select(di==0).spec.securityContext.runAsRoot |= false`,
			"hybrids/tc-04-01-expected.yaml",
		},
		{
			"hybrids/tc-05-00-input-leading-doc-separator.yaml",
			`del(select(di==0).spec.containers[0].securityContext) |
			 select(di==0).spec.securityContext.runAsRoot |= false`,
			"hybrids/tc-05-01-expected.yaml",
		},
	}

	return indentationTestCases
}

func TestApplyFixKeepsFormatting(t *testing.T) {
	testCases := getTestCases()
	getTestDataPath := func(filename string) string {
		currentFile := "testdata/" + filename
		return filepath.Join(testutils.CurrentDir(), currentFile)
	}

	for _, tc := range testCases {
		t.Run(tc.inputFile, func(t *testing.T) {
			inputFilename := getTestDataPath(tc.inputFile)
			input, err := os.ReadFile(inputFilename)
			if err != nil {
				t.Fatalf(`Unable to open file %s due to: %v`, inputFilename, err)
			}
			expectedFilename := getTestDataPath(tc.expectedFile)
			wantRaw, err := os.ReadFile(expectedFilename)
			if err != nil {
				t.Fatalf(`Unable to open file %s due to: %v`, expectedFilename, err)
			}
			want := string(wantRaw)
			expression := tc.yamlExpression

			fileAsString := string(input)
			got, _ := ApplyFixToContent(context.Background(), fileAsString, expression)

			assert.Equalf(
				t, want, got,
				"Contents of the fixed file don't match the expectation.\n"+
					"Input file: %s\n\n"+
					"Got: <%s>\n\n"+
					"Want: <%s>",
				tc.inputFile, got, want,
			)
		},
		)

	}
}

func TestApplyFixKeepsCRLFNewlines(t *testing.T) {
	toCRLF := func(b []byte) string {
		normalized := strings.ReplaceAll(string(b), "\r\n", "\n")
		return strings.ReplaceAll(normalized, "\n", "\r\n")
	}

	inputRaw, err := os.ReadFile(filepath.Join(testutils.CurrentDir(), "testdata/inserts/tc-10-00-input-list-insert-new-mapping.yaml"))
	require.NoError(t, err)
	wantRaw, err := os.ReadFile(filepath.Join(testutils.CurrentDir(), "testdata/inserts/tc-10-01-expected.yaml"))
	require.NoError(t, err)

	input := toCRLF(inputRaw)
	want := toCRLF(wantRaw)
	require.Contains(t, input, "\r\n")
	require.Contains(t, want, "\r\n")

	got, err := ApplyFixToContent(t.Context(), input, `select(di==0).spec.containers += {"name": "redis", "image": "redis"}`)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestApplyFixToContent_EmptyLeadingDocument guards the regression from issue
// #2495: a file whose first document is empty (a comment followed by "---") is
// decoded inconsistently by go-yaml and yqlib. The source editor must use
// the scanner's workload numbering and preserve the leading comment.
func TestApplyFixToContent_EmptyLeadingDocument(t *testing.T) {
	yamlContent := "# a comment, followed by a document separator\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.27\n"
	// The scanner discards the empty document before numbering workloads.
	expression := FixPathToValidYamlExpression("spec.template.spec.containers[0].image", "nginx:1.28", 0)

	got, err := ApplyFixToContent(context.Background(), yamlContent, expression)

	require.NoError(t, err)
	assert.Equal(t, strings.Replace(yamlContent, "nginx:1.27", "nginx:1.28", 1), got)
	got, err = ApplyFixToContent(context.Background(), yamlContent,
		FixPathToValidYamlExpression("spec.template.spec.containers[0].image", "nginx:1.28", 1))
	require.Error(t, err)
	require.Empty(t, got)
}

// TestPreparedYAMLMatchesApplyFixToContent applies many expressions to one
// PreparedYAML, in two orders, and expects the result of a fresh
// ApplyFixToContent for each one. A change to the decoded documents would make
// a later expression see a different source.
func TestPreparedYAMLMatchesApplyFixToContent(t *testing.T) {
	var expressions []string
	for _, tc := range getTestCases() {
		expressions = append(expressions, tc.yamlExpression)
	}
	expressions = append(expressions, `select(di==1).spec.x |= 1`, `not an expression ((`, "")

	inputs, err := filepath.Glob(filepath.Join(testutils.CurrentDir(), "testdata", "*", "*-input*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, inputs)
	var all strings.Builder
	for _, input := range inputs {
		content, err := os.ReadFile(input)
		require.NoError(t, err)
		all.Write(content)
		all.WriteString("\n---\n")
	}

	reversed := slices.Clone(expressions)
	slices.Reverse(reversed)
	for _, source := range []string{all.String(), "", "a: [1, 2\n"} {
		prepared := PrepareYAML(source)
		for _, order := range [][]string{expressions, reversed} {
			for _, expression := range order {
				want, wantErr := ApplyFixToContent(t.Context(), source, expression)
				got, gotErr := prepared.Apply(t.Context(), expression)
				assert.Equal(t, want, got, expression)
				assert.Equal(t, wantErr, gotErr, expression)
			}
		}
	}
}

// TestApplyFixToContent_TopLevelFlowSequence covers a flow collection that is not nested
// under a key of its own, so it starts on the first line of the document. Resolving the
// line to replace picked the document node that shares that line and rendered it against
// its nil parent, panicking out of `kubescape fix` before anything was written. A nested
// flow sequence never hit this because the document node sits on an earlier line.
func TestApplyFixToContent_TopLevelFlowSequence(t *testing.T) {
	yamlContent := "args: [--foo]\n"
	expression := FixPathToValidYamlExpression("args[1]", "--bar", 0)

	got, err := ApplyFixToContent(context.Background(), yamlContent, expression)

	require.NoError(t, err)
	// the flow style of the original line is kept
	assert.Equal(t, "args: [--foo, --bar]\n", got)
}

func Test_fixPathToValidYamlExpression(t *testing.T) {
	type args struct {
		fixPath             string
		value               string
		documentIndexInYaml int
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "fix path with boolean true value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "true",
				documentIndexInYaml: 2,
			},
			want: "select(di==2).spec.template.spec.containers[0].securityContext.privileged |= true",
		},
		{
			name: "fix path with boolean false value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "false",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].securityContext.privileged |= false",
		},
		{
			name: "fix path with uppercase boolean value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "TRUE",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].securityContext.privileged |= TRUE",
		},
		{
			name: "fix path with titlecase True boolean value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "True",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].securityContext.privileged |= True",
		},
		{
			name: "fix path with titlecase False boolean value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "False",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].securityContext.privileged |= False",
		},
		{
			name: "fix path with uppercase FALSE boolean value",
			args: args{
				fixPath:             "spec.template.spec.containers[0].securityContext.privileged",
				value:               "FALSE",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].securityContext.privileged |= FALSE",
		},
		{
			name: "fix path with mixed-case tRuE string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "tRuE",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"tRuE\"",
		},
		{
			name: "fix path with mixed-case fAlSe string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "fAlSe",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"fAlSe\"",
		},
		{
			name: "fix path with single letter t string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "t",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"t\"",
		},
		{
			name: "fix path with single letter f string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "f",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"f\"",
		},
		{
			name: "fix path with single letter uppercase T string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "T",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"T\"",
		},
		{
			name: "fix path with single letter uppercase F string value",
			args: args{
				fixPath:             "metadata.labels.tier",
				value:               "F",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.labels.tier |= \"F\"",
		},
		{
			name: "fix path with string value",
			args: args{
				fixPath:             "metadata.namespace",
				value:               "YOUR_NAMESPACE",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).metadata.namespace |= \"YOUR_NAMESPACE\"",
		},
		{
			name: "fix path with string containing quotes",
			args: args{
				fixPath:             "spec.template.spec.containers[0].command[1]",
				value:               "app=\"web\"",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).spec.template.spec.containers[0].command[1] |= \"app=\\\"web\\\"\"",
		},
		{
			name: "fix path with string containing backslash",
			args: args{
				fixPath:             "path",
				value:               "C:\\path\\to",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).path |= \"C:\\path\\to\"",
		},
		{
			name: "fix path with string containing newline",
			args: args{
				fixPath:             "path",
				value:               "line1\nline2",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).path |= \"line1\nline2\"",
		},
		{
			name: "fix path with string containing tab",
			args: args{
				fixPath:             "path",
				value:               "a\tb",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).path |= \"a\tb\"",
		},
		{
			name: "fix path with number",
			args: args{
				fixPath:             "xxx.yyy",
				value:               "123",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).xxx.yyy |= 123",
		},
		{
			name: "fix path with NaN string value",
			args: args{
				fixPath:             "xxx.yyy",
				value:               "NaN",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).xxx.yyy |= \"NaN\"",
		},
		{
			name: "fix path with Inf string value",
			args: args{
				fixPath:             "xxx.yyy",
				value:               "Inf",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).xxx.yyy |= \"Inf\"",
		},
		{
			name: "fix path with -Inf string value",
			args: args{
				fixPath:             "xxx.yyy",
				value:               "-Inf",
				documentIndexInYaml: 0,
			},
			want: "select(di==0).xxx.yyy |= \"-Inf\"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FixPathToValidYamlExpression(tt.args.fixPath, tt.args.value, tt.args.documentIndexInYaml); got != tt.want {
				t.Errorf("fixPathToValidYamlExpression() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestFixPathToValidYamlExpression_RejectsExpressionSyntax covers fix paths that
// are yq expressions rather than paths. Both halves of a FixPath come out of the
// report file, which `kubescape fix` treats as untrusted input (that is what
// --base-path exists for), and the path used to be spliced into the expression
// verbatim — so a crafted report could pipe strenv()/load_str() into the
// assignment and have `fix` write an environment variable or a local file into
// the user's manifest.
func TestFixPathToValidYamlExpression_RejectsExpressionSyntax(t *testing.T) {
	hostilePaths := []string{
		`metadata.annotations.leak |= strenv(KUBESCAPE_ACCESS_KEY) | select(di==0).spec.hostNetwork`,
		`metadata.annotations.file |= load_str("/etc/hosts") | select(di==0).spec.hostNetwork`,
		`spec.hostNetwork) | (.. | select(tag=="!!str"))`,
		`spec.hostNetwork | del(.metadata)`,
		`spec["hostNetwork" + strenv(X)]`,
		`.spec.hostNetwork`, // a leading dot doubles the root separator
		`spec.hostNetwork = "x"`,
		`spec.containers[0 | 1].image`,
		"spec.hostNetwork\n| del(.metadata)",
		`metadata.labels[a.b/c] |= strenv(X) | select(di==0).metadata.labels[d]`,
		`metadata.labels[strenv(X)]`,
		`metadata.labels[a.b/c]=x`,
		`.metadata.labels[a.b/c]`,
		`metadata.labels['a" | strenv(X) | "b']`,
		`metadata.labels['a\']`,
		`metadata.labels[a.b/c`,
	}
	for _, fixPath := range hostilePaths {
		t.Run(fixPath, func(t *testing.T) {
			assert.Empty(t, FixPathToValidYamlExpression(fixPath, "false", 0),
				"a fix path carrying yq expression syntax must not produce an expression")
		})
	}
}

// TestFixPathToValidYamlExpression_KeepsPlainPaths makes sure the validation
// above leaves the paths real controls emit alone: nested keys, list indices,
// and annotation keys (bare or quoted, with dots and slashes in them).
func TestFixPathToValidYamlExpression_KeepsPlainPaths(t *testing.T) {
	tests := []struct {
		fixPath string
		value   string
		want    string
	}{
		{"spec.hostNetwork", "false", `select(di==0).spec.hostNetwork |= false`},
		{"spec.template.spec.containers[0].securityContext.runAsNonRoot", "true", `select(di==0).spec.template.spec.containers[0].securityContext.runAsNonRoot |= true`},
		{"spec.containers[0].image", "nginx:1.28", `select(di==0).spec.containers[0].image |= "nginx:1.28"`},
		{"metadata.annotations.foo/bar", "hello", `select(di==0).metadata.annotations.foo/bar |= "hello"`},
		{`metadata.annotations."foo.bar/baz"`, "hello", `select(di==0).metadata.annotations."foo.bar/baz" |= "hello"`},
		{"metadata.labels[pod-security.kubernetes.io/enforce]", "baseline", `select(di==0).metadata.labels."pod-security.kubernetes.io/enforce" |= "baseline"`},
		{"spec.template.metadata.labels[app]", "web", `select(di==0).spec.template.metadata.labels."app" |= "web"`},
		{`metadata.annotations['a.b/c']`, "x", `select(di==0).metadata.annotations."a.b/c" |= "x"`},
		{`metadata.annotations["0"]`, "x", `select(di==0).metadata.annotations."0" |= "x"`},
		{"spec.containers[*].image", "nginx:1.28", `select(di==0).spec.containers[*].image |= "nginx:1.28"`},
		{"spec.containers[0].securityContext.capabilities.drop", `["ALL","NET_RAW"]`, `select(di==0).spec.containers[0].securityContext.capabilities.drop |= ["ALL","NET_RAW"]`},
	}
	for _, tt := range tests {
		t.Run(tt.fixPath, func(t *testing.T) {
			assert.Equal(t, tt.want, FixPathToValidYamlExpression(tt.fixPath, tt.value, 0))
		})
	}
}

// TestFixPathToValidYamlExpression_QuotesSequenceLookalikeValues covers the same
// injection through the value operand: a value is spliced in unquoted when it is
// meant to be a sequence, and square brackets alone don't make it one — yq reads
// `[strenv(SECRET)]` as a collect operator wrapped around a function call.
func TestFixPathToValidYamlExpression_QuotesSequenceLookalikeValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{
			name:  "genuine sequence stays a sequence",
			value: `["ALL","NET_RAW"]`,
			want:  `select(di==0).spec.x |= ["ALL","NET_RAW"]`,
		},
		{
			name:  "empty sequence stays a sequence",
			value: `[]`,
			want:  `select(di==0).spec.x |= []`,
		},
		{
			name:  "function call in sequence clothing is quoted",
			value: `[strenv(KUBESCAPE_ACCESS_KEY)]`,
			want:  `select(di==0).spec.x |= "[strenv(KUBESCAPE_ACCESS_KEY)]"`,
		},
		{
			name:  "pipeline wrapped in brackets is quoted",
			value: `[] | (select(di==0).metadata.annotations.leak |= strenv(X)) | [1]`,
			want:  `select(di==0).spec.x |= "[] | (select(di==0).metadata.annotations.leak |= strenv(X)) | [1]"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FixPathToValidYamlExpression("spec.x", tt.value, 0))
		})
	}
}

// The Pod Security controls (C-0192 to C-0204) name the namespace label in
// brackets, and disagree on the level.
func TestPrepareResourcesToFix_PodSecurityLabel(t *testing.T) {
	const path = "metadata.labels[pod-security.kubernetes.io/enforce]"
	tests := []struct {
		name, file, content, want string
		levels                    []string
	}{
		{"no labels", "ns.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n",
			"apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n  labels:\n    pod-security.kubernetes.io/enforce: baseline\n", []string{"baseline"}},
		{"strictest level wins", "ns.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n  labels:\n    pod-security.kubernetes.io/enforce: privileged # why\n    team: a\n",
			"apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n  labels:\n    pod-security.kubernetes.io/enforce: restricted # why\n    team: a\n", []string{"restricted", "baseline"}},
		{"json", "ns.json", `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"prod","labels":{"pod-security.kubernetes.io/enforce":"privileged"}}}`,
			`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"prod","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}`, []string{"baseline", "restricted"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := writeManifest(t, dir, tt.file, tt.content)
			res := buildResource(t, dir, filepath.Base(manifest), "Namespace", "prod", 0)
			obj := res.GetObject()
			obj["apiVersion"] = "v1"
			delete(obj["metadata"].(map[string]any), "namespace")
			var controls []resourcesresults.ResourceAssociatedControl
			for i, level := range tt.levels {
				controls = append(controls, failedControl(fmt.Sprintf("C-%d", i), "pss", failedRuleWithFix(path, level)))
			}
			h := newHandlerForResources(dir, []resourcesresults.Result{{ResourceID: res.GetID(), RawResource: res, AssociatedControls: controls}}, nil, false)

			toFix := h.PrepareResourcesToFix(context.Background())
			require.Len(t, toFix, 1)
			assert.Len(t, toFix[0].YamlExpressions, 1)
			assert.Empty(t, h.UnfixedControls())
			assert.Equal(t, len(tt.levels), h.FixedControlsCount())

			got, _, err := ApplyFixesInPlace(context.Background(), manifest, tt.content, toFix)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Both paths name the same label, so the edit must not depend on how a rule
// quotes its parent.
func TestPrepareResourcesToFix_PodSecurityLabelWithAQuotedParent(t *testing.T) {
	const (
		content = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n  labels:\n    pod-security.kubernetes.io/enforce: privileged\n"
		quoted  = `metadata."labels"."pod-security.kubernetes.io/enforce"`
		bracket = "metadata.labels[pod-security.kubernetes.io/enforce]"
	)
	for _, levels := range [][2]string{{"restricted", "baseline"}, {"baseline", "restricted"}} {
		t.Run(levels[0]+" quoted", func(t *testing.T) {
			dir := t.TempDir()
			manifest := writeManifest(t, dir, "ns.yaml", content)
			res := buildResource(t, dir, filepath.Base(manifest), "Namespace", "prod", 0)
			obj := res.GetObject()
			obj["apiVersion"] = "v1"
			delete(obj["metadata"].(map[string]any), "namespace")
			h := newHandlerForResources(dir, []resourcesresults.Result{{ResourceID: res.GetID(), RawResource: res, AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0", "pss", failedRuleWithFix(quoted, levels[0])),
				failedControl("C-1", "pss", failedRuleWithFix(bracket, levels[1])),
			}}}, nil, false)

			toFix := h.PrepareResourcesToFix(context.Background())
			require.Len(t, toFix, 1)
			got, _, err := ApplyFixesInPlace(context.Background(), manifest, content, toFix)
			require.NoError(t, err)
			assert.Equal(t, strings.Replace(content, "enforce: privileged", "enforce: restricted", 1), got)
		})
	}
}

// The label sets a Pod Security level on a Namespace only. On another kind both
// writes stay planned, as for any label.
func TestPrepareResourcesToFix_PodSecurityLabelOfAnotherKind(t *testing.T) {
	const quoted = `metadata."labels"."pod-security.kubernetes.io/enforce"`
	for kind, want := range map[string][]string{"Pod": {"baseline", "restricted"}, "Namespace": {"restricted"}} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			manifest := writeManifest(t, dir, "res.yaml", "apiVersion: v1\nkind: "+kind+"\nmetadata:\n  name: prod\n")
			res := buildResource(t, dir, filepath.Base(manifest), kind, "prod", 0)
			obj := res.GetObject()
			obj["apiVersion"] = "v1"
			delete(obj["metadata"].(map[string]any), "namespace")
			h := newHandlerForResources(dir, []resourcesresults.Result{{ResourceID: res.GetID(), RawResource: res, AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0", "pss", failedRuleWithFix(quoted, "restricted")),
				failedControl("C-1", "pss", failedRuleWithFix(quoted, "baseline")),
			}}}, nil, false)

			toFix := h.PrepareResourcesToFix(context.Background())
			require.Len(t, toFix, 1)
			var planned []string
			for _, fp := range toFix[0].YamlExpressions {
				planned = append(planned, fp.Value)
			}
			assert.ElementsMatch(t, want, planned)
		})
	}
}

func TestDropWeakerPodSecurityLevels(t *testing.T) {
	fix := func(path, value string) armotypes.FixPath { return armotypes.FixPath{Path: path, Value: value} }
	const key = "[pod-security.kubernetes.io/enforce]"
	label, annotation, podLabel := "metadata.labels"+key, "metadata.annotations"+key, "spec.template.metadata.labels"+key

	assert.Equal(t, []armotypes.FixPath{fix(label, "restricted")},
		dropWeakerPodSecurityLevels("Namespace", []armotypes.FixPath{fix(label, "baseline"), fix(label, "restricted")}))
	quoted := `metadata."labels"."pod-security.kubernetes.io/enforce"`
	assert.Equal(t, []armotypes.FixPath{fix(quoted, "restricted")},
		dropWeakerPodSecurityLevels("Namespace", []armotypes.FixPath{fix(quoted, "restricted"), fix(label, "baseline")}))
	assert.Equal(t, []armotypes.FixPath{fix(label, "restricted")},
		dropWeakerPodSecurityLevels("Namespace", []armotypes.FixPath{fix(quoted, "baseline"), fix(label, "restricted")}))
	for _, other := range []string{annotation, podLabel} {
		for _, levels := range [][2]string{{"baseline", "restricted"}, {"restricted", "baseline"}} {
			fixes := []armotypes.FixPath{fix(label, levels[0]), fix(other, levels[1])}
			assert.Equal(t, fixes, dropWeakerPodSecurityLevels("Namespace", fixes), "only the namespace label sets the level")
		}
	}
}

func TestDropShadowedPlaceholders_SameKeySpelledDifferently(t *testing.T) {
	spellings := []string{"metadata.labels.team", `metadata.labels."team"`, "metadata.labels[team]", "metadata.labels['team']"}
	for _, placeholder := range spellings {
		for _, concrete := range spellings {
			exprs := map[string]armotypes.FixPath{
				"a": {Path: placeholder, Value: "YOUR_TEAM"},
				"b": {Path: concrete, Value: "a-team"},
				"c": {Path: "metadata.labels[teams]", Value: "YOUR_TEAMS"},
			}
			assert.True(t, hasConcretePlannedFix(exprs, placeholder), "%s next to %s", placeholder, concrete)
			dropShadowedPlaceholders(exprs)
			assert.NotContains(t, exprs, "a", "%s next to %s", placeholder, concrete)
			assert.Len(t, exprs, 2)
		}
	}
}

// TestApplyFixToContent_CraftedFixPathLeaksNothing is the end-to-end check: a
// report whose fix path is a yq expression must leave the manifest untouched
// rather than have the environment copied into it.
func TestApplyFixToContent_CraftedFixPathLeaksNothing(t *testing.T) {
	t.Setenv("KUBESCAPE_ACCESS_KEY", "super-secret-token")
	yamlContent := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  hostNetwork: true\n"

	rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
	ac := failedControl("C-0001", "crafted",
		failedRuleWithFix(`metadata.annotations.leak |= strenv(KUBESCAPE_ACCESS_KEY) | select(di==0).spec.hostNetwork`, "false"),
	)

	added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, &ac, false)

	assert.Equal(t, 0, added, "a crafted fix path must not become a fix")
	assert.Empty(t, rfi.YamlExpressions)
	if assert.Len(t, skipped, 1, "the crafted path must be surfaced as skipped") {
		assert.Contains(t, skipped[0], "not a plain yaml path")
	}

	got, err := ApplyFixToContent(context.Background(), yamlContent, reduceYamlExpressions(rfi))
	require.NoError(t, err)
	assert.NotContains(t, got, "super-secret-token")
}

func TestGetFileString(t *testing.T) {
	type args struct {
		filePath string
	}
	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "file not found",
			args: args{
				filePath: "notfound.yaml",
			},
			want:    "",
			wantErr: true,
		},
		{
			name: "file found",
			args: args{
				filePath: filepath.Join("testdata", "inserts", "tc-01-00-input-mapping-insert-mapping.yaml"),
			},
			want: `# Fix to Apply:
# "select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false"

apiVersion: v1
kind: Pod
metadata:
  name: insert_to_mapping_node_1

spec:
  containers:
  - name: nginx_container
    image: nginx
`,
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				return
			}
			got, err := GetFileString(tt.args.filePath)
			if (err != nil) != tt.wantErr {
				t.Errorf("getFileString() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want && !tt.wantErr {
				t.Errorf("getFileString() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetFileString_OversizedFileRejected(t *testing.T) {
	t.Setenv(cautils.MaxFileSizeEnvVar, "") // empty falls back to DefaultMaxFileSize

	dir := t.TempDir()
	filePath := filepath.Join(dir, "manifest.yaml")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(cautils.DefaultMaxFileSize+1))
	require.NoError(t, f.Close())

	_, err = GetFileString(filePath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrManifestTooLarge)
}

func TestGetFileString_NonRegularFileRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		_, err := GetFileString("/dev/null")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrManifestNotRegular)
	}
}

func TestGetFileString_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := GetFileString(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrManifestNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestGetFileString_MaxFileSizeEnvVar(t *testing.T) {
	t.Run("lower override", func(t *testing.T) {
		t.Setenv(cautils.MaxFileSizeEnvVar, "100")

		dir := t.TempDir()
		overLimitFile := filepath.Join(dir, "manifest.yaml")
		require.NoError(t, os.WriteFile(overLimitFile, make([]byte, 200), 0o600))

		_, err := GetFileString(overLimitFile)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrManifestTooLarge)

		underLimitFile := filepath.Join(dir, "valid_manifest.yaml")
		require.NoError(t, os.WriteFile(underLimitFile, []byte("valid content"), 0o600))

		data, err := GetFileString(underLimitFile)
		require.NoError(t, err)
		assert.Equal(t, "valid content", data)
	})

	t.Run("higher override", func(t *testing.T) {
		raisedLimit := cautils.DefaultMaxFileSize + 1024
		t.Setenv(cautils.MaxFileSizeEnvVar, fmt.Sprintf("%d", raisedLimit))

		dir := t.TempDir()
		overDefaultFile := filepath.Join(dir, "manifest.yaml")
		f, err := os.OpenFile(overDefaultFile, os.O_CREATE|os.O_WRONLY, 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(cautils.DefaultMaxFileSize+100))
		require.NoError(t, f.Close())

		data, err := GetFileString(overDefaultFile)
		require.NoError(t, err)
		assert.Len(t, data, int(cautils.DefaultMaxFileSize+100))
	})
}

func TestGetMaxManifestSize_DefaultsAndFallbacks(t *testing.T) {
	t.Run("default limit when unset", func(t *testing.T) {
		require.NoError(t, os.Unsetenv(cautils.MaxFileSizeEnvVar))
		assert.Equal(t, cautils.DefaultMaxFileSize, getMaxManifestSize())
	})

	t.Run("valid override", func(t *testing.T) {
		t.Setenv(cautils.MaxFileSizeEnvVar, "1234567")
		assert.Equal(t, int64(1234567), getMaxManifestSize())
	})

	t.Run("invalid value falls back to default", func(t *testing.T) {
		t.Setenv(cautils.MaxFileSizeEnvVar, "invalid")
		assert.Equal(t, cautils.DefaultMaxFileSize, getMaxManifestSize())
	})

	t.Run("negative value falls back to default", func(t *testing.T) {
		t.Setenv(cautils.MaxFileSizeEnvVar, "-50")
		assert.Equal(t, cautils.DefaultMaxFileSize, getMaxManifestSize())
	})

	t.Run("math.MaxInt64 falls back to default", func(t *testing.T) {
		t.Setenv(cautils.MaxFileSizeEnvVar, "9223372036854775807")
		assert.Equal(t, cautils.DefaultMaxFileSize, getMaxManifestSize())
	})
}

func TestDetermineNewlineSeparator(t *testing.T) {
	type args struct {
		fileString string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "empty",
			args: args{
				fileString: "",
			},
			want: "\n",
		},
		{
			name: "windows newline",
			args: args{
				fileString: "a\r\nb\r\nc\r\n",
			},
			want: "\r\n",
		},
		{
			name: "linux newline",
			args: args{
				fileString: "a\nb\nc\n",
			},
			want: "\n",
		},
		{
			name: "oldmac newline",
			args: args{
				fileString: "a\rb\rc\r",
			},
			want: "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := determineNewlineSeparator(tt.args.fileString); got != tt.want {
				t.Errorf("determineNewlineSeparator() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReduceYamlExpressions(t *testing.T) {
	type args struct {
		yamlExpressions []string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "empty",
			args: args{
				yamlExpressions: []string{},
			},
			want: "",
		},
		{
			name: "one expression",
			args: args{
				yamlExpressions: []string{
					"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
				},
			},
			want: "select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
		},
		{
			name: "two expressions",
			args: args{
				yamlExpressions: []string{
					"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
					"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
				},
			},
			want: "select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false | select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
		},
		{
			name: "Duplicate expressions",
			args: args{
				yamlExpressions: []string{
					"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
					"select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
					"select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false",
				},
			},
			want: "select(di==0).spec.containers[0].securityContext.allowPrivilegeEscalation |= false | select(di==0).spec.containers[0].securityContext.capabilities.drop += [\"NET_RAW\"]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resource := &ResourceFixInfo{}
			resource.YamlExpressions = make(map[string]armotypes.FixPath)

			for _, yamlExpression := range tt.args.yamlExpressions {
				resource.YamlExpressions[yamlExpression] = armotypes.FixPath{}
			}
			got := reduceYamlExpressions(resource)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGetLocalPath(t *testing.T) {
	type args struct {
		report *reporthandlingv2.PostureReport
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "empty report",
			args: args{
				report: &reporthandlingv2.PostureReport{},
			},
			want: "",
		},
		{
			name: "No scan metadata",
			args: args{
				report: &reporthandlingv2.PostureReport{
					Metadata: reporthandlingv2.Metadata{
						ScanMetadata: reporthandlingv2.ScanMetadata{},
					},
				},
			},
			want: "",
		},
		{
			name: "Scan target GitLocal",
			args: args{
				report: &reporthandlingv2.PostureReport{
					Metadata: reporthandlingv2.Metadata{
						ScanMetadata: reporthandlingv2.ScanMetadata{
							ScanningTarget: reporthandlingv2.ScanningTarget(3),
						},
						ContextMetadata: reporthandlingv2.ContextMetadata{
							RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{
								LocalRootPath: os.TempDir(),
							},
						},
					},
				},
			},
			want: os.TempDir(),
		},
		{
			name: "Scan target GitLocal without repository metadata",
			args: args{
				report: &reporthandlingv2.PostureReport{
					Metadata: reporthandlingv2.Metadata{
						ScanMetadata: reporthandlingv2.ScanMetadata{
							ScanningTarget: reporthandlingv2.GitLocal,
						},
					},
				},
			},
			want: "",
		},
		{
			name: "nil report",
			args: args{
				report: nil,
			},
			want: "",
		},
		{
			name: "Scan target Directory",
			args: args{
				report: &reporthandlingv2.PostureReport{
					Metadata: reporthandlingv2.Metadata{
						ScanMetadata: reporthandlingv2.ScanMetadata{
							ScanningTarget: reporthandlingv2.ScanningTarget(2),
						},
						ContextMetadata: reporthandlingv2.ContextMetadata{
							DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
								BasePath: os.TempDir(),
							},
						},
					},
				},
			},
		},
		{
			name: "Scan target File",
			args: args{
				report: &reporthandlingv2.PostureReport{
					Metadata: reporthandlingv2.Metadata{
						ScanMetadata: reporthandlingv2.ScanMetadata{
							ScanningTarget: reporthandlingv2.ScanningTarget(1),
						},
						ContextMetadata: reporthandlingv2.ContextMetadata{
							FileContextMetadata: &reporthandlingv2.FileContextMetadata{
								FilePath: filepath.Join(os.TempDir(), "target.yaml"),
							},
						},
					},
				},
			},
			want: filepath.Dir(filepath.Join(os.TempDir(), "target.yaml")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getLocalPath(tt.args.report); got != tt.want {
				t.Errorf("getLocalPath() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestPrepareHelmSuggestions_RoutesHelmAwayFromYqAndCarriesValuesPaths
// verifies the partition that issue #1772 hinges on: a Helm-rendered
// resource must (a) be excluded from the yq-based ResourceFixInfo path
// — applying yq edits using rendered-YAML line numbers is the original bug
// — and (b) surface as a HelmFixSuggestion carrying the .Values keys
// statically traced from the source template, so the user can edit
// values.yaml deliberately.
func TestPrepareHelmSuggestions_RoutesHelmAwayFromYqAndCarriesValuesPaths(t *testing.T) {
	failed := apis.StatusInfo{InnerStatus: apis.StatusFailed}

	// Helm-source resource: must end up in HelmFixSuggestion, never in ResourceFixInfo.
	helmObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "api"},
	}
	helmRes := &reporthandling.Resource{
		Object: helmObj,
		Source: &reporthandling.Source{
			FileType:         reporthandling.SourceTypeHelmChart,
			HelmPath:         "/charts/myapp",
			HelmChartName:    "myapp",
			HelmTemplateFile: "templates/deployment.yaml",
			HelmValuesPaths:  []string{"image.tag", "replicaCount"},
		},
	}
	// Resource ID is derived by the IMetadata middleware from Object, not
	// from the ResourceID field — populate it via GetID() so buildResourcesMap
	// keys match the result lookup.
	resID := helmRes.GetID()

	report := &reporthandlingv2.PostureReport{
		Resources: []reporthandling.Resource{*helmRes},
		Results: []resourcesresults.Result{{
			ResourceID:  resID,
			RawResource: helmRes,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0001",
				Status:    failed,
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "rule-x",
					Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{{
						FixPath: armotypes.FixPath{
							Path:  "spec.template.spec.containers[0].securityContext.runAsNonRoot",
							Value: "true",
						},
					}},
				}},
			}},
		}},
	}

	h, err := NewFixHandlerMock()
	assert.NoError(t, err)
	h.reportObj = report

	rfi := h.PrepareResourcesToFix(context.TODO())
	assert.Len(t, rfi, 0, "Helm-rendered resources must not enter the yq-based fix path")

	suggestions := h.PrepareHelmSuggestions(context.TODO())
	assert.Len(t, suggestions, 1)
	s := suggestions[0]
	assert.Equal(t, "myapp", s.ChartName)
	assert.Equal(t, "/charts/myapp", s.ChartPath)
	assert.Equal(t, "templates/deployment.yaml", s.TemplateFile)
	assert.Equal(t, []string{"image.tag", "replicaCount"}, s.ValuesPaths)
	assert.Len(t, s.FixPaths, 1)
	assert.Equal(t, "true", s.FixPaths[0].Value)
}

// TestPrepareHelmSuggestions_MixedHelmAndYamlResources verifies the partition
// holds when a single report contains both a Helm-rendered resource and a
// plain YAML resource: the YAML one must take the yq-based ResourceFixInfo
// path, the Helm one must take the HelmFixSuggestion path, and neither should
// leak into the other. This is the case that issue #1772 actually surfaces
// in practice — users scan directories that mix Helm charts with raw manifests.
func TestPrepareHelmSuggestions_MixedHelmAndYamlResources(t *testing.T) {
	failed := apis.StatusInfo{InnerStatus: apis.StatusFailed}

	// Plain YAML resource: needs a real file on disk because
	// PrepareResourcesToFix stat()s the resolved path before queuing it.
	tmpDir := t.TempDir()
	yamlRelPath := "deploy.yaml"
	yamlContent := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
	if err := os.WriteFile(filepath.Join(tmpDir, yamlRelPath), []byte(yamlContent), 0600); err != nil {
		t.Fatalf("write yaml fixture: %v", err)
	}

	yamlObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "web"},
		// sourcePath flags this as a LocalWorkload and feeds getFilePathAndIndex.
		"sourcePath": yamlRelPath + ":0",
	}
	yamlRes := &reporthandling.Resource{
		Object: yamlObj,
		Source: &reporthandling.Source{FileType: reporthandling.SourceTypeYaml},
	}
	yamlResID := yamlRes.GetID()

	helmObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "api"},
	}
	helmRes := &reporthandling.Resource{
		Object: helmObj,
		Source: &reporthandling.Source{
			FileType:         reporthandling.SourceTypeHelmChart,
			HelmPath:         "/charts/myapp",
			HelmChartName:    "myapp",
			HelmTemplateFile: "templates/deployment.yaml",
			HelmValuesPaths:  []string{"image.tag"},
		},
	}
	helmResID := helmRes.GetID()

	mkResult := func(rid string, raw *reporthandling.Resource, fixPath string) resourcesresults.Result {
		return resourcesresults.Result{
			ResourceID:  rid,
			RawResource: raw,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0001",
				Status:    failed,
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "rule-x",
					Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{{
						FixPath: armotypes.FixPath{Path: fixPath, Value: "true"},
					}},
				}},
			}},
		}
	}

	report := &reporthandlingv2.PostureReport{
		Resources: []reporthandling.Resource{*yamlRes, *helmRes},
		Results: []resourcesresults.Result{
			mkResult(yamlResID, yamlRes, "spec.template.spec.containers[0].securityContext.runAsNonRoot"),
			mkResult(helmResID, helmRes, "spec.template.spec.containers[0].securityContext.runAsNonRoot"),
		},
	}

	h, err := NewFixHandlerMock()
	assert.NoError(t, err)
	h.reportObj = report
	h.localBasePath = tmpDir

	rfi := h.PrepareResourcesToFix(context.TODO())
	assert.Len(t, rfi, 1, "exactly the plain YAML resource should reach the yq-based fix path")
	assert.Equal(t, filepath.Join(tmpDir, yamlRelPath), rfi[0].FilePath)
	assert.Equal(t, yamlResID, rfi[0].Resource.GetID(), "ResourceFixInfo must not contain the Helm-rendered resource")

	suggestions := h.PrepareHelmSuggestions(context.TODO())
	assert.Len(t, suggestions, 1, "exactly the Helm resource should produce a HelmFixSuggestion")
	assert.Equal(t, "myapp", suggestions[0].ChartName)
	assert.Equal(t, []string{"image.tag"}, suggestions[0].ValuesPaths)
}

func TestGetFilePathAndIndex(t *testing.T) {
	h := &FixHandler{}

	tests := []struct {
		name          string
		input         string
		expectedPath  string
		expectedIndex int
		expectErr     bool
	}{
		{
			name:          "windows absolute path",
			input:         "C:\\Users\\admin\\deploy.yaml:2",
			expectedPath:  "C:\\Users\\admin\\deploy.yaml",
			expectedIndex: 2,
			expectErr:     false,
		},
		{
			name:          "unix path containing colon",
			input:         "dir:with:colon/deploy.yaml:3",
			expectedPath:  "dir:with:colon/deploy.yaml",
			expectedIndex: 3,
			expectErr:     false,
		},
		{
			name:          "standard unix path",
			input:         "/tmp/deploy.yaml:1",
			expectedPath:  "/tmp/deploy.yaml",
			expectedIndex: 1,
			expectErr:     false,
		},
		{
			name:      "missing separator",
			input:     "deploy.yaml",
			expectErr: true,
		},
		{
			name:      "invalid document index",
			input:     "deploy.yaml:not-a-number",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, index, err := h.getFilePathAndIndex(tt.input)

			if tt.expectErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.expectedPath, path)
			require.Equal(t, tt.expectedIndex, index)
		})
	}
}

func TestNewFixHandler_NilFixInfo(t *testing.T) {
	_, err := NewFixHandler(nil)
	assert.Error(t, err)
	assert.Equal(t, "uninitialized fix parameters", err.Error())

	_, err = NewFixHandlerWithRoot(nil, nil)
	assert.Error(t, err)
	assert.Equal(t, "uninitialized fix parameters", err.Error())
}

func TestNewFixHandler_WrongJSON(t *testing.T) {
	// Regression test: arbitrary JSON must return invalidReportFileErr, not unsupported-target error
	reportJSON := `{"key":"value"}`
	tmpFile, err := os.CreateTemp("", "report-*.json")
	assert.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	_, err = tmpFile.WriteString(reportJSON)
	assert.NoError(t, err)
	tmpFile.Close()

	fixInfo := &metav1.FixInfo{ReportFile: tmpFile.Name()}
	_, err = NewFixHandler(fixInfo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid report file: not a valid kubescape scan report. Please provide a JSON file generated by 'kubescape scan --format json'")
}

func TestNewFixHandler_MalformedReportishJSON(t *testing.T) {
	// Regression test: JSON that looks report-ish but lacks real scanMetadata must return invalidReportFileErr
	for _, reportJSON := range []string{
		`{"metadata":{"foo":"bar"},"results":[]}`,
		`{"metadata":{"scanMetadata":{}},"results":[]}`,
	} {
		tmpFile, err := os.CreateTemp("", "report-*.json")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())
		_, err = tmpFile.WriteString(reportJSON)
		require.NoError(t, err)
		tmpFile.Close()

		fixInfo := &metav1.FixInfo{ReportFile: tmpFile.Name()}
		_, err = NewFixHandler(fixInfo)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid report file: not a valid kubescape scan report. Please provide a JSON file generated by 'kubescape scan --format json'")
	}
}

func TestNewFixHandler_RejectsOversizedReport(t *testing.T) {
	dir := t.TempDir()
	oversizedPath := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(oversizedPath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxReportSize+1))
	require.NoError(t, f.Close())

	_, err = NewFixHandler(&metav1.FixInfo{ReportFile: oversizedPath})
	require.Error(t, err)
	assert.ErrorIs(t, err, errReportTooLarge)
}

func TestNewFixHandler_ClusterReportUnsupportedTarget(t *testing.T) {
	// Cluster scans are supported now (their resources are patched in memory
	// and printed), but only when the report carries the cluster context a real
	// cluster scan records. Cluster is the zero enum value and scanningTarget is
	// tagged omitempty, so a report that simply lost the field deserializes as a
	// cluster scan. Those must still surface "unsupported scanning target"
	// rather than being accepted as an empty cluster scan — and still must not
	// fall back to the generic "invalid report file".
	const unsupported = "unsupported scanning target"
	const invalid = "invalid report file: not a valid kubescape scan report. Please provide a JSON file generated by 'kubescape scan --format json'"
	for name, reportJSON := range map[string]string{
		"explicit-0-no-cluster-ctx": `{"metadata":{"scanMetadata":{"scanningTarget":0}},"generationTime":"2024-01-01T00:00:00Z","results":[]}`,
		"omitempty-absent-target":   `{"metadata":{"scanMetadata":{"targetType":"cluster"}},"generationTime":"2024-01-01T00:00:00Z","results":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			tmpFile, err := os.CreateTemp("", "report-*.json")
			require.NoError(t, err)
			defer os.Remove(tmpFile.Name())
			_, err = tmpFile.WriteString(reportJSON)
			require.NoError(t, err)
			tmpFile.Close()

			fixInfo := &metav1.FixInfo{ReportFile: tmpFile.Name()}
			_, err = NewFixHandler(fixInfo)
			require.Error(t, err)
			assert.Contains(t, err.Error(), unsupported)
			assert.NotContains(t, err.Error(), invalid)
		})
	}
}

func TestNewFixHandler_ClusterReportAccepted(t *testing.T) {
	// The counterpart to the above: a report that does carry cluster context is
	// a genuine cluster scan and now loads, so its resources can be patched in
	// memory.
	reportJSON := `{"metadata":{"scanMetadata":{"scanningTarget":0},"targetMetadata":{"clusterContextMetadata":{"contextName":"dev"}}},"generationTime":"2024-01-01T00:00:00Z","results":[]}`
	tmpFile, err := os.CreateTemp("", "report-*.json")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	_, err = tmpFile.WriteString(reportJSON)
	require.NoError(t, err)
	tmpFile.Close()

	handler, err := NewFixHandler(&metav1.FixInfo{ReportFile: tmpFile.Name()})
	require.NoError(t, err)
	assert.True(t, handler.isClusterReport())
}

func TestNewFixHandler_ClusterReportRoundTrip(t *testing.T) {
	// Round-trip case: a cluster report marshaled from reporthandlingv2 types.
	// Cluster is the zero enum value (0) and scanningTarget is tagged omitempty,
	// so scanMetadata serializes as {} with no scanningTarget key. Such a report
	// is still recognized as a cluster scan by its clusterContextMetadata, and
	// is now accepted rather than rejected.
	var report reporthandlingv2.PostureReport
	report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
	report.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{ContextName: "dev"}

	reportJSON, err := json.Marshal(report)
	require.NoError(t, err)
	// sanity-check the round-trip really dropped scanningTarget
	require.Contains(t, string(reportJSON), `"scanMetadata":{}`)

	tmpFile, err := os.CreateTemp("", "report-*.json")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	_, err = tmpFile.Write(reportJSON)
	require.NoError(t, err)
	tmpFile.Close()

	handler, err := NewFixHandler(&metav1.FixInfo{ReportFile: tmpFile.Name()})
	require.NoError(t, err, "a round-tripped cluster report must be recognized despite the dropped enum")
	assert.True(t, handler.isClusterReport())
}

func TestNewFixHandler_EmptyReportGUID(t *testing.T) {
	// Regression test: a valid local scan report may have an empty reportGUID
	// (PostureReportWithSeverity does not serialize reportGUID).
	// NewFixHandler must not reject such reports based on ReportID alone.
	reportJSON := `{"metadata":{"scanMetadata":{"scanningTarget":4},"targetMetadata":{"directoryContextMetadata":{"basePath":"testdata"}}},"generationTime":"2024-01-01T00:00:00Z"}`
	tmpFile, err := os.CreateTemp("", "report-*.json")
	assert.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	_, err = tmpFile.WriteString(reportJSON)
	assert.NoError(t, err)
	tmpFile.Close()

	fixInfo := &metav1.FixInfo{ReportFile: tmpFile.Name()}
	_, err = NewFixHandler(fixInfo)
	// Should NOT fail with "invalid report file" — may fail on localPath stat, but not on empty ReportID
	if err != nil {
		assert.NotContains(t, err.Error(), "invalid report file: not a valid kubescape scan report. Please provide a JSON file generated by 'kubescape scan --format json'")
	}
}

// TestResourceBasePath covers the shapes the report-wide path gets wrong. In both of
// them the resource's own root is an ancestor of the report-wide path rather than a
// descendant, so it must be honoured, not rejected: a single-file scan records the file
// instead of its root, and a multi-input scan records only the first input.
func TestResourceBasePath(t *testing.T) {
	base := t.TempDir()
	ancestor := filepath.Dir(base)
	unrelated := t.TempDir()

	tests := []struct {
		name   string
		source *reporthandling.Source
		want   string
	}{
		{name: "no source at all falls back", source: nil, want: base},
		{name: "empty source path falls back", source: &reporthandling.Source{}, want: base},
		{name: "the report-wide root itself", source: &reporthandling.Source{Path: base}, want: base},
		{name: "an ancestor is honoured, as in a single-file scan", source: &reporthandling.Source{Path: ancestor}, want: ancestor},
		{name: "an unrelated root is honoured, as in a multi-input scan", source: &reporthandling.Source{Path: unrelated}, want: unrelated},
		{name: "a relative root falls back rather than resolving against the cwd", source: &reporthandling.Source{Path: "relative/dir"}, want: base},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &FixHandler{localBasePath: base, fixInfo: &metav1.FixInfo{}}
			assert.Equal(t, tt.want, h.resourceBasePath(&reporthandling.Resource{Source: tt.source}))
		})
	}
}

// TestResourceBasePath_ConstrainedByBasePath covers --base-path, the anchor the caller
// vouches for rather than one the report supplies. Source.Path is report input like any
// other, so it must be held to that anchor too; without this it would be the one way a
// report could still name a fix root outside it.
func TestResourceBasePath_ConstrainedByBasePath(t *testing.T) {
	trusted, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	inside := filepath.Join(trusted, "repo")
	require.NoError(t, os.MkdirAll(inside, 0o750))

	outside, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	tests := []struct {
		name       string
		basePath   string
		sourcePath string
		want       string
	}{
		{name: "inside the trusted anchor is honoured", basePath: trusted, sourcePath: inside, want: inside},
		{name: "the anchor itself is honoured", basePath: trusted, sourcePath: trusted, want: trusted},
		{name: "outside the trusted anchor falls back", basePath: trusted, sourcePath: outside, want: inside},
		{name: "without an anchor any absolute root is honoured", basePath: "", sourcePath: outside, want: outside},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &FixHandler{
				localBasePath: inside,
				fixInfo:       &metav1.FixInfo{BasePath: tt.basePath},
			}
			resource := &reporthandling.Resource{Source: &reporthandling.Source{Path: tt.sourcePath}}
			assert.Equal(t, tt.want, h.resourceBasePath(resource))
		})
	}
}

// TestPrepareResourcesToFix_SingleFileScanInsideRepository is the regression test for a
// single-file scan of a manifest inside a repository whose git metadata is unusable. The
// loader anchors on the repository root, so the report's relative path carries the
// manifest's full path from that root while the File target records only the file. If
// `fix` derives a different anchor than the scan did, the join doubles the intermediate
// directories and every control comes back as "file not found".
func TestPrepareResourcesToFix_SingleFileScanInsideRepository(t *testing.T) {
	repoRoot, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	_, err = gitv5.PlainInit(repoRoot, false)
	require.NoError(t, err)

	relPath := filepath.Join("workloads", "apps", "base", "app", "cronjobs.yaml")
	absPath := filepath.Join(repoRoot, relPath)
	require.NoError(t, os.MkdirAll(filepath.Dir(absPath), 0o750))
	require.NoError(t, os.WriteFile(absPath, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"), 0o600))

	report := singleResourceReport(t, repoRoot, filepath.ToSlash(relPath))
	report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.File
	report.Metadata.ContextMetadata.FileContextMetadata = &reporthandlingv2.FileContextMetadata{FilePath: absPath}

	h, err := NewFixHandlerMock()
	require.NoError(t, err)
	h.reportObj = report
	// what NewFixHandler would derive for this report
	h.localBasePath = getLocalPath(report)

	rfi := h.PrepareResourcesToFix(context.TODO())
	require.Len(t, rfi, 1, "the manifest must resolve; unfixed: %+v", h.unfixedControls)
	assert.Equal(t, absPath, rfi[0].FilePath)
}

// TestPrepareResourcesToFix_RejectsTraversingRelativePath pins the traversal defence on
// the field that can actually carry "..": the relative path recorded for the resource.
func TestPrepareResourcesToFix_RejectsTraversingRelativePath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	outside := filepath.Join(filepath.Dir(base), "outside.yaml")
	require.NoError(t, os.WriteFile(outside, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"), 0o600))
	t.Cleanup(func() { _ = os.Remove(outside) })

	report := singleResourceReport(t, base, "../"+filepath.Base(outside))

	h, err := NewFixHandlerMock()
	require.NoError(t, err)
	h.reportObj = report
	h.localBasePath = base

	rfi := h.PrepareResourcesToFix(context.TODO())
	assert.Empty(t, rfi, "a resource path escaping its root must not be queued for a write")
	require.Len(t, h.unfixedControls, 1)
	assert.Equal(t, "skipped: resource path escapes scanned directory", h.unfixedControls[0].Reason)
}

// singleResourceReport builds a report with one failed YAML resource rooted at
// sourcePath and recorded at relPath.
func singleResourceReport(t *testing.T, sourcePath, relPath string) *reporthandlingv2.PostureReport {
	t.Helper()

	resource := &reporthandling.Resource{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]any{"name": "p"},
			"sourcePath": relPath + ":0",
		},
		Source: &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: sourcePath, RelativePath: relPath},
	}

	return &reporthandlingv2.PostureReport{
		Resources: []reporthandling.Resource{*resource},
		Results: []resourcesresults.Result{{
			ResourceID:  resource.GetID(),
			RawResource: resource,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0001",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "rule-x",
					Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{{
						FixPath: armotypes.FixPath{Path: "spec.containers[0].securityContext.runAsNonRoot", Value: "true"},
					}},
				}},
			}},
		}},
	}
}

// fakeWriteStringCloser lets writeAndClose's Close-time failure be simulated
// deterministically. A real file's Close() essentially never fails for a
// well-formed local write, and the scenario this guards - a filesystem
// (typically NFS) that accepts a Write into its buffer and only reports the
// real failure (e.g. out of space) when the file is closed - can't be
// arranged portably against a real *os.File in a unit test.
type fakeWriteStringCloser struct {
	writeErr error
	closeErr error
	closed   bool
}

func (f *fakeWriteStringCloser) WriteString(s string) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(s), nil
}

func (f *fakeWriteStringCloser) Close() error {
	f.closed = true
	return f.closeErr
}

func TestWriteAndClose_PropagatesCloseError(t *testing.T) {
	// Regression: writeFixesToFile previously closed the file via `defer
	// file.Close()`, discarding any error Close returned. A write can appear
	// to succeed while the filesystem only reports a real failure at Close
	// time, so silently dropping that error would report the fix as written
	// when the file on disk was never actually flushed.
	f := &fakeWriteStringCloser{closeErr: errors.New("no space left on device")}

	err := writeAndClose(f, "fixed: true\n")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no space left on device")
	assert.True(t, f.closed, "Close must still be called even though it fails")
}

func TestWriteAndClose_PropagatesWriteError(t *testing.T) {
	f := &fakeWriteStringCloser{writeErr: errors.New("disk full")}

	err := writeAndClose(f, "fixed: true\n")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk full")
	assert.True(t, f.closed, "Close must still be attempted (best-effort) after a write error")
}

func TestWriteAndClose_Success(t *testing.T) {
	f := &fakeWriteStringCloser{}

	err := writeAndClose(f, "fixed: true\n")

	require.NoError(t, err)
	assert.True(t, f.closed)
}

func TestWriteFixesToFile_RewritesOpenedFile(t *testing.T) {
	path := writeManifest(t, t.TempDir(), "fixed.yaml", "fixed: false # keep no trailing bytes\n")
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	snapshot, err := file.Stat()
	require.NoError(t, err)
	_, err = io.ReadAll(file)
	require.NoError(t, err)

	require.NoError(t, writeFixesToFile(file, snapshot, "fixed: true\n"))

	assert.Equal(t, "fixed: true\n", fileContentOf(t, path))
}

func TestWriteFixesToFile_RejectsChangedManifest(t *testing.T) {
	for _, name := range []string{"replaced", "edited in place", "permissions changed"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if name == "permissions changed" && runtime.GOOS == "windows" {
				t.Skip("POSIX permission changes are not portable on Windows")
			}
			path := writeManifest(t, dir, "deploy.yaml", "kind: Deployment\n")
			stamp := time.Unix(1700000000, 0)
			require.NoError(t, os.Chtimes(path, stamp, stamp))
			file, err := os.OpenFile(path, os.O_RDWR, 0)
			require.NoError(t, err)
			t.Cleanup(func() { _ = file.Close() })
			snapshot, err := file.Stat()
			require.NoError(t, err)
			before, err := io.ReadAll(file)
			require.NoError(t, err)

			changed := "kind: Deployment\nmetadata: {name: new}\n"
			switch name {
			case "replaced":
				// A replacement can preserve the bytes, size, mode, and mtime.
				changed = string(before)
				replacement := writeManifest(t, dir, "replacement.yaml", changed)
				require.NoError(t, os.Chtimes(replacement, stamp, stamp))
				err := os.Rename(replacement, path)
				if err != nil && runtime.GOOS == "windows" {
					t.Skipf("Windows does not allow replacing this open file: %v", err)
				}
				require.NoError(t, err)
			case "permissions changed":
				changed = string(before)
				require.NoError(t, os.Chmod(path, 0400))
			default:
				require.NoError(t, os.WriteFile(path, []byte(changed), 0600))
			}

			err = writeFixesToFile(file, snapshot, "kind: Deployment\nspec: {replicas: 2}\n")
			require.ErrorContains(t, err, "manifest changed while applying fixes")
			assert.Equal(t, changed, fileContentOf(t, path))
			if name == "replaced" {
				_, err := file.Seek(0, io.SeekStart)
				require.NoError(t, err)
				held, err := io.ReadAll(file)
				require.NoError(t, err)
				assert.Equal(t, before, held, "the detached file must not be written after a detected replacement")
			}
		})
	}
}

// TestNewFixHandler_PaddedBasePath: a valid --base-path with surrounding whitespace is
// accepted (the CLI trims it, direct callers may not), and the stored value is the
// trimmed one, so a resource below it keeps its own source path instead of falling
// back to the report-wide root.
func TestNewFixHandler_PaddedBasePath(t *testing.T) {
	trusted, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	report := reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: trusted},
			},
		},
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	reportFile := filepath.Join(trusted, "report.json")
	require.NoError(t, os.WriteFile(reportFile, raw, 0o600))

	fixInfo := &metav1.FixInfo{ReportFile: reportFile, BasePath: "  " + trusted + "\t"}
	handler, err := NewFixHandler(fixInfo)
	require.NoError(t, err)
	assert.Equal(t, trusted, handler.fixInfo.BasePath)

	sourcePath := filepath.Join(trusted, "deploy.yaml")
	require.NoError(t, os.WriteFile(sourcePath, []byte("kind: Deployment\n"), 0o600))
	resource := &reporthandling.Resource{Source: &reporthandling.Source{Path: sourcePath}}
	assert.Equal(t, sourcePath, handler.resourceBasePath(resource), "a resource below the padded base path must keep its source path")
}
