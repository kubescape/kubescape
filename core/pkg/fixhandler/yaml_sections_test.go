package fixhandler

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prepareUnsplit is PrepareYAML for a source that is edited as a whole.
func prepareUnsplit(source string) *PreparedYAML {
	prepared := PrepareYAML(source)
	prepared.sections = []yamlSection{{text: source}}
	return prepared
}

// TestEditOneSectionMatchesWholeFile edits every document of a file, once with
// the file split into sections and once as a whole. Both have to agree.
func TestEditOneSectionMatchesWholeFile(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join("testdata", "*", "*-input*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, inputs)
	var fixtures strings.Builder
	for _, input := range inputs {
		content, err := os.ReadFile(input)
		require.NoError(t, err)
		fixtures.Write(content)
		fixtures.WriteString("\n---\n")
	}

	const pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\nspec:\n  hostPID: true\n  containers:\n  - name: a\n    image: nginx\n"
	first, second := fmt.Sprintf(pod, "first"), fmt.Sprintf(pod, "second")
	note := "  note: %s\n    text\n\n"
	tests := map[string]string{
		"fixtures":                     fixtures.String(),
		"plain":                        first + "---\n" + second,
		"marker first":                 "---\n" + first + "---\n" + second,
		"comment before marker":        "# a\n---\n" + first + "# b\n---  # c\n# d\n" + second,
		"empty documents":              "---\n---\n" + first + "---\n\n---\n# only a comment\n---\n" + second + "---\n",
		"content on marker line":       first + "--- {apiVersion: v1, kind: Pod, metadata: {name: flow}, spec: {hostPID: true}}\n---\n" + second,
		"no final line break":          first + "---\n" + strings.TrimSuffix(second, "\n"),
		"kept block scalar":            first + fmt.Sprintf(note, "|+") + "---\n" + second + fmt.Sprintf(note, "|+"),
		"block scalar without a break": first + "---\n" + second + "  note: |\n    text",
		"dashes in a scalar":           first + "  note: |\n    ---\n    ----\n  other: ---x\n---\n" + second,
		"longer dashes":                first + "# x\n#---\n---\n" + second,
		"document end marker":          first + "...\n---\n" + second + "...\n",
		"end marker, no start marker":  first + "...\n" + second,
		"directive":                    "%YAML 1.1\n---\n" + first + "...\n%YAML 1.1\n---\n" + second,
		"list between":                 first + "---\napiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata: {name: item}\n---\n" + second,
		"anchor in each document":      first + "  x: &a {b: 1}\n  y: *a\n---\n" + second + "  x: &a {b: 2}\n  y: *a\n",
		"next line character":          strings.ReplaceAll(first, "nginx\n", "nginx # a\u0085") + "---\n" + second,
		"byte order mark":              "\ufeff" + first + "---\n" + second,
		"invalid":                      first + "---\na: [1, 2\n",
		"not split at a lone CR":       strings.ReplaceAll(first, "\n", "\r") + "---\n" + second,
	}
	edits := []string{
		`.spec.hostPID |= false`,
		`.spec.containers[0].securityContext.privileged |= false`,
		`.spec.containers[0].image |= "a: b\n"`,
		`.spec.containers += {"name": "b"}`,
		`.metadata.labels.app |= "x"`,
		`.spec.template.spec.containers[0].securityContext.runAsUser |= 1000`,
		`.spec.missing[3].x |= 1`,
	}
	for name, unix := range tests {
		for _, source := range []string{unix, strings.ReplaceAll(unix, "\n", "\r\n")} {
			t.Run(name, func(t *testing.T) {
				split, whole := PrepareYAML(source), prepareUnsplit(source)
				var expressions []string
				for document := range 60 {
					for _, edit := range edits {
						expressions = append(expressions, fmt.Sprintf("select(di==%d)%s", document, edit))
					}
					expressions = append(expressions, fmt.Sprintf("del(select(di==%d).spec.hostPID)", document), fmt.Sprintf("del(select(di==%d).spec.containers)", document))
				}
				expressions = append(expressions,
					`.spec.hostPID |= false`,
					// Several edits, to and fro between documents.
					`select(di==0).spec.hostPID |= false | select(di==1).spec.hostIPC |= true | select(di==0).spec.x |= 1 | del(select(di==0).spec.hostPID)`,
				)
				edited := 0
				for _, expression := range expressions {
					want, wantErr := whole.Apply(t.Context(), expression)
					got, gotErr := split.Apply(t.Context(), expression)
					assert.Equal(t, wantErr == nil, gotErr == nil, "%s: %v, %v", expression, wantErr, gotErr)
					assert.Equal(t, want, got, expression)
					if wantErr == nil && want != source {
						edited++
					}
				}
				// The parser rejects the other two.
				if name != "invalid" && name != "end marker, no start marker" {
					assert.Positive(t, edited)
				}
			})
		}
	}
}

// TestLineBreakOfAddedLine adds a line after a last line without a line break.
// It gets the line break that the rest of the file has by then, which an earlier
// edit of another document can have changed.
func TestLineBreakOfAddedLine(t *testing.T) {
	const addLine = `select(di==1).y |= 2`
	tests := []struct {
		name, source, expression, want string
	}{
		{"CRLF in another document", "a: 1\r\nb: 2\n---\nx: 1", addLine, "a: 1\r\nb: 2\n---\nx: 1\r\ny: 2"},
		{"only CRLF removed before", "a: 1\r\nb: 2\n---\nx: 1", `del(select(di==0).a) | ` + addLine, "b: 2\n---\nx: 1\ny: 2"},
		{"one of two CRLF removed", "a: 1\r\nb: 2\r\n---\nx: 1", `del(select(di==0).a) | ` + addLine, "b: 2\r\n---\nx: 1\r\ny: 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prepared := PrepareYAML(tt.source)
			// The second round must not see the edits of the first.
			for range 2 {
				got, err := prepared.Apply(t.Context(), tt.expression)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
			whole, err := prepareUnsplit(tt.source).Apply(t.Context(), tt.expression)
			require.NoError(t, err)
			assert.Equal(t, tt.want, whole)
		})
	}
}

// TestEditThatLeavesAnotherLineBreakBeforeAMarker removes the last line of a
// document, so that the line break before it is the one before the next "---".
func TestEditThatLeavesAnotherLineBreakBeforeAMarker(t *testing.T) {
	for name, lineBreak := range map[string]string{"CR": "\r", "next line": "\u0085", "line separator": "\u2028", "CRLF": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			source := "a: 1" + lineBreak + "b: 2\n---\na: 1\nb: 2\n"
			for _, expression := range []string{
				`del(select(di==0).b)`,
				`del(select(di==0).b) | select(di==0).c |= 3`,
				`select(di==1).a |= 5 | del(select(di==0).b) | select(di==1).c |= 3`,
			} {
				want, err := prepareUnsplit(source).Apply(t.Context(), expression)
				require.NoError(t, err)
				got, err := PrepareYAML(source).Apply(t.Context(), expression)
				require.NoError(t, err, expression)
				assert.Equal(t, want, got, expression)
			}
		})
	}
}
