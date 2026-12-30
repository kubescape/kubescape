package lsp

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

func startSessionWithFixerAndOptions(
	t *testing.T,
	scan func(context.Context, []string) (scanFindings, error),
	planner fixPlanner,
	opts Options,
) *session {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	debounce := opts.Debounce
	if debounce <= 0 {
		debounce = 10 * time.Millisecond
	}
	srv := newServer(scan, debounce)
	srv.fix = planner
	srv.scanOnChange = opts.ScanOnChange
	srv.exceptionsPath = strings.TrimSpace(opts.ExceptionsPath)

	s := &session{
		t:       t,
		toSrv:   inW,
		frames:  make(chan json.RawMessage, 64),
		ended:   make(chan result, 1),
		cancel:  cancel,
		dir:     t.TempDir(),
		scanned: make(chan []string, 32),
	}

	go func() {
		defer close(s.ended)
		code, err := serveWithServer(ctx, inR, outW, srv)
		_ = outW.Close()
		s.ended <- result{code: code, err: err}
	}()
	go func() {
		r := bufio.NewReader(outR)
		for {
			frame, err := readFrame(r)
			if err != nil {
				close(s.frames)
				return
			}
			s.frames <- frame
		}
	}()

	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		<-s.ended
	})
	return s
}

func openDocText(s *session, docURI string, version int, text string) {
	s.t.Helper()
	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        docURI,
			"languageId": "yaml",
			"version":    version,
			"text":       text,
		},
	})
}

func TestAppendExceptionEntry_StructureEscapingAndPreservation(t *testing.T) {
	t.Run("creates scoped policy from empty input", func(t *testing.T) {
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry(nil, f)
		require.NoError(t, err)
		require.True(t, added)

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[0].Name)
		assert.Equal(t, "postureExceptionPolicy", policies[0].PolicyType)
		assert.Equal(t, []armotypes.PostureExceptionPolicyActions{armotypes.Disable}, policies[0].Actions)
		require.NotNil(t, policies[0].Reason)
		assert.Equal(t, defaultExceptionReason, *policies[0].Reason)
		require.Len(t, policies[0].Resources, 1)
		assert.Equal(t, map[string]string{
			"kind":      "Pod",
			"name":      "redis",
			"namespace": "default",
		}, policies[0].Resources[0].Attributes)
		require.Len(t, policies[0].PosturePolicies, 1)
		assert.Equal(t, "C-0017", policies[0].PosturePolicies[0].ControlID)
	})

	t.Run("escapes regex metacharacters and pins empty namespace to ^$", func(t *testing.T) {
		f := fileFinding{
			ControlID:    "C-0017",
			ResourceKind: "CustomResourceDefinition",
			ResourceName: "widgets.example.com",
		}
		got, added, err := appendExceptionEntry([]byte("[]\n"), f)
		require.NoError(t, err)
		require.True(t, added)

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, map[string]string{
			"kind":      "CustomResourceDefinition",
			"name":      `widgets\.example\.com`,
			"namespace": "^$",
		}, policies[0].Resources[0].Attributes)
	})

	t.Run("pins Namespace kind to its own name on namespace axis", func(t *testing.T) {
		f := fileFinding{
			ControlID:    "C-0013",
			ResourceKind: "Namespace",
			ResourceName: "team.alpha",
		}
		got, added, err := appendExceptionEntry([]byte("[]"), f)
		require.NoError(t, err)
		require.True(t, added)

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, map[string]string{
			"kind":      "Namespace",
			"name":      `team\.alpha`,
			"namespace": `team\.alpha`,
		}, policies[0].Resources[0].Attributes)
	})

	t.Run("preserves existing entries with extra fields, BOM, and indentation", func(t *testing.T) {
		existing := "\ufeff[\n    {\n        \"name\": \"custom-existing\",\n        \"policyType\": \"postureExceptionPolicy\",\n        \"reason\": \"keep-me\",\n        \"actions\": [\n            \"disable\"\n        ],\n        \"resources\": [\n            {\n                \"designatorType\": \"Attributes\",\n                \"attributes\": {\n                    \"kind\": \"Deployment\",\n                    \"name\": \"other\",\n                    \"namespace\": \"prod\"\n                }\n            }\n        ],\n        \"posturePolicies\": [\n            {\n                \"frameworkName\": \"NSA\"\n            }\n        ]\n    }\n]\n"
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry([]byte(existing), f)
		require.NoError(t, err)
		require.True(t, added)
		assert.Contains(t, got, `"reason": "keep-me"`, "existing extra fields must be preserved losslessly")
		assert.Contains(t, got, `"frameworkName": "NSA"`)
		assert.Contains(t, got, "\n    {", "4-space indentation from existing file should be preserved")

		// Re-running for the same finding deduplicates instead of appending twice.
		_, addedAgain, err := appendExceptionEntry([]byte(got), f)
		require.NoError(t, err)
		assert.False(t, addedAgain, "duplicate exception should not be appended")
	})

	t.Run("generates unique name on slug collision with different scope", func(t *testing.T) {
		existing := `[
  {
    "name": "exclude-c-0017-default-pod-redis",
    "policyType": "postureExceptionPolicy",
    "actions": ["disable"],
    "resources": [
      {
        "designatorType": "Attributes",
        "attributes": {
          "kind": "Deployment",
          "name": "other",
          "namespace": "default"
        }
      }
    ],
    "posturePolicies": [{"controlID": "C-0017"}]
  }
]`
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry([]byte(existing), f)
		require.NoError(t, err)
		require.True(t, added)

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 2)
		assert.Equal(t, "exclude-c-0017-default-pod-redis-2", policies[1].Name)
	})

	t.Run("rejects invalid JSON without mutating", func(t *testing.T) {
		for _, bad := range []string{`{"not":"an-array"}`, `[] trailing`, `null []`, "[]\u00a0", "\u00a0[]", "\ufeff\ufeff[]"} {
			_, added, err := appendExceptionEntry([]byte(bad), fileFinding{
				ControlID:    "C-0017",
				ResourceKind: "Pod",
				ResourceName: "redis",
			})
			require.Error(t, err, "input %q must be rejected", bad)
			assert.False(t, added)
		}
	})

	t.Run("replaces standalone null token with a one-entry array", func(t *testing.T) {
		existing := "  null\n"
		doc, err := prepareExceptionsDocument(existing, encodingUTF8, false)
		require.NoError(t, err)
		insertText, added, err := doc.buildInsertion(fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		})
		require.NoError(t, err)
		require.True(t, added)

		patched := applyTestEdits(existing, []any{
			map[string]any{
				"range": map[string]any{
					"start": map[string]any{"line": float64(doc.insertRange.Start.Line), "character": float64(doc.insertRange.Start.Character)},
					"end":   map[string]any{"line": float64(doc.insertRange.End.Line), "character": float64(doc.insertRange.End.Character)},
				},
				"newText": insertText,
			},
		})
		assert.True(t, strings.HasPrefix(patched, "  ["), "leading whitespace before null should remain untouched")
		assert.True(t, strings.HasSuffix(patched, "]\n"), "trailing newline after null should remain untouched")

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patched), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[0].Name)
	})

	t.Run("appends compactly to single-line array with brackets, quotes, and emoji in strings", func(t *testing.T) {
		existing := `[{"name":"existing","policyType":"postureExceptionPolicy","actions":["disable"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Deployment","name":"other","namespace":"prod"}}],"posturePolicies":[{"controlID":"C-0017"}],"reason":"keep ] and \" and 🚀"}]`
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry([]byte(existing), f)
		require.NoError(t, err)
		require.True(t, added)
		assert.NotContains(t, got, "\n", "compact single-line array should stay compact")
		assert.True(t, strings.HasPrefix(got, existing[:len(existing)-1]+","), "existing compact prefix must be preserved byte-for-byte")

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 2)
		require.NotNil(t, policies[0].Reason)
		assert.Equal(t, `keep ] and " and 🚀`, *policies[0].Reason)
		assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[1].Name)
	})

	t.Run("preserves CRLF line endings when appending", func(t *testing.T) {
		existing := "[\r\n  {\r\n    \"name\": \"existing\",\r\n    \"policyType\": \"postureExceptionPolicy\",\r\n    \"actions\": [\"disable\"],\r\n    \"resources\": [],\r\n    \"posturePolicies\": []\r\n  }\r\n]\r\n"
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry([]byte(existing), f)
		require.NoError(t, err)
		require.True(t, added)
		assert.Contains(t, got, "},\r\n  {\r\n")
		assert.NotContains(t, strings.ReplaceAll(got, "\r\n", ""), "\n", "all newlines should remain CRLF")

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 2)
	})

	t.Run("preserves lone-CR line endings and infers CR-separated indentation", func(t *testing.T) {
		for _, existing := range []string{
			"[\r  {\r    \"name\": \"existing\",\r    \"policyType\": \"postureExceptionPolicy\",\r    \"actions\": [\"disable\"],\r    \"resources\": [],\r    \"posturePolicies\": []\r  }\r]\r",
			"[{\r\t\"name\": \"existing\",\r\t\"policyType\": \"postureExceptionPolicy\",\r\t\"actions\": [\"disable\"],\r\t\"resources\": [],\r\t\"posturePolicies\": []\r}]\r",
		} {
			f := fileFinding{
				ControlID:         "C-0017",
				ResourceKind:      "Pod",
				ResourceName:      "redis",
				ResourceNamespace: "default",
			}
			got, added, err := appendExceptionEntry([]byte(existing), f)
			require.NoError(t, err)
			require.True(t, added)
			assert.NotContains(t, got, "\n", "lone-CR file must not introduce LF characters")
			if strings.Contains(existing, "\r\t") {
				assert.Contains(t, got, "},\r\t{\r\t\t", "lone-CR tab indentation must be inferred when first '{' is on line 0")
			} else {
				assert.Contains(t, got, "},\r  {\r")
			}

			var policies []armotypes.PostureExceptionPolicy
			require.NoError(t, json.Unmarshal([]byte(got), &policies))
			require.Len(t, policies, 2)
		}
	})

	t.Run("preserves blank lines and trailing whitespace with zero-width edits", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			existing string
			wantSub  string
		}{
			{
				name:     "empty multiline array with blank line",
				existing: "[\n\n]\n",
				wantSub:  "\n  }\n\n]\n",
			},
			{
				name:     "nonempty multiline array with blank line before closing bracket",
				existing: "[\n  {\n    \"name\": \"existing\",\n    \"policyType\": \"postureExceptionPolicy\",\n    \"actions\": [\"disable\"],\n    \"resources\": [],\n    \"posturePolicies\": []\n  }\n\n]\n",
				wantSub:  "\n  }\n\n]\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc, err := prepareExceptionsDocument(tc.existing, encodingUTF8, false)
				require.NoError(t, err)
				assert.Equal(t, doc.insertRange.Start, doc.insertRange.End, "edit range must be zero-width")
				assert.Equal(t, int64(0), doc.replacedBytes, "zero-width edit must not subtract retained whitespace")

				insertText, added, err := doc.buildInsertion(fileFinding{
					ControlID:         "C-0017",
					ResourceKind:      "Pod",
					ResourceName:      "redis",
					ResourceNamespace: "default",
				})
				require.NoError(t, err)
				require.True(t, added)

				patched := applyTestEdits(tc.existing, []any{
					map[string]any{
						"range": map[string]any{
							"start": map[string]any{"line": float64(doc.insertRange.Start.Line), "character": float64(doc.insertRange.Start.Character)},
							"end":   map[string]any{"line": float64(doc.insertRange.End.Line), "character": float64(doc.insertRange.End.Character)},
						},
						"newText": insertText,
					},
				})
				assert.Contains(t, patched, tc.wantSub, "existing blank line before closing bracket must be preserved")
				assert.Equal(t, int64(len(patched)), doc.finalSavedByteSize(insertText), "saved byte size must include retained whitespace")

				var policies []armotypes.PostureExceptionPolicy
				require.NoError(t, json.Unmarshal([]byte(patched), &policies))
				require.NotEmpty(t, policies)
			})
		}
	})

	t.Run("does not treat a framework-scoped policy as an equivalent framework-agnostic exclusion", func(t *testing.T) {
		existing := `[
  {
    "name": "exclude-c-0017-mitre-only",
    "policyType": "postureExceptionPolicy",
    "actions": ["disable"],
    "resources": [
      {
        "designatorType": "Attributes",
        "attributes": {
          "kind": "Pod",
          "name": "redis",
          "namespace": "default"
        }
      }
    ],
    "posturePolicies": [
      {
        "frameworkName": "MITRE",
        "controlID": "C-0017"
      }
    ]
  }
]`
		f := fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
		got, added, err := appendExceptionEntry([]byte(existing), f)
		require.NoError(t, err)
		require.True(t, added, "framework-scoped MITRE policy must not suppress framework-agnostic Exclude action")

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(got), &policies))
		require.Len(t, policies, 2)
		assert.Equal(t, "MITRE", policies[0].PosturePolicies[0].FrameworkName)
		assert.Equal(t, "", policies[1].PosturePolicies[0].FrameworkName)
		assert.Equal(t, "C-0017", policies[1].PosturePolicies[0].ControlID)

		// Once the framework-agnostic policy exists, a second call deduplicates.
		_, addedAgain, err := appendExceptionEntry([]byte(got), f)
		require.NoError(t, err)
		assert.False(t, addedAgain, "framework-agnostic generated entry must still deduplicate")
	})
}

// The exception the action writes selects an RBAC subject, not the binding its
// finding is shown in, so the title says that it covers all of them.
func TestExcludeActionTitle(t *testing.T) {
	tests := []struct {
		name    string
		finding fileFinding
		want    string
	}{
		{
			name:    "namespaced workload",
			finding: fileFinding{ControlID: "C-0017", ResourceKind: "Pod", ResourceName: "redis", ResourceNamespace: "default"},
			want:    "Kubescape: Exclude C-0017 for Pod/redis (default)",
		},
		{
			name:    "workload without a namespace",
			finding: fileFinding{ControlID: "C-0017", ResourceKind: "Pod", ResourceName: "redis"},
			want:    "Kubescape: Exclude C-0017 for Pod/redis",
		},
		{
			name:    "service account in a binding",
			finding: fileFinding{ControlID: "C-0035", ResourceKind: "ServiceAccount", ResourceName: "robot", ResourceNamespace: "prod", RBACSubject: true},
			want:    "Kubescape: Exclude C-0035 for ServiceAccount/robot (prod) in every binding",
		},
		{
			name:    "user in a binding",
			finding: fileFinding{ControlID: "C-0035", ResourceKind: "User", ResourceName: "alice", RBACSubject: true},
			want:    "Kubescape: Exclude C-0035 for User/alice in every binding",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, excludeActionTitle(tt.finding))
		})
	}
}

func TestCodeAction_ExcludeAction_CapabilitiesAndFilters(t *testing.T) {
	diag := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: 0, Character: 0},
			End:   protocol.Position{Line: 0, Character: 0},
		},
		Code:    protocol.String("C-0017"),
		Message: protocol.String("Immutable container filesystem (Pod/redis)"),
	}

	makeFinding := func() fileFinding {
		return fileFinding{
			Diagnostic:        diag,
			ControlID:         "C-0017",
			ControlName:       "Immutable container filesystem",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		}
	}

	t.Run("missing exceptions file uses CreateFile when client supports documentChanges + create", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				// Empty reportBytes verifies Exclude still appears even when Fix
				// cannot run (e.g., non-fixable controls or external scanner).
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges":    true,
						"resourceOperations": []string{"create", "rename", "delete"},
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions, ok := resp["result"].([]any)
		require.True(t, ok)
		require.Len(t, actions, 1)

		action := actions[0].(map[string]any)
		assert.Equal(t, "Kubescape: Exclude C-0017 for Pod/redis (default)", action["title"])
		assert.Equal(t, string(codeActionKindQuickFixKubescape), action["kind"])
		assert.Equal(t, false, action["isPreferred"])

		edit := action["edit"].(map[string]any)
		docChanges := edit["documentChanges"].([]any)
		require.Len(t, docChanges, 2)

		createOp := docChanges[0].(map[string]any)
		assert.Equal(t, "create", createOp["kind"])
		assert.Equal(t, uriFromPath(exceptionsPath), createOp["uri"])
		createOpts, ok := createOp["options"].(map[string]any)
		require.True(t, ok, "CreateFile must include explicit options forbidding silent overwrite/ignore")
		assert.Equal(t, false, createOpts["overwrite"])
		assert.Equal(t, false, createOpts["ignoreIfExists"])

		textOp := docChanges[1].(map[string]any)
		textDoc := textOp["textDocument"].(map[string]any)
		assert.Equal(t, uriFromPath(exceptionsPath), textDoc["uri"])
		assert.Nil(t, textDoc["version"], "unopened/newly created document must carry null version per LSP 3.17")

		edits := textOp["edits"].([]any)
		require.Len(t, edits, 1)
		newText := edits[0].(map[string]any)["newText"].(string)
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(newText), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0017", policies[0].PosturePolicies[0].ControlID)
	})

	t.Run("file creation race fails CreateFile cleanly and recomputed action appends validly", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges":    true,
						"resourceOperations": []string{"create"},
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// 1. Compute Exclude action while exceptions.json does not exist yet.
		staleResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, staleResp["error"])
		staleActions := staleResp["result"].([]any)
		require.Len(t, staleActions, 1)
		staleDocChanges := staleActions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)

		// 2. Race: another process creates exceptions.json before the edit applies.
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close() })
		exceptionsURI := uriFromPath(exceptionsPath)

		// 3. Per LSP 3.17, applying CreateFile without ignoreIfExists/overwrite on an
		// existing file MUST fail and abort the WorkspaceEdit so the file is untouched.
		err = applyWorkspaceDocumentChanges(t, root, exceptionsURI, staleDocChanges)
		require.Error(t, err, "stale CreateFile must fail when file already exists instead of concatenating JSON arrays")
		afterAbort, readErr := os.ReadFile(exceptionsPath)
		require.NoError(t, readErr)
		assert.Equal(t, "[]\n", string(afterAbort), "existing exceptions.json must remain uncorrupted")

		// 4. Recomputing while still closed without applyEdit withholds unguarded edits;
		// once opened in the editor, recomputing produces a versioned edit that appends cleanly.
		withheldResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, withheldResp["error"])
		assert.Empty(t, withheldResp["result"], "closed existing file without applyEdit must not emit unguarded edit")

		openDocText(s, exceptionsURI, 1, "[]\n")
		freshResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, freshResp["error"])
		freshActions := freshResp["result"].([]any)
		require.Len(t, freshActions, 1)
		freshDocChanges := freshActions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.Len(t, freshDocChanges, 1, "recomputed edit for existing file must not emit CreateFile")

		require.NoError(t, applyWorkspaceDocumentChanges(t, root, exceptionsURI, freshDocChanges))
		finalBytes, readErr := os.ReadFile(exceptionsPath)
		require.NoError(t, readErr)
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal(finalBytes, &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0017", policies[0].PosturePolicies[0].ControlID)
	})

	t.Run("missing exceptions file omits action when client lacks create capability", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId":    nil,
			"rootUri":      uriFromPath(dir),
			"capabilities": map[string]any{},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		assert.Empty(t, resp["result"])
	})

	t.Run("existing exceptions file uses plain changes for minimal client and never appears in source.fixAll", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete:    true,
				reportBytes: []byte(`{"stub":true}`),
				byFile:      map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings:    map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
			return fixPlan{patchedText: req.documentText + "  readOnlyRootFilesystem: true\n"}, nil
		}, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId":    nil,
			"rootUri":      uriFromPath(dir),
			"capabilities": map[string]any{},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Closed existing file must be withheld for a minimal client without documentChanges version guard.
		closedResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, closedResp["error"])
		closedActions := closedResp["result"].([]any)
		require.Len(t, closedActions, 1, "minimal client must only receive Fix when exceptions.json is closed")
		assert.Contains(t, closedActions[0].(map[string]any)["title"], "Kubescape: Fix C-0017")

		// Even when exceptions.json is opened, a client without documentChanges
		// cannot enforce a version guard, so unversioned Exclude is withheld.
		openDocText(s, uriFromPath(exceptionsPath), 1, "[]\n")
		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions := resp["result"].([]any)
		require.Len(t, actions, 1, "client without documentChanges must withhold unversioned Exclude and not trigger FixAll")
		assert.Contains(t, actions[0].(map[string]any)["title"], "Kubescape: Fix C-0017")
		assert.Equal(t, true, actions[0].(map[string]any)["isPreferred"])

		// source.fixAll.kubescape must NEVER return Exclude actions.
		fixAllResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context": map[string]any{
				"only":        []string{string(codeActionKindSourceFixAllKubescape)},
				"diagnostics": []any{diag},
			},
		})
		require.Nil(t, fixAllResp["error"])
		fixAllActions := fixAllResp["result"].([]any)
		require.Len(t, fixAllActions, 1)
		assert.Equal(t, "Kubescape: Fix all auto-fixable issues", fixAllActions[0].(map[string]any)["title"])
	})

	t.Run("reads unsaved open exceptions.json buffer and carries exact version", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{"documentChanges": true},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		exceptionsURI := uriFromPath(exceptionsPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		// Open exceptions.json with an unsaved in-memory entry for another control.
		unsavedExceptions := `[
  {
    "name": "already-in-buffer",
    "policyType": "postureExceptionPolicy",
    "actions": ["disable"],
    "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod", "name": "redis", "namespace": "default"}}],
    "posturePolicies": [{"controlID": "C-0013"}]
  }
]
`
		openDocText(s, exceptionsURI, 7, unsavedExceptions)
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions := resp["result"].([]any)
		require.Len(t, actions, 1)

		docChanges := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.Len(t, docChanges, 1)
		textDoc := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
		assert.Equal(t, float64(7), textDoc["version"], "open exceptions buffer must use its synchronized editor version")
		patched := applyTestEdits(unsavedExceptions, docChanges[0].(map[string]any)["edits"].([]any))
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patched), &policies))
		require.Len(t, policies, 2, "must preserve unsaved C-0013 entry while appending C-0017")
		assert.Equal(t, "already-in-buffer", policies[0].Name)
		assert.Equal(t, "C-0017", policies[1].PosturePolicies[0].ControlID)
	})

	t.Run("resolves unsaved open exceptions buffer through symlink alias", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		targetDir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)

		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))

		realExceptionsPath := filepath.Join(targetDir, "real-exceptions.json")
		require.NoError(t, os.WriteFile(realExceptionsPath, []byte("[]\n"), 0o600))
		linkExceptionsPath := filepath.Join(dir, "exceptions.json")
		if err := os.Symlink(realExceptionsPath, linkExceptionsPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}

		// Configure the LSP server with the symlink path while the editor opens the
		// real target path with unsaved changes.
		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: linkExceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{"documentChanges": true},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		realURI := uriFromPath(realExceptionsPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		unsavedReal := `[
  {
    "name": "unsaved-via-real-path",
    "policyType": "postureExceptionPolicy",
    "actions": ["disable"],
    "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod", "name": "redis", "namespace": "default"}}],
    "posturePolicies": [{"controlID": "C-0013"}]
  }
]
`
		openDocText(s, realURI, 5, unsavedReal)
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions := resp["result"].([]any)
		require.Len(t, actions, 1)

		docChanges := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.Len(t, docChanges, 1)
		textDoc := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
		assert.Equal(t, realURI, textDoc["uri"], "edit must target the open alias document's URI")
		assert.Equal(t, float64(5), textDoc["version"], "edit must carry the open alias document's version")

		patched := applyTestEdits(unsavedReal, docChanges[0].(map[string]any)["edits"].([]any))
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patched), &policies))
		require.Len(t, policies, 2, "must preserve unsaved entry from the symlink target buffer")
		assert.Equal(t, "unsaved-via-real-path", policies[0].Name)
		assert.Equal(t, "C-0017", policies[1].PosturePolicies[0].ControlID)
	})

	t.Run("decodes unopened UTF-16LE exceptions file and requires open document for LSP edit", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, encodeUTF16LEWithBOM("[]\n"), 0o600))

		// Verify snapshot loader decodes unopened UTF-16LE cleanly while LSP withholds unversioned closed edits.
		snap, snapErr := loadExceptionsSnapshot(exceptionsPath, func(string) (document, bool) { return document{}, false }, true, true)
		require.NoError(t, snapErr)
		insertText, added, insErr := snap.doc.buildInsertion(makeFinding())
		require.NoError(t, insErr)
		require.True(t, added)
		patchedClosed := applyTestEdits("[]\n", []any{map[string]any{
			"range":   map[string]any{"start": map[string]any{"line": float64(snap.doc.insertRange.Start.Line), "character": float64(snap.doc.insertRange.Start.Character)}, "end": map[string]any{"line": float64(snap.doc.insertRange.End.Line), "character": float64(snap.doc.insertRange.End.Character)}},
			"newText": insertText,
		}})
		var closedPolicies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patchedClosed), &closedPolicies))
		require.Len(t, closedPolicies, 1)
		assert.Equal(t, "C-0017", closedPolicies[0].PosturePolicies[0].ControlID)

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{"documentChanges": true},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		closedResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, closedResp["error"])
		assert.Empty(t, closedResp["result"], "closed existing UTF-16LE file must withhold unversioned Exclude action")

		// Once opened in the editor, LSP probes UTF-16LE BOM and returns a versioned edit.
		openDocText(s, uriFromPath(exceptionsPath), 2, "[]\n")
		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions := resp["result"].([]any)
		require.Len(t, actions, 1)
		docChanges := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.Len(t, docChanges, 1)
		assert.EqualValues(t, 2, docChanges[0].(map[string]any)["textDocument"].(map[string]any)["version"])
		patched := applyTestEdits("[]\n", docChanges[0].(map[string]any)["edits"].([]any))
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patched), &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0017", policies[0].PosturePolicies[0].ControlID)
	})

	t.Run("enforces scanner policy size limit for exclude edits", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		// Compute exact expected output size for one appended entry.
		expectedOut, added, err := appendExceptionEntry([]byte("[]\n"), makeFinding())
		require.NoError(t, err)
		require.True(t, added)
		exactUTF8Size := int64(len(expectedOut))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {makeFinding()}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{"documentChanges": true},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()
		exceptionsURI := uriFromPath(exceptionsPath)
		openDocText(s, exceptionsURI, 1, "[]\n")

		// 1. One byte below output size: reject the edit so saving cannot exceed the scanner limit.
		maxExceptionsFileBytes = exactUTF8Size - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "Exclude edit exceeding scanner policy size limit must be withheld")

		// 2. At the exact output size: edit fits and must still be offered.
		maxExceptionsFileBytes = exactUTF8Size
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		assert.Len(t, fitResp["result"].([]any), 1, "Exclude edit fitting within scanner policy size limit must be offered")

		// 3. UTF-16LE file takes 2 bytes per code unit + 2-byte BOM when saved back;
		// the UTF-8 size limit is too small for the UTF-16 output, so withhold it.
		require.NoError(t, os.WriteFile(exceptionsPath, encodeUTF16LEWithBOM("[]\n"), 0o600))
		s.notify("textDocument/didClose", map[string]any{"textDocument": map[string]any{"uri": exceptionsURI}})
		openDocText(s, exceptionsURI, 2, "[]\n")
		utf16OverResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, utf16OverResp["error"])
		assert.Empty(t, utf16OverResp["result"], "UTF-16 Exclude edit exceeding limit after UTF-16 encoding must be withheld")
	})
}

func TestCodeAction_ExcludeAction_OpenUTF16BufferSizeLimit(t *testing.T) {
	diag := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: 0, Character: 0},
			End:   protocol.Position{Line: 0, Character: 0},
		},
		Code:    protocol.String("C-0017"),
		Message: protocol.String("Immutable container filesystem (Pod/redis)"),
	}
	finding := fileFinding{
		Diagnostic:        diag,
		ControlID:         "C-0017",
		ControlName:       "Immutable container filesystem",
		ResourceKind:      "Pod",
		ResourceName:      "redis",
		ResourceNamespace: "default",
	}

	unsavedBuffer := "[\n  {\n    \"name\": \"unsaved-buffer-entry\",\n    \"policyType\": \"postureExceptionPolicy\",\n    \"actions\": [\"disable\"],\n    \"resources\": [\n      {\n        \"designatorType\": \"Attributes\",\n        \"attributes\": {\n          \"kind\": \"Deployment\",\n          \"name\": \"other\",\n          \"namespace\": \"prod\"\n        }\n      }\n    ],\n    \"posturePolicies\": [{\"controlID\": \"C-0017\"}],\n    \"reason\": \"unsaved edit 🚀\"\n  }\n]\n"
	expectedUpdated, added, err := appendExceptionEntry([]byte(unsavedBuffer), finding)
	require.NoError(t, err)
	require.True(t, added)
	exactUTF8Size := int64(len(expectedUpdated))
	exactUTF16Size := int64(len(encodeUTF16LEWithBOM(expectedUpdated)))
	require.Greater(t, exactUTF16Size, exactUTF8Size)

	for _, tc := range []struct {
		name   string
		encode func(string) []byte
	}{
		{name: "UTF-16LE", encode: encodeUTF16LEWithBOM},
		{name: "UTF-16BE", encode: encodeUTF16BEWithBOM},
	} {
		t.Run("enforces UTF-16 limit and preserves unsaved buffer for open "+tc.name+" file", func(t *testing.T) {
			origLimit := maxExceptionsFileBytes
			t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

			dir := t.TempDir()
			manifestPath := filepath.Join(dir, "pod.yaml")
			require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
			exceptionsPath := filepath.Join(dir, "exceptions.json")
			// Disk holds UTF-16 "[]\n", while the open editor buffer holds an unsaved entry.
			require.NoError(t, os.WriteFile(exceptionsPath, tc.encode("[]\n"), 0o600))

			s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
				return scanFindings{
					complete: true,
					byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
					findings: map[string][]fileFinding{manifestPath: {finding}},
				}, nil
			}, nil, Options{ExceptionsPath: exceptionsPath})
			s.dir = dir
			initRes := s.call("initialize", map[string]any{
				"processId": nil,
				"rootUri":   uriFromPath(dir),
				"capabilities": map[string]any{
					"workspace": map[string]any{
						"workspaceEdit": map[string]any{
							"documentChanges": true,
						},
					},
				},
			})
			require.Nil(t, initRes["error"])
			s.notify("initialized", map[string]any{})

			manifestURI := uriFromPath(manifestPath)
			openDocText(s, manifestURI, 1, "kind: Pod\n")
			s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
			_ = s.diagnostics()

			exceptionsURI := uriFromPath(exceptionsPath)
			s.notify("textDocument/didOpen", map[string]any{
				"textDocument": map[string]any{
					"uri":        exceptionsURI,
					"languageId": "json",
					"version":    7,
					"text":       unsavedBuffer,
				},
			})

			// 1. One byte below UTF-16 saved size (still well above UTF-8 size):
			// Exclude must be withheld so saving the UTF-16 buffer cannot exceed the scanner limit.
			maxExceptionsFileBytes = exactUTF16Size - 1
			overResp := s.call("textDocument/codeAction", map[string]any{
				"textDocument": map[string]any{"uri": manifestURI},
				"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
				"context":      map[string]any{"diagnostics": []any{diag}},
			})
			require.Nil(t, overResp["error"])
			assert.Empty(t, overResp["result"], "open %s buffer exceeding UTF-16 limit must withhold Exclude action", tc.name)

			// 2. At the exact UTF-16 saved size: Exclude must be offered targeting
			// the open buffer's URI, version, and unsaved contents.
			maxExceptionsFileBytes = exactUTF16Size
			fitResp := s.call("textDocument/codeAction", map[string]any{
				"textDocument": map[string]any{"uri": manifestURI},
				"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
				"context":      map[string]any{"diagnostics": []any{diag}},
			})
			require.Nil(t, fitResp["error"])
			actions, ok := fitResp["result"].([]any)
			require.True(t, ok)
			require.Len(t, actions, 1)

			docChanges := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
			require.Len(t, docChanges, 1)
			textOp := docChanges[0].(map[string]any)
			textDoc := textOp["textDocument"].(map[string]any)
			assert.Equal(t, exceptionsURI, textDoc["uri"])
			assert.Equal(t, float64(7), textDoc["version"], "open buffer version must be preserved")

			edits := textOp["edits"].([]any)
			require.Len(t, edits, 1)
			patched := applyTestEdits(unsavedBuffer, edits)
			assert.Equal(t, exactUTF16Size, int64(len(tc.encode(patched))), "saved UTF-16 byte size must match exact limit")

			var policies []armotypes.PostureExceptionPolicy
			require.NoError(t, json.Unmarshal([]byte(patched), &policies))
			require.Len(t, policies, 2)
			assert.Equal(t, "unsaved-buffer-entry", policies[0].Name, "unsaved open buffer content must not be replaced by disk bytes")
			assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[1].Name)
		})
	}

	t.Run("enforces UTF-16 limit when open buffer is accessed through a symlinked exceptions path", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))

		realPath := filepath.Join(dir, "real-exceptions.json")
		require.NoError(t, os.WriteFile(realPath, encodeUTF16LEWithBOM("[]\n"), 0o600))
		linkPath := filepath.Join(dir, "exceptions-link.json")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: linkPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Open the canonical symlink target in the editor with unsaved changes.
		realURI := uriFromPath(realPath)
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        realURI,
				"languageId": "json",
				"version":    4,
				"text":       unsavedBuffer,
			},
		})

		maxExceptionsFileBytes = exactUTF16Size - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "symlinked open UTF-16 buffer exceeding limit must withhold Exclude action")

		maxExceptionsFileBytes = exactUTF16Size
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		actions := fitResp["result"].([]any)
		require.Len(t, actions, 1)
		textDoc := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)[0].(map[string]any)["textDocument"].(map[string]any)
		assert.Equal(t, realURI, textDoc["uri"], "open canonical target URI must be preserved")
		assert.Equal(t, float64(4), textDoc["version"])
	})

	t.Run("withholds Exclude action when persisted encoding probe fails with non-ENOENT error", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		// Use a directory at exceptionsPath so ReadPolicyFilePrefix fails on all OSes
		// with a non-os.ErrNotExist error instead of assuming UTF-8.
		exceptionsPath := filepath.Join(dir, "exceptions-dir")
		require.NoError(t, os.Mkdir(exceptionsPath, 0o750))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    1,
				"text":       unsavedBuffer,
			},
		})

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		assert.Empty(t, resp["result"], "Exclude action must be withheld when persisted encoding probe fails with a non-ENOENT error")
	})

	t.Run("conservatively sizes deleted open buffer as UTF-16 when disk file is ENOENT", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, encodeUTF16LEWithBOM("[]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		exceptionsURI := uriFromPath(exceptionsPath)
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        exceptionsURI,
				"languageId": "json",
				"version":    3,
				"text":       unsavedBuffer,
			},
		})

		params := map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		}
		requireOpenBufferEdit := func() {
			t.Helper()
			resp := s.call("textDocument/codeAction", params)
			require.Nil(t, resp["error"])
			require.Len(t, resp["result"], 1)
			action := resp["result"].([]any)[0].(map[string]any)
			changes := action["edit"].(map[string]any)["documentChanges"].([]any)
			require.Len(t, changes, 1)
			change := changes[0].(map[string]any)
			doc := change["textDocument"].(map[string]any)
			require.Equal(t, exceptionsURI, doc["uri"])
			require.Equal(t, float64(3), doc["version"])
			require.Equal(t, expectedUpdated, applyTestEdits(unsavedBuffer, change["edits"].([]any)))
		}

		// The server handles messages in order. Wait for a versioned edit to
		// confirm didOpen registered the unsaved buffer before removing the file.
		requireOpenBufferEdit()

		// Delete the UTF-16 file on disk while the editor keeps the buffer open.
		// Windows refuses while the server is still reading it, so retry.
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.NoError(c, os.Remove(exceptionsPath))
		}, 5*time.Second, 10*time.Millisecond)

		// Limit allows UTF-8 size but is 1 byte below the UTF-16 size: must withhold.
		maxExceptionsFileBytes = exactUTF16Size - 1
		overResp := s.call("textDocument/codeAction", params)
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "deleted open buffer exceeding UTF-16 limit must withhold Exclude action")

		// At exact UTF-16 size: action is offered with versioned open buffer edit.
		maxExceptionsFileBytes = exactUTF16Size
		requireOpenBufferEdit()
	})

	t.Run("preserves literal U+FEFF coordinates and size in closed UTF-16LE file", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		// Closed UTF-16LE file with encoding BOM followed by a literal U+FEFF and one entry.
		editorText := "\ufeff[{\"resources\":[{}]}]"
		require.NoError(t, os.WriteFile(exceptionsPath, encodeUTF16LEWithBOM(editorText), 0o600))

		// Verify closed snapshot preserves literal U+FEFF column 4 and BOM+literal size accounting.
		closedSnap, snapErr := loadExceptionsSnapshot(exceptionsPath, func(string) (document, bool) { return document{}, false }, true, true)
		require.NoError(t, snapErr)
		assert.Equal(t, uint32(20), closedSnap.doc.insertRange.Start.Character, "insertion must land after literal U+FEFF + the entry at column 20")
		closedInsert, closedAdded, insErr := closedSnap.doc.buildInsertion(finding)
		require.NoError(t, insErr)
		require.True(t, closedAdded)
		patchedClosed := applyTestEdits(editorText, []any{map[string]any{
			"range":   map[string]any{"start": map[string]any{"line": float64(closedSnap.doc.insertRange.Start.Line), "character": float64(closedSnap.doc.insertRange.Start.Character)}, "end": map[string]any{"line": float64(closedSnap.doc.insertRange.End.Line), "character": float64(closedSnap.doc.insertRange.End.Character)}},
			"newText": closedInsert,
		}})
		exactDiskSize := int64(len(encodeUTF16LEWithBOM(patchedClosed)))
		assert.Equal(t, exactDiskSize, closedSnap.doc.finalSavedByteSize(closedInsert), "saved size must include both 2-byte encoding BOM and 2-byte literal U+FEFF")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// While closed, LSP withholds unversioned edits.
		closedResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, closedResp["error"])
		assert.Empty(t, closedResp["result"])

		// Once opened in the editor, versioned LSP edit preserves literal U+FEFF coordinates and size guard.
		openDocText(s, uriFromPath(exceptionsPath), 1, editorText)
		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		actions := resp["result"].([]any)
		require.Len(t, actions, 1)

		edits := actions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)[0].(map[string]any)["edits"].([]any)
		require.Len(t, edits, 1)
		startChar := edits[0].(map[string]any)["range"].(map[string]any)["start"].(map[string]any)["character"].(float64)
		assert.Equal(t, float64(20), startChar, "insertion must land after literal U+FEFF + the entry at column 20")

		patched := applyTestEdits(editorText, edits)
		assert.True(t, strings.HasPrefix(patched, "\ufeff[{\"resources\":[{}]},"), "literal U+FEFF and existing '{}' must remain intact")

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(patched, "\ufeff")), &policies))
		require.Len(t, policies, 2)
		assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[1].Name)

		maxExceptionsFileBytes = exactDiskSize - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "size guard must account for both encoding BOM and literal U+FEFF")
	})

	t.Run("checks larger of UTF-8 and UTF-16 save sizes when deleted open buffer contains 3-byte CJK runes", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		// 3-byte UTF-8 rune '界' takes 3 bytes in UTF-8 vs 2 bytes in UTF-16.
		cjkBuf := fmt.Sprintf(`[{"name":"cjk","policyType":"postureExceptionPolicy","actions":["disable"],"resources":[{}],"posturePolicies":[],"reason":"%s"}]`, strings.Repeat("界", 600))
		updatedCJK, added, err := appendExceptionEntry([]byte(cjkBuf), finding)
		require.NoError(t, err)
		require.True(t, added)
		utf8WithBOM := int64(3 + len(updatedCJK))
		utf16WithBOM := int64(len(encodeUTF16LEWithBOM(updatedCJK)))
		require.Greater(t, utf8WithBOM, utf16WithBOM, "3-byte CJK runes must make UTF-8 size strictly larger than UTF-16 size")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Buffer is open while file on disk does not exist (ENOENT / deleted).
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    1,
				"text":       cjkBuf,
			},
		})

		// Limit fits UTF-16 size + margin, but is 1 byte below UTF-8+BOM size: must withhold.
		maxExceptionsFileBytes = utf8WithBOM - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "unknown-encoding ENOENT buffer must withhold when UTF-8 save size exceeds limit even if UTF-16 fits")

		maxExceptionsFileBytes = utf8WithBOM
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		require.Len(t, fitResp["result"].([]any), 1)
	})

	t.Run("rejects closed double-BOM UTF-8 file consistently with scanner", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("\ufeff\ufeff[{}]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		assert.Empty(t, resp["result"], "double UTF-8 BOM cannot be loaded by scanner and must not be offered Exclude")
	})

	t.Run("accounts for CRLF normalization on closed mixed-EOL files while keeping uniform CRLF exact", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		// Compact array followed by mostly CRLF lines and 5 lone LF lines in trailing JSON whitespace.
		mixedText := "[{\"resources\":[{}]}]\r\n\r\n\r\n\n\n\n\n\n"
		uniformCRLFText := "[{\"resources\":[{}]}]\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n"

		updatedMixed, added, err := appendExceptionEntry([]byte(mixedText), finding)
		require.NoError(t, err)
		require.True(t, added)
		rawMixedLen := int64(len(updatedMixed))
		normalizedMixedLen := rawMixedLen + 5 // 5 lone '\n's normalized to "\r\n"

		require.NoError(t, os.WriteFile(exceptionsPath, []byte(mixedText), 0o600))

		// Verify closed snapshot size accounting directly for mixed-EOL vs uniform CRLF.
		mixedSnap, snapErr := loadExceptionsSnapshot(exceptionsPath, func(string) (document, bool) { return document{}, false }, true, true)
		require.NoError(t, snapErr)
		mixedInsert, mixedAdded, insErr := mixedSnap.doc.buildInsertion(finding)
		require.NoError(t, insErr)
		require.True(t, mixedAdded)
		assert.Equal(t, normalizedMixedLen, mixedSnap.doc.finalSavedByteSize(mixedInsert))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		exceptionsURI := uriFromPath(exceptionsPath)
		openDocText(s, exceptionsURI, 1, mixedText)

		// 1. Limit fits raw mixed bytes, but CRLF normalization adds 5 bytes and would exceed limit: withhold.
		maxExceptionsFileBytes = normalizedMixedLen - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "mixed-EOL file exceeding limit after CRLF normalization must withhold Exclude action")

		// 2. At exact CRLF-normalized size: Exclude action is offered.
		maxExceptionsFileBytes = normalizedMixedLen
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		require.Len(t, fitResp["result"].([]any), 1)

		// 3. Uniform CRLF file of the exact same normalized size uses exact sizing without extra headroom.
		require.NoError(t, os.WriteFile(exceptionsPath, []byte(uniformCRLFText), 0o600))
		s.notify("textDocument/didClose", map[string]any{"textDocument": map[string]any{"uri": exceptionsURI}})
		openDocText(s, exceptionsURI, 2, uniformCRLFText)
		uniformFitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, uniformFitResp["error"])
		require.Len(t, uniformFitResp["result"].([]any), 1, "uniform CRLF file must remain exact at normalizedMixedLen")
	})

	t.Run("withholds Exclude when disk encoding changes from UTF-16 to UTF-8 while buffer stays open", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, encodeUTF16LEWithBOM("[]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Open the UTF-16LE file in the editor (editor retains UTF-16 encoding).
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    2,
				"text":       unsavedBuffer,
			},
		})
		// Flush the didOpen notification through the JSON-RPC loop before mutating disk.
		maxExceptionsFileBytes = exactUTF16Size - 1
		syncResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, syncResp["error"])
		assert.Empty(t, syncResp["result"])

		// External writer replaces the disk file with UTF-8 while buffer remains open.
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "open UTF-16 buffer must still be bounded by UTF-16 size even after disk encoding changes to UTF-8")

		// A didSave without text whose buffer still differs from the externally replaced
		// UTF-8 disk file must keep the conservative size fallback instead of overwriting
		// the open-time encoding baseline.
		s.notify("textDocument/didSave", map[string]any{
			"textDocument": map[string]any{"uri": uriFromPath(exceptionsPath)},
		})
		afterDidSaveResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, afterDidSaveResp["error"])
		assert.Empty(t, afterDidSaveResp["result"], "mismatched didSave must preserve conservative encoding bound for dirty open buffer")
	})

	t.Run("resolve preserves codeAction data", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"textDocument": map[string]any{
					"codeAction": map[string]any{
						"dataSupport": true,
						"resolveSupport": map[string]any{
							"properties": []any{"edit"},
						},
					},
				},
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges":    true,
						"resourceOperations": []any{"create"},
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		results := resp["result"].([]any)
		require.NotEmpty(t, results)
		action := results[len(results)-1].(map[string]any)
		data, ok := action["data"]
		require.True(t, ok, "exclude action should carry data for resolve")

		resolveResp := s.call("codeAction/resolve", action)
		require.Nil(t, resolveResp["error"])
		resolved := resolveResp["result"].(map[string]any)
		require.NotNil(t, resolved["edit"])
		assert.Equal(t, data, resolved["data"], "resolve must preserve existing properties such as data")
	})

	t.Run("bounds restored dirty buffer across encodings even when disk holds UTF-8", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		// Disk already holds UTF-8 "[]\n" when editor restores unsaved dirty buffer (originally UTF-16).
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Editor restores dirty unsavedBuffer (UTF-8 disk differs from buffer).
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    9,
				"text":       unsavedBuffer,
			},
		})

		maxExceptionsFileBytes = exactUTF16Size - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "restored dirty buffer exceeding UTF-16 save size must withhold Exclude even when disk holds UTF-8")

		maxExceptionsFileBytes = exactUTF16Size
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		require.Len(t, fitResp["result"].([]any), 1)
	})

	t.Run("marks DidOpen exceptions encoding unknown when reverified disk check detects external write", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		origHook := didOpenBeforeReverifyHook
		t.Cleanup(func() {
			maxExceptionsFileBytes = origLimit
			didOpenBeforeReverifyHook = origHook
		})

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte(unsavedBuffer), 0o600))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Between initial matchesDisk (true) and reverify, an external writer changes
		// exceptions.json on disk while keeping UTF-8 encoding.
		didOpenBeforeReverifyHook = func(p string) {
			if pathKey(p) == pathKey(exceptionsPath) {
				_ = os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600)
			}
		}

		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    1,
				"text":       unsavedBuffer,
			},
		})

		maxExceptionsFileBytes = exactUTF16Size - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "reverified DidOpen mismatch must treat buffer encoding as unknown")
	})

	t.Run("retains initial UTF-8 BOM size accounting after disk BOM is removed externally", func(t *testing.T) {
		origLimit := maxExceptionsFileBytes
		t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("\xef\xbb\xbf[]\n"), 0o600))

		expectedOut, added, err := appendExceptionEntry([]byte("[]\n"), finding)
		require.NoError(t, err)
		require.True(t, added)
		utf8WithBOMSize := int64(3 + len(expectedOut))

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		initRes := s.call("initialize", map[string]any{
			"processId": nil,
			"rootUri":   uriFromPath(dir),
			"capabilities": map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		// Open cleanly from disk UTF-8 BOM file (editor strips BOM from buffer text).
		s.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uriFromPath(exceptionsPath),
				"languageId": "json",
				"version":    1,
				"text":       "[]\n",
			},
		})
		// Sync before mutating disk so DidOpen captures exceptionsUTF8BOM = true.
		maxExceptionsFileBytes = utf8WithBOMSize
		fitResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, fitResp["error"])
		require.Len(t, fitResp["result"].([]any), 1)

		// External writer removes the BOM from disk while the editor keeps its buffer.
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		maxExceptionsFileBytes = utf8WithBOMSize - 1
		overResp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, overResp["error"])
		assert.Empty(t, overResp["result"], "open buffer must continue accounting for its initial UTF-8 BOM even after disk BOM is removed")
	})
}

func TestCodeAction_ExcludeAction_LargeCompactPolicyBoundedEdits(t *testing.T) {
	const (
		numFindings   = 64
		payloadBytes  = 2 * 1024 * 1024 // 2 MiB compact single-line policy
		maxSingleEdit = 1024            // each insertion edit must stay O(1) (~300 bytes)
	)

	// Include brackets, escaped quotes, and multi-byte Unicode (emoji) before the
	// large padding so both JSON boundary scanning and UTF-16 column math are exercised.
	largeReason := `prefix ] \" 🚀 ` + strings.Repeat("a", payloadBytes)
	existingEntry := map[string]any{
		"name":       "existing-large-policy",
		"policyType": "postureExceptionPolicy",
		"actions":    []string{"disable"},
		"resources": []map[string]any{
			{
				"designatorType": "Attributes",
				"attributes": map[string]string{
					"kind":      "Deployment",
					"name":      "legacy-service",
					"namespace": "prod",
				},
			},
		},
		"posturePolicies": []map[string]string{{"controlID": "C-0017"}},
		"reason":          largeReason,
	}
	compactBytes, err := json.Marshal([]any{existingEntry})
	require.NoError(t, err)
	compactText := string(compactBytes)
	require.Greater(t, len(compactText), payloadBytes)
	require.NotContains(t, compactText, "\n")

	makeFindings := func() ([]protocol.Diagnostic, []fileFinding) {
		diags := make([]protocol.Diagnostic, 0, numFindings)
		findings := make([]fileFinding, 0, numFindings)
		for i := uint32(0); i < numFindings; i++ {
			name := fmt.Sprintf("app-%02d", i)
			d := protocol.Diagnostic{
				Range: protocol.Range{
					Start: protocol.Position{Line: i, Character: 0},
					End:   protocol.Position{Line: i, Character: 5},
				},
				Code:    protocol.String("C-0017"),
				Message: protocol.String(fmt.Sprintf("Immutable container filesystem (Pod/%s)", name)),
			}
			diags = append(diags, d)
			findings = append(findings, fileFinding{
				Diagnostic:        d,
				ControlID:         "C-0017",
				ControlName:       "Immutable container filesystem",
				ResourceKind:      "Pod",
				ResourceName:      name,
				ResourceNamespace: "default",
			})
		}
		return diags, findings
	}

	for _, tc := range []struct {
		name     string
		diskData []byte
		openBuf  bool
	}{
		{name: "unopened UTF-8 compact policy", diskData: compactBytes, openBuf: false},
		{name: "open UTF-8 compact policy", diskData: []byte("[]\n"), openBuf: true},
		{name: "unopened UTF-16LE compact policy", diskData: encodeUTF16LEWithBOM(compactText), openBuf: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifestPath := filepath.Join(dir, "workloads.yaml")
			require.NoError(t, os.WriteFile(manifestPath, []byte(strings.Repeat("kind: Pod\n", numFindings)), 0o600))
			exceptionsPath := filepath.Join(dir, "exceptions.json")
			require.NoError(t, os.WriteFile(exceptionsPath, tc.diskData, 0o600))

			diags, findings := makeFindings()
			s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
				return scanFindings{
					complete: true,
					byFile:   map[string][]protocol.Diagnostic{manifestPath: diags},
					findings: map[string][]fileFinding{manifestPath: findings},
				}, nil
			}, nil, Options{ExceptionsPath: exceptionsPath})
			s.dir = dir
			initRes := s.call("initialize", map[string]any{
				"processId": nil,
				"rootUri":   uriFromPath(dir),
				"capabilities": map[string]any{
					"workspace": map[string]any{
						"workspaceEdit": map[string]any{
							"documentChanges": true,
						},
					},
				},
			})
			require.Nil(t, initRes["error"])
			s.notify("initialized", map[string]any{})

			manifestURI := uriFromPath(manifestPath)
			openDocText(s, manifestURI, 1, strings.Repeat("kind: Pod\n", numFindings))
			s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
			_ = s.diagnostics()

			if tc.openBuf {
				s.notify("textDocument/didOpen", map[string]any{
					"textDocument": map[string]any{
						"uri":        uriFromPath(exceptionsPath),
						"languageId": "json",
						"version":    2,
						"text":       compactText,
					},
				})
			}

			rawDiags := make([]any, len(diags))
			for i, d := range diags {
				rawDiags[i] = d
			}
			resp := s.call("textDocument/codeAction", map[string]any{
				"textDocument": map[string]any{"uri": manifestURI},
				"range": map[string]any{
					"start": map[string]any{"line": 0, "character": 0},
					"end":   map[string]any{"line": numFindings, "character": 0},
				},
				"context": map[string]any{"diagnostics": rawDiags},
			})
			require.Nil(t, resp["error"])
			actions, ok := resp["result"].([]any)
			require.True(t, ok)

			if tc.openBuf {
				require.Len(t, actions, numFindings)
				totalEditBytes := 0
				for i, rawAction := range actions {
					action := rawAction.(map[string]any)
					docChanges := action["edit"].(map[string]any)["documentChanges"].([]any)
					require.Len(t, docChanges, 1)
					edits := docChanges[0].(map[string]any)["edits"].([]any)
					require.Len(t, edits, 1, "action %d must emit a single bounded insertion edit", i)

					newText := edits[0].(map[string]any)["newText"].(string)
					assert.Less(t, len(newText), maxSingleEdit, "action %d edit must not replicate the 2 MiB policy body", i)
					totalEditBytes += len(newText)
				}
				assert.Less(t, totalEditBytes, numFindings*maxSingleEdit, "combined edits across all 64 findings must stay bounded")

				for _, idx := range []int{0, numFindings - 1} {
					action := actions[idx].(map[string]any)
					edits := action["edit"].(map[string]any)["documentChanges"].([]any)[0].(map[string]any)["edits"].([]any)
					patched := applyTestEdits(compactText, edits)
					assert.True(t, strings.HasPrefix(patched, compactText[:len(compactText)-1]+","), "existing 2 MiB compact prefix must remain untouched")

					var policies []armotypes.PostureExceptionPolicy
					require.NoError(t, json.Unmarshal([]byte(patched), &policies))
					require.Len(t, policies, 2)
					require.NotNil(t, policies[0].Reason)
					assert.Equal(t, largeReason, *policies[0].Reason)
					assert.Equal(t, fmt.Sprintf("exclude-c-0017-default-pod-app-%02d", idx), policies[1].Name)
				}
			} else {
				// Closed existing 2 MiB file withholds unversioned edits via LSP, while snapshot
				// parsing + insertion still computes bounded O(1) edits across all 64 findings.
				assert.Empty(t, actions, "closed existing file must withhold unversioned Exclude actions")

				snap, snapErr := loadExceptionsSnapshot(exceptionsPath, func(string) (document, bool) { return document{}, false }, true, true)
				require.NoError(t, snapErr)
				totalBytes := 0
				for i, f := range findings {
					insertText, added, insErr := snap.doc.buildInsertion(f)
					require.NoError(t, insErr)
					require.True(t, added)
					assert.Less(t, len(insertText), maxSingleEdit, "finding %d insertion must stay bounded", i)
					totalBytes += len(insertText)
				}
				assert.Less(t, totalBytes, numFindings*maxSingleEdit)

				for _, idx := range []int{0, numFindings - 1} {
					insertText, _, insErr := snap.doc.buildInsertion(findings[idx])
					require.NoError(t, insErr)
					patched := applyTestEdits(compactText, []any{map[string]any{
						"range":   map[string]any{"start": map[string]any{"line": float64(snap.doc.insertRange.Start.Line), "character": float64(snap.doc.insertRange.Start.Character)}, "end": map[string]any{"line": float64(snap.doc.insertRange.End.Line), "character": float64(snap.doc.insertRange.End.Character)}},
						"newText": insertText,
					}})
					assert.True(t, strings.HasPrefix(patched, compactText[:len(compactText)-1]+","), "existing 2 MiB compact prefix must remain untouched")

					var policies []armotypes.PostureExceptionPolicy
					require.NoError(t, json.Unmarshal([]byte(patched), &policies))
					require.Len(t, policies, 2)
					require.NotNil(t, policies[0].Reason)
					assert.Equal(t, largeReason, *policies[0].Reason)
					assert.Equal(t, fmt.Sprintf("exclude-c-0017-default-pod-app-%02d", idx), policies[1].Name)
				}
			}
		})
	}

	t.Run("bounds edit size when existing file has pathological wide indentation", func(t *testing.T) {
		wideIndent := strings.Repeat(" ", 128*1024)
		wideJSON := "[\n" + wideIndent + "{\"name\":\"wide\",\"policyType\":\"postureExceptionPolicy\",\"actions\":[\"disable\"],\"resources\":[],\"posturePolicies\":[]}\n]\n"
		doc, err := prepareExceptionsDocument(wideJSON, encodingUTF8, false)
		require.NoError(t, err)

		insertText, added, err := doc.buildInsertion(fileFinding{
			ControlID:         "C-0017",
			ResourceKind:      "Pod",
			ResourceName:      "redis",
			ResourceNamespace: "default",
		})
		require.NoError(t, err)
		require.True(t, added)
		assert.Less(t, len(insertText), maxSingleEdit, "wide leading whitespace must be capped instead of repeated across every JSON line")

		patched := wideJSON[:doc.insertStart] + insertText + wideJSON[doc.insertEnd:]
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(patched), &policies))
		require.Len(t, policies, 2)
		assert.Equal(t, "exclude-c-0017-default-pod-redis", policies[1].Name)
	})
}

func TestExceptionsFileTriggersRescan(t *testing.T) {
	t.Run("didSave and didChangeWatchedFiles on exceptions.json rescan open documents", func(t *testing.T) {
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		var s *session
		s = startSessionWithFixerAndOptions(t, func(_ context.Context, paths []string) (scanFindings, error) {
			s.scanned <- append([]string(nil), paths...)
			return findingsFor(true, nil), nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir
		s.start()

		openDocText(s, uriFromPath(manifestPath), 1, "kind: Pod\n")

		// didSave on exceptions.json (even when never opened via didOpen) triggers rescan.
		s.notify("textDocument/didSave", map[string]any{
			"textDocument": map[string]any{"uri": uriFromPath(exceptionsPath)},
		})
		_ = awaitScan(t, s.scanned)

		// workspace/didChangeWatchedFiles for exceptions.json triggers rescan.
		s.notify("workspace/didChangeWatchedFiles", map[string]any{
			"changes": []map[string]any{
				{"uri": uriFromPath(exceptionsPath), "type": 2},
			},
		})
		_ = awaitScan(t, s.scanned)
	})

	t.Run("watcher detects exceptions file created inside a newly created subdirectory", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		exceptionsPath := filepath.Join(dir, ".kubescape", "exceptions.json")

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		changed := make(chan struct{}, 8)
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchExceptionsFileReady(ctx, exceptionsPath, func() {
				close(ready)
			}, func() {
				select {
				case changed <- struct{}{}:
				default:
				}
			})
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})

		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for exceptions watcher to attach")
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(exceptionsPath), 0o750))
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

		select {
		case <-changed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for exceptions watcher callback after creating subdirectory and file")
		}

		// Remove .kubescape/, wait for the watcher event, then immediately recreate
		// .kubescape/ and write exceptions.json to verify directory watches re-attach
		// cleanly after removal and subsequent writes still trigger callbacks.
		for len(changed) > 0 {
			<-changed
		}
		require.NoError(t, os.RemoveAll(filepath.Dir(exceptionsPath)))
		select {
		case <-changed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for watcher callback after removing exceptions directory")
		}
		for len(changed) > 0 {
			<-changed
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(exceptionsPath), 0o750))
		require.NoError(t, os.WriteFile(exceptionsPath, []byte("[ ]\n"), 0o600))
		select {
		case <-changed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for watcher callback after writing exceptions.json inside recreated directory")
		}
	})

	type watchedEvent struct {
		evPath     string
		targetPath string
	}

	t.Run("watcher detects external writes to symlink target in another directory and symlink retargeting", func(t *testing.T) {
		linkDir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		targetDirA, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		targetDirB, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)

		targetA := filepath.Join(targetDirA, "shared-exceptions.json")
		targetB := filepath.Join(targetDirB, "retargeted-exceptions.json")
		require.NoError(t, os.WriteFile(targetA, []byte("[]\n"), 0o600))
		require.NoError(t, os.WriteFile(targetB, []byte("[]\n"), 0o600))

		linkPath := filepath.Join(linkDir, "exceptions.json")
		if err := os.Symlink(targetA, linkPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		changed := make(chan struct{}, 16)
		matchedEvents := make(chan watchedEvent, 32)
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchExceptionsFileWithHooks(ctx, linkPath, nil, func() {
				close(ready)
			}, func() {
				select {
				case changed <- struct{}{}:
				default:
				}
			}, func(evPath, currentTarget string) {
				select {
				case matchedEvents <- watchedEvent{evPath: evPath, targetPath: currentTarget}:
				default:
				}
			})
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})

		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for exceptions symlink watcher to attach")
		}

		drain := func() {
			for {
				select {
				case <-changed:
				case <-matchedEvents:
				default:
					return
				}
			}
		}

		waitForEventOn := func(wantPath, desc string) {
			t.Helper()
			// Compare lexical event paths (parent dirs are already canonicalized)
			// so a queued event on linkPath cannot resolve to targetB and falsely pass.
			wantKey := pathKey(wantPath)
			deadline := time.After(2 * time.Second)
			for {
				select {
				case ev := <-matchedEvents:
					if pathKey(ev.evPath) == wantKey {
						return
					}
				case <-deadline:
					t.Fatalf("timed out waiting for watcher event specifically on %s (%s)", wantPath, desc)
				}
			}
		}

		waitForTarget := func(wantTarget, desc string) {
			t.Helper()
			wantKey := pathKey(wantTarget)
			deadline := time.After(2 * time.Second)
			for {
				select {
				case ev := <-matchedEvents:
					if pathKey(ev.targetPath) == wantKey {
						return
					}
				case <-deadline:
					t.Fatalf("timed out waiting for watcher target %s (%s)", wantTarget, desc)
				}
			}
		}

		// 1. Direct write to the symlink target in another directory triggers callback.
		require.NoError(t, os.WriteFile(targetA, []byte("[ ]\n"), 0o600))
		waitForEventOn(targetA, "writing symlink targetA in another directory")

		// 2. Retarget the symlink to targetB in a third directory (atomic temp-link
		// rename, as `ln -sfn` / editors do on POSIX filesystems).
		drain()
		tmpLink := filepath.Join(linkDir, "exceptions.json.tmp")
		require.NoError(t, os.Symlink(targetB, tmpLink))
		if err := os.Rename(tmpLink, linkPath); err != nil {
			// On Windows, replacing an existing symlink via Rename may fail;
			// remove the old link first and then rename.
			require.NoError(t, os.Remove(linkPath))
			require.NoError(t, os.Rename(tmpLink, linkPath))
		}
		waitForTarget(targetB, "retargeting symlink to targetB")
		select {
		case <-changed:
		default:
			t.Fatal("expected watcher callback after retargeting symlink")
		}

		// 3. Writing to the newly retargeted targetB must specifically emit an
		// fsnotify event for targetB (cannot falsely pass on a queued linkDir event).
		drain()
		require.NoError(t, os.WriteFile(targetB, []byte("[] \n"), 0o600))
		waitForEventOn(targetB, "writing retargeted symlink targetB")
	})

	t.Run("watcher detects ancestor directory symlink retargeting and writes to new target", func(t *testing.T) {
		qDir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		pDirA, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		pDirB, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)

		excA := filepath.Join(pDirA, "exceptions.json")
		excB := filepath.Join(pDirB, "exceptions.json")
		require.NoError(t, os.WriteFile(excA, []byte("[]\n"), 0o600))
		require.NoError(t, os.WriteFile(excB, []byte("[]\n"), 0o600))

		currentLink := filepath.Join(qDir, "current")
		if err := os.Symlink(pDirA, currentLink); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		exceptionsPath := filepath.Join(currentLink, "exceptions.json")

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		changed := make(chan struct{}, 16)
		matchedEvents := make(chan watchedEvent, 32)
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchExceptionsFileWithHooks(ctx, exceptionsPath, nil, func() {
				close(ready)
			}, func() {
				select {
				case changed <- struct{}{}:
				default:
				}
			}, func(evPath, currentTarget string) {
				select {
				case matchedEvents <- watchedEvent{evPath: evPath, targetPath: currentTarget}:
				default:
				}
			})
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})

		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for ancestor-symlink watcher to attach")
		}

		// 1. Retarget /q/current from /p/a to /p/b.
		// Stage outside the watched directory so a Create event cannot
		// accidentally wake the watcher and mask a missed atomic replacement.
		tmpLink := filepath.Join(t.TempDir(), "current.tmp")
		require.NoError(t, os.Symlink(pDirB, tmpLink))
		if err := os.Rename(tmpLink, currentLink); err != nil {
			require.NoError(t, os.Remove(currentLink))
			require.NoError(t, os.Rename(tmpLink, currentLink))
		}
		wantTargetKey := pathKey(excB)
		targetDeadline := time.After(2 * time.Second)
	waitTarget:
		for {
			select {
			case ev := <-matchedEvents:
				if pathKey(ev.targetPath) == wantTargetKey {
					break waitTarget
				}
			case <-targetDeadline:
				t.Fatalf("timed out waiting for watcher target %s after retargeting ancestor symlink /q/current", excB)
			}
		}
		select {
		case <-changed:
		default:
			t.Fatal("expected watcher callback after retargeting ancestor symlink /q/current")
		}

		// 2. Subsequent write to /p/b/exceptions.json must specifically emit an
		// fsnotify event for /p/b/exceptions.json.
		for len(matchedEvents) > 0 {
			<-matchedEvents
		}
		require.NoError(t, os.WriteFile(excB, []byte("[ ]\n"), 0o600))
		wantKey := pathKey(excB)
		deadline := time.After(2 * time.Second)
		for {
			select {
			case ev := <-matchedEvents:
				if pathKey(ev.evPath) == wantKey {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for watcher event specifically on %s after ancestor symlink retarget", excB)
			}
		}
	})

	t.Run("watcher watches final destination of dangling symlink chain and link directories", func(t *testing.T) {
		dirA, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		dirB, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		dirC, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		dirD, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)

		realC := filepath.Join(dirC, "real.json")
		otherD := filepath.Join(dirD, "other.json")
		linkB := filepath.Join(dirB, "link.json")
		linkA := filepath.Join(dirA, "exceptions.json")

		// Build a 2-hop dangling chain: linkA -> linkB -> realC (not yet created).
		if err := os.Symlink(realC, linkB); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		require.NoError(t, os.Symlink(linkB, linkA))

		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		changed := make(chan struct{}, 16)
		matchedEvents := make(chan watchedEvent, 32)
		done := make(chan struct{})
		go func() {
			defer close(done)
			watchExceptionsFileWithHooks(ctx, linkA, nil, func() {
				close(ready)
			}, func() {
				select {
				case changed <- struct{}{}:
				default:
				}
			}, func(evPath, currentTarget string) {
				select {
				case matchedEvents <- watchedEvent{evPath: evPath, targetPath: currentTarget}:
				default:
				}
			})
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})

		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for dangling symlink chain watcher to attach")
		}

		waitForEventOn := func(wantPath, desc string) {
			t.Helper()
			wantKey := pathKey(wantPath)
			deadline := time.After(2 * time.Second)
			for {
				select {
				case ev := <-matchedEvents:
					if pathKey(ev.evPath) == wantKey {
						return
					}
				case <-deadline:
					t.Fatalf("timed out waiting for watcher event specifically on %s (%s)", wantPath, desc)
				}
			}
		}

		waitForTarget := func(wantTarget, desc string) {
			t.Helper()
			wantKey := pathKey(wantTarget)
			deadline := time.After(2 * time.Second)
			for {
				select {
				case ev := <-matchedEvents:
					if pathKey(ev.targetPath) == wantKey {
						return
					}
				case <-deadline:
					t.Fatalf("timed out waiting for watcher target %s (%s)", wantTarget, desc)
				}
			}
		}

		// 1. Creating the final missing target realC must trigger a rescan and emit
		// an event specifically for realC.
		require.NoError(t, os.WriteFile(realC, []byte("[]\n"), 0o600))
		waitForEventOn(realC, "creating final target realC of dangling symlink chain")
		select {
		case <-changed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for watcher callback after creating final target realC")
		}

		// 2. Retargeting intermediate hop linkB to missing otherD still works because
		// dirB remained watched, and creating otherD also triggers a rescan.
		for len(changed) > 0 {
			<-changed
		}
		for len(matchedEvents) > 0 {
			<-matchedEvents
		}
		tmpLinkB := filepath.Join(dirB, "link.json.tmp")
		require.NoError(t, os.Symlink(otherD, tmpLinkB))
		if err := os.Rename(tmpLinkB, linkB); err != nil {
			require.NoError(t, os.Remove(linkB))
			require.NoError(t, os.Rename(tmpLinkB, linkB))
		}
		waitForTarget(otherD, "retargeting intermediate linkB to missing otherD")
		select {
		case <-changed:
		default:
			t.Fatal("expected watcher callback after retargeting intermediate linkB")
		}

		for len(changed) > 0 {
			<-changed
		}
		for len(matchedEvents) > 0 {
			<-matchedEvents
		}
		require.NoError(t, os.WriteFile(otherD, []byte("[ ]\n"), 0o600))
		waitForEventOn(otherD, "creating new final target otherD after retargeting intermediate linkB")
		select {
		case <-changed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for watcher callback after creating otherD")
		}
	})
}

func TestResolveExceptionsTarget_DanglingSymlinkChain(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	dirA := filepath.Join(base, "a")
	dirB := filepath.Join(base, "b")
	dirC := filepath.Join(base, "c")
	require.NoError(t, os.MkdirAll(dirA, 0o750))
	require.NoError(t, os.MkdirAll(dirB, 0o750))
	require.NoError(t, os.MkdirAll(dirC, 0o750))

	realC := filepath.Join(dirC, "nested", "real.json")
	linkB := filepath.Join(dirB, "link.json")
	linkA := filepath.Join(dirA, "exceptions.json")

	// Relative multi-hop dangling chain whose final parent directory ("nested")
	// and target file ("real.json") do not exist yet.
	if err := os.Symlink(filepath.Join("..", "c", "nested", "real.json"), linkB); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	require.NoError(t, os.Symlink(filepath.Join("..", "b", "link.json"), linkA))

	anchors, resolvedFromAncestors := collectSymlinkAncestors(linkA)
	resolved := resolveExceptionsTarget(linkA, resolvedFromAncestors)
	assert.Equal(t, pathKey(realC), pathKey(resolved), "dangling chain must resolve to final missing destination")
	assert.Contains(t, anchors, symlinkAnchor{parentDir: dirA, baseKey: pathKey("exceptions.json")})
	assert.Contains(t, anchors, symlinkAnchor{parentDir: dirB, baseKey: pathKey("link.json")})
}

func TestExceptionsWatcher_StartupRaceGatedOnWatcherReady(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	exceptionsPath := filepath.Join(dir, "exceptions.json")
	require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

	manifestPath := filepath.Join(dir, "pod.yaml")
	manifestText := podManifest("redis", false)
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestText), 0o600))

	abs := func(parts ...string) string {
		p, absErr := filepath.Abs(filepath.Join(parts...))
		require.NoError(t, absErr)
		return p
	}
	info := &cautils.ScanInfo{
		UseFrom:         []string{abs("..", "..", "cautils", "getter", "testdata", "NSA.json")},
		UseExceptions:   exceptionsPath,
		ControlsInputs:  abs("..", "..", "cautils", "getter", "testdata", "controls-inputs.json"),
		Local:           true,
		NoClusterAccess: true,
	}
	info.SetScanType(cautils.ScanTypeControl)
	realScn, err := (&core.Kubescape{Ctx: context.Background()}).NewLocalScanner(info, cautils.BuildPolicyIdentifiers([]string{"C-0017"}, apisv1.KindControl))
	require.NoError(t, err)

	hookEntered := make(chan struct{})
	releaseAttach := make(chan struct{})
	scanStarted := make(chan struct{}, 8)
	scanFindingsCount := make(chan int, 8)
	published := make(chan []protocol.Diagnostic, 8)

	docs := newDocumentStore()
	manifestURI := uriFromPath(manifestPath)
	docs.openWithText(manifestURI, manifestPath, manifestText, 1, false)

	baseScan := scanWith(realScn)
	coord := newCoordinator(docs, []string{dir}, func(ctx context.Context, paths []string) (scanFindings, error) {
		select {
		case scanStarted <- struct{}{}:
		default:
		}
		res, scanErr := baseScan(ctx, paths)
		if scanErr == nil {
			scanFindingsCount <- len(res.byFile[manifestPath])
		}
		return res, scanErr
	}, func(_ context.Context, params *protocol.PublishDiagnosticsParams) error {
		published <- params.Diagnostics
		return nil
	})
	coord.debounce = 5 * time.Millisecond
	coord.exceptionsPath = exceptionsPath
	coord.beforeWatcherAttachHook = func() {
		close(hookEntered)
		<-releaseAttach
	}

	ctx, cancel := context.WithCancel(context.Background())
	coord.start(ctx)
	t.Cleanup(func() {
		select {
		case <-releaseAttach:
		default:
			close(releaseAttach)
		}
		cancel()
		coord.stop()
	})

	// Wait until the watcher goroutine is paused right before watcher.Add.
	select {
	case <-hookEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for beforeWatcherAttachHook")
	}

	// Trigger a save while watcher attachment is still in progress.
	doc, ok := docs.get(manifestPath)
	require.True(t, ok)
	coord.saved(doc)

	// Verify the first scan does NOT start before initial watcher attachment completes.
	select {
	case <-scanStarted:
		t.Fatal("scan must not start before exceptions watcher finishes initial attachment")
	case <-time.After(40 * time.Millisecond):
	}

	// Externally update exceptions.json to exclude Pod/redis BEFORE watcher attaches.
	updated, added, err := appendExceptionEntry([]byte("[]\n"), fileFinding{
		ControlID:         "C-0017",
		ResourceKind:      "Pod",
		ResourceName:      "redis",
		ResourceNamespace: "default",
	})
	require.NoError(t, err)
	require.True(t, added)
	require.NoError(t, os.WriteFile(exceptionsPath, []byte(updated), 0o600))

	// Release watcher attachment; the gated first scan must read the updated policy
	// and observe 0 findings for Pod/redis (never stale pre-write diagnostics).
	close(releaseAttach)
	select {
	case count := <-scanFindingsCount:
		assert.Equal(t, 0, count, "gated first scan must read exceptions written before watcher attached")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first scan after watcher attached")
	}
	assert.Empty(t, published, "no stale diagnostic should be published for excluded Pod/redis")

	// Now revert exceptions.json back to [] — because the watch is attached,
	// this external write must automatically trigger a rescan and publish C-0017.
	require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))
	select {
	case ds := <-published:
		require.Len(t, ds, 1, "reverting exceptions.json after attachment must restore C-0017 diagnostic")
		assert.Contains(t, messageString(ds[0]), "(Pod/redis)")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for post-attach rescan diagnostics after reverting exceptions.json")
	}
}

func TestEndToEnd_ExcludeCodeActionClearsOnlyTargetedWorkload(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	exceptionsPath := filepath.Join(dir, "exceptions.json")
	require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))

	manifestPath := filepath.Join(dir, "workloads.yaml")
	workloadsYAML := podManifest("redis", false) + "---\n" + podManifest("web-api", false)
	require.NoError(t, os.WriteFile(manifestPath, []byte(workloadsYAML), 0o600))

	abs := func(parts ...string) string {
		p, absErr := filepath.Abs(filepath.Join(parts...))
		require.NoError(t, absErr)
		return p
	}
	info := &cautils.ScanInfo{
		UseFrom:         []string{abs("..", "..", "cautils", "getter", "testdata", "NSA.json")},
		UseExceptions:   exceptionsPath,
		ControlsInputs:  abs("..", "..", "cautils", "getter", "testdata", "controls-inputs.json"),
		Local:           true,
		NoClusterAccess: true,
	}
	info.SetScanType(cautils.ScanTypeControl)
	realScn, err := (&core.Kubescape{Ctx: context.Background()}).NewLocalScanner(info, cautils.BuildPolicyIdentifiers([]string{"C-0017"}, apisv1.KindControl))
	require.NoError(t, err)

	s := startSessionWithFixerAndOptions(t, scanWith(realScn), nil, Options{
		Debounce:       20 * time.Millisecond,
		ExceptionsPath: exceptionsPath,
	})
	s.dir = dir

	initRes := s.call("initialize", map[string]any{
		"processId": nil,
		"rootUri":   uriFromPath(dir),
		"capabilities": map[string]any{
			"workspace": map[string]any{
				"applyEdit": true,
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create", "rename", "delete"},
				},
			},
		},
	})
	require.Nil(t, initRes["error"])
	s.notify("initialized", map[string]any{})

	manifestURI := uriFromPath(manifestPath)
	openDocText(s, manifestURI, 1, workloadsYAML)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})

	// Step 1: Initial scan reports C-0017 on both Pod/redis and Pod/web-api.
	initial := s.diagnostics()
	require.Equal(t, manifestURI, initial["uri"])
	initialDiags := initial["diagnostics"].([]any)
	require.Len(t, initialDiags, 2, "both Pod/redis and Pod/web-api must fail C-0017 initially")

	var redisDiag map[string]any
	for _, raw := range initialDiags {
		d := raw.(map[string]any)
		if strings.Contains(d["message"].(string), "(Pod/redis)") {
			redisDiag = d
			break
		}
	}
	require.NotNil(t, redisDiag, "expected diagnostic for Pod/redis")

	// Step 2: Open exceptions.json so Exclude returns a versioned WorkspaceEdit
	// guarded against concurrent unversioned edits.
	openDocText(s, uriFromPath(exceptionsPath), 1, "[]\n")
	caResp := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": manifestURI},
		"range":        redisDiag["range"],
		"context":      map[string]any{"diagnostics": []any{redisDiag}},
	})
	require.Nil(t, caResp["error"])
	actions := caResp["result"].([]any)

	var excludeAction map[string]any
	for _, raw := range actions {
		a := raw.(map[string]any)
		if a["title"] == "Kubescape: Exclude C-0017 for Pod/redis (default)" {
			excludeAction = a
			break
		}
	}
	require.NotNil(t, excludeAction, "expected Exclude code action for Pod/redis")

	// Step 3: Apply the versioned LSP WorkspaceEdit to exceptions.json on disk (without
	// saving workloads.yaml!) and verify the watcher triggers an automatic rescan.
	docChanges := excludeAction["edit"].(map[string]any)["documentChanges"].([]any)
	require.Len(t, docChanges, 1)
	textDoc := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
	assert.EqualValues(t, 1, textDoc["version"])
	edits := docChanges[0].(map[string]any)["edits"].([]any)
	updatedExceptions := applyTestEdits("[]\n", edits)
	require.NoError(t, os.WriteFile(exceptionsPath, []byte(updatedExceptions), 0o600))

	// Step 4: Automatically published diagnostics clear Pod/redis while keeping Pod/web-api protected.
	after := s.diagnostics()
	require.Equal(t, manifestURI, after["uri"])
	afterDiags := after["diagnostics"].([]any)
	require.Len(t, afterDiags, 1, "only Pod/web-api should still fail C-0017 after excluding Pod/redis")
	assert.Contains(t, afterDiags[0].(map[string]any)["message"], "(Pod/web-api)")
}

func TestEndToEnd_NamespacelessExceptionDoesNotCoverNamespacedPod(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	exceptionsPath := filepath.Join(dir, "exceptions.json")
	manifestPath := filepath.Join(dir, "pods.yaml")

	podNoNS := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: redis\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	podProd := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: redis\n  namespace: prod\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	require.NoError(t, os.WriteFile(manifestPath, []byte(podNoNS+"---\n"+podProd), 0o600))

	// Exclude the namespaceless Pod/redis; namespace must be pinned to "^$".
	updated, added, err := appendExceptionEntry([]byte("[]\n"), fileFinding{
		ControlID:         "C-0017",
		ResourceKind:      "Pod",
		ResourceName:      "redis",
		ResourceNamespace: "",
	})
	require.NoError(t, err)
	require.True(t, added)
	require.NoError(t, os.WriteFile(exceptionsPath, []byte(updated), 0o600))

	abs := func(parts ...string) string {
		p, absErr := filepath.Abs(filepath.Join(parts...))
		require.NoError(t, absErr)
		return p
	}
	info := &cautils.ScanInfo{
		UseFrom:         []string{abs("..", "..", "cautils", "getter", "testdata", "NSA.json")},
		UseExceptions:   exceptionsPath,
		ControlsInputs:  abs("..", "..", "cautils", "getter", "testdata", "controls-inputs.json"),
		Local:           true,
		NoClusterAccess: true,
	}
	info.SetScanType(cautils.ScanTypeControl)
	realScn, err := (&core.Kubescape{Ctx: context.Background()}).NewLocalScanner(info, cautils.BuildPolicyIdentifiers([]string{"C-0017"}, apisv1.KindControl))
	require.NoError(t, err)

	out, err := scanWith(realScn)(context.Background(), []string{dir})
	require.NoError(t, err)
	require.True(t, out.complete)
	findings := out.findings[manifestPath]
	require.Len(t, findings, 1, "excluding namespaceless Pod/redis must NOT suppress Pod/redis in namespace prod")
	assert.Equal(t, "prod", findings[0].ResourceNamespace)
}

func applyTestEdits(orig string, rawEdits []any) string {
	lines := splitLinesWithOffsets(orig)
	out := orig
	// Apply edits in reverse order (LSP convention).
	for i := len(rawEdits) - 1; i >= 0; i-- {
		e := rawEdits[i].(map[string]any)
		r := e["range"].(map[string]any)
		start := r["start"].(map[string]any)
		end := r["end"].(map[string]any)
		startOff := offsetForPos(lines, int(start["line"].(float64)), int(start["character"].(float64)))
		endOff := offsetForPos(lines, int(end["line"].(float64)), int(end["character"].(float64)))
		out = out[:startOff] + e["newText"].(string) + out[endOff:]
		lines = splitLinesWithOffsets(out)
	}
	return out
}

func offsetForPos(lines []lineSpan, line, char int) int {
	off := 0
	for i := 0; i < line && i < len(lines); i++ {
		off += len(lines[i].raw)
	}
	if line < len(lines) {
		content := lines[line].content
		units := 0
		byteOff := 0
		for i, r := range content {
			if units >= char {
				byteOff = i
				break
			}
			if utf16.RuneLen(r) == 2 {
				units += 2
			} else {
				units++
			}
			byteOff = i + utf8.RuneLen(r)
		}
		off += byteOff
	}
	return off
}

// applyWorkspaceDocumentChanges simulates an LSP 3.17 client applying
// WorkspaceEdit.documentChanges atomically to exceptions.json inside root:
// CreateFile fails if the file already exists and neither overwrite nor
// ignoreIfExists is true, aborting subsequent TextDocumentEdits.
func applyWorkspaceDocumentChanges(t *testing.T, root *os.Root, wantURI string, docChanges []any) error {
	t.Helper()
	const fileName = "exceptions.json"
	for _, raw := range docChanges {
		op := raw.(map[string]any)
		if op["kind"] == "create" {
			require.Equal(t, wantURI, op["uri"])
			opts, _ := op["options"].(map[string]any)
			overwrite, _ := opts["overwrite"].(bool)
			ignoreIfExists, _ := opts["ignoreIfExists"].(bool)
			_, statErr := root.Stat(fileName)
			if statErr == nil {
				if overwrite {
					if err := root.WriteFile(fileName, nil, 0o600); err != nil {
						return err
					}
					continue
				}
				if ignoreIfExists {
					continue
				}
				return os.ErrExist
			}
			if err := root.WriteFile(fileName, nil, 0o600); err != nil {
				return err
			}
			continue
		}
		textDoc := op["textDocument"].(map[string]any)
		require.Equal(t, wantURI, textDoc["uri"])
		data, err := root.ReadFile(fileName)
		if err != nil {
			return err
		}
		updated := applyTestEdits(string(data), op["edits"].([]any))
		if err := root.WriteFile(fileName, []byte(updated), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, 2+2*len(units))
	buf[0] = 0xff
	buf[1] = 0xfe
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[2+2*i:], u)
	}
	return buf
}

func encodeUTF16BEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, 2+2*len(units))
	buf[0] = 0xfe
	buf[1] = 0xff
	for i, u := range units {
		binary.BigEndian.PutUint16(buf[2+2*i:], u)
	}
	return buf
}

// applyVersionedWorkspaceDocumentChanges enforces LSP 3.17 document version
// preconditions (when non-nil) and CreateFile non-overwrite options before
// applying edits against exceptions.json.
func applyVersionedWorkspaceDocumentChanges(
	t *testing.T,
	root *os.Root,
	wantURI string,
	docChanges []any,
	openVersion *int32,
	openText *string,
) error {
	t.Helper()
	for _, raw := range docChanges {
		op := raw.(map[string]any)
		if op["kind"] == "create" {
			if err := applyWorkspaceDocumentChanges(t, root, wantURI, []any{op}); err != nil {
				return err
			}
			continue
		}
		textDoc := op["textDocument"].(map[string]any)
		require.Equal(t, wantURI, textDoc["uri"])
		if openVersion != nil {
			ver, hasVer := textDoc["version"].(float64)
			if !hasVer || int32(ver) != *openVersion {
				return fmt.Errorf("stale document version: edit=%v current=%d", textDoc["version"], *openVersion)
			}
			updated := applyTestEdits(*openText, op["edits"].([]any))
			*openText = updated
			*openVersion++
			continue
		}
		if err := applyWorkspaceDocumentChanges(t, root, wantURI, []any{op}); err != nil {
			return err
		}
	}
	return nil
}

func TestCodeAction_ExcludeAction_ConcurrentClosedPolicyChanges(t *testing.T) {
	diag := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: 0, Character: 0},
			End:   protocol.Position{Line: 0, Character: 0},
		},
		Code:    protocol.String("C-0017"),
		Message: protocol.String("Immutable container filesystem (Pod/redis)"),
	}

	finding := fileFinding{
		Diagnostic:        diag,
		ControlID:         "C-0017",
		ControlName:       "Immutable container filesystem",
		ResourceKind:      "Pod",
		ResourceName:      "redis",
		ResourceNamespace: "default",
	}

	otherPolicyJSON := `[{"name":"other-exception","policyType":"postureExceptionPolicy","actions":["alertOnly"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Deployment","name":"api","namespace":"default"}}],"posturePolicies":[{"controlID":"C-0012"}]}]` + "\n"

	setup := func(t *testing.T, initialPolicy *string, capabilities map[string]any) (*session, *os.Root, string, string) {
		t.Helper()
		dir := t.TempDir()
		manifestPath := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
		exceptionsPath := filepath.Join(dir, "exceptions.json")
		if initialPolicy != nil {
			require.NoError(t, os.WriteFile(exceptionsPath, []byte(*initialPolicy), 0o600))
		}

		s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{
				complete: true,
				byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
				findings: map[string][]fileFinding{manifestPath: {finding}},
			}, nil
		}, nil, Options{ExceptionsPath: exceptionsPath})
		s.dir = dir

		initRes := s.call("initialize", map[string]any{
			"processId":    nil,
			"rootUri":      uriFromPath(dir),
			"capabilities": capabilities,
		})
		require.Nil(t, initRes["error"])
		s.notify("initialized", map[string]any{})

		manifestURI := uriFromPath(manifestPath)
		openDocText(s, manifestURI, 1, "kind: Pod\n")
		s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
		_ = s.diagnostics()

		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close() })
		return s, root, manifestURI, exceptionsPath
	}

	requestActions := func(t *testing.T, s *session, manifestURI string) []any {
		t.Helper()
		resp := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": manifestURI},
			"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{diag}},
		})
		require.Nil(t, resp["error"])
		if resp["result"] == nil {
			return nil
		}
		actions, ok := resp["result"].([]any)
		require.True(t, ok)
		return actions
	}

	t.Run("withholds closed existing exceptions file even for full-capability client so concurrent saves cannot be lost or corrupted", func(t *testing.T) {
		empty := "[]\n"
		s, root, manifestURI, exceptionsPath := setup(t, &empty, map[string]any{
			"workspace": map[string]any{
				"applyEdit": true,
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})

		actions := requestActions(t, s, manifestURI)
		require.Empty(t, actions, "closed existing policy file must not emit an unversioned edit")

		// Another writer saves [{}] safely without any stale unversioned edit or rename race.
		require.NoError(t, os.WriteFile(exceptionsPath, []byte(otherPolicyJSON), 0o600))

		// Once opened in the editor, Exclude is offered with a version guard; if
		// the buffer changes before application, the stale edit is rejected cleanly
		// and a fresh action against [{}] appends validly.
		exceptionsURI := uriFromPath(exceptionsPath)
		openText := empty
		var openVersion int32 = 1
		openDocText(s, exceptionsURI, int(openVersion), openText)

		staleActions := requestActions(t, s, manifestURI)
		require.Len(t, staleActions, 1)
		staleDocChanges := staleActions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.Len(t, staleDocChanges, 1)
		assert.EqualValues(t, 1, staleDocChanges[0].(map[string]any)["textDocument"].(map[string]any)["version"])

		// Simulate concurrent edit changing [] -> [{}] (version 1 -> 2) before application.
		openText = otherPolicyJSON
		openVersion = 2
		s.notify("textDocument/didChange", map[string]any{
			"textDocument":   map[string]any{"uri": exceptionsURI, "version": int(openVersion)},
			"contentChanges": []any{map[string]any{"text": openText}},
		})

		err := applyVersionedWorkspaceDocumentChanges(t, root, exceptionsURI, staleDocChanges, &openVersion, &openText)
		require.Error(t, err, "stale versioned edit must be rejected instead of overwriting [{}]")
		assert.Equal(t, otherPolicyJSON, openText, "concurrently updated policy must remain intact")

		// Recomputing against version 2 succeeds cleanly and preserves both entries.
		freshActions := requestActions(t, s, manifestURI)
		require.Len(t, freshActions, 1)
		freshDocChanges := freshActions[0].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)
		require.NoError(t, applyVersionedWorkspaceDocumentChanges(t, root, exceptionsURI, freshDocChanges, &openVersion, &openText))

		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal([]byte(openText), &policies), "resulting JSON must be valid, got:\n%s", openText)
		require.Len(t, policies, 2)
		assert.Equal(t, "other-exception", policies[0].Name)
		assert.Equal(t, "C-0017", policies[1].PosturePolicies[0].ControlID)
	})

	t.Run("resolve-only client withholds closed existing file and rejects missing->existing race on resolve", func(t *testing.T) {
		empty := "[]\n"
		s, root, manifestURI, exceptionsPath := setup(t, &empty, map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges": true,
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})

		assert.Empty(t, requestActions(t, s, manifestURI), "resolve-only client must withhold closed existing exceptions edits")

		// For a missing file (guarded by CreateFile), action defers via Data.
		// If another writer creates the file before codeAction/resolve, resolve rejects.
		sMissing, rootMissing, manifestMissingURI, missingExceptionsPath := setup(t, nil, map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})
		missingActions := requestActions(t, sMissing, manifestMissingURI)
		require.Len(t, missingActions, 1)
		action := missingActions[0].(map[string]any)
		require.Nil(t, action["edit"])
		require.NotNil(t, action["data"])

		require.NoError(t, os.WriteFile(missingExceptionsPath, []byte(otherPolicyJSON), 0o600))
		resolveResp := sMissing.call("codeAction/resolve", action)
		require.NotNil(t, resolveResp["error"], "codeAction/resolve must reject when missing policy became a closed existing file")

		// Also verify if the file stays missing through resolve and is created right
		// after resolve (before application), CreateFile(ignoreIfExists:false) fails safely.
		sMissing2, rootMissing2, manifestMissingURI2, missingExceptionsPath2 := setup(t, nil, map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})
		missingActions2 := requestActions(t, sMissing2, manifestMissingURI2)
		require.Len(t, missingActions2, 1)
		resolveResp2 := sMissing2.call("codeAction/resolve", missingActions2[0])
		require.Nil(t, resolveResp2["error"])
		resolvedDocChanges := resolveResp2["result"].(map[string]any)["edit"].(map[string]any)["documentChanges"].([]any)

		require.NoError(t, os.WriteFile(missingExceptionsPath2, []byte(otherPolicyJSON), 0o600))
		err := applyWorkspaceDocumentChanges(t, rootMissing2, uriFromPath(missingExceptionsPath2), resolvedDocChanges)
		require.Error(t, err, "resolved CreateFile must fail safely when created concurrently after resolve")
		afterBytes, readErr := os.ReadFile(missingExceptionsPath2)
		require.NoError(t, readErr)
		assert.Equal(t, otherPolicyJSON, string(afterBytes))

		_ = root
		_ = exceptionsPath
		_ = rootMissing
	})

	t.Run("client with resolveSupport without dataSupport retains guarded inline CreateFile fallback", func(t *testing.T) {
		s, _, manifestURI, _ := setup(t, nil, map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    false,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})

		actions := requestActions(t, s, manifestURI)
		require.Len(t, actions, 1)
		action := actions[0].(map[string]any)
		require.NotNil(t, action["edit"], "without dataSupport, server must retain inline CreateFile edit instead of emitting Data that the client drops")
		require.Nil(t, action["data"])

		// Verify with dataSupport=true on missing file, resolve works cleanly and creates valid JSON.
		sData, rootData, manifestDataURI, exceptionsDataPath := setup(t, nil, map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})
		dataActions := requestActions(t, sData, manifestDataURI)
		require.Len(t, dataActions, 1)
		dataAction := dataActions[0].(map[string]any)
		require.Nil(t, dataAction["edit"])
		require.NotNil(t, dataAction["data"])

		resolveResp := sData.call("codeAction/resolve", dataAction)
		require.Nil(t, resolveResp["error"])
		resolved := resolveResp["result"].(map[string]any)
		for _, property := range []string{"title", "kind", "diagnostics", "isPreferred", "data"} {
			assert.Equal(t, dataAction[property], resolved[property], "codeAction/resolve must keep the action's %q", property)
		}
		resolvedDocChanges := resolved["edit"].(map[string]any)["documentChanges"].([]any)
		require.NoError(t, applyWorkspaceDocumentChanges(t, rootData, uriFromPath(exceptionsDataPath), resolvedDocChanges))

		finalBytes, err := os.ReadFile(exceptionsDataPath)
		require.NoError(t, err)
		var policies []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal(finalBytes, &policies))
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0017", policies[0].PosturePolicies[0].ControlID)
	})

	t.Run("open exceptions document retains direct versioned WorkspaceEdit", func(t *testing.T) {
		empty := "[]\n"
		s, _, manifestURI, exceptionsPath := setup(t, &empty, map[string]any{
			"workspace": map[string]any{
				"applyEdit": true,
				"workspaceEdit": map[string]any{
					"documentChanges":    true,
					"resourceOperations": []string{"create"},
				},
			},
			"textDocument": map[string]any{
				"codeAction": map[string]any{
					"dataSupport":    true,
					"resolveSupport": map[string]any{"properties": []string{"edit"}},
				},
			},
		})

		openDocText(s, uriFromPath(exceptionsPath), 7, empty)
		actions := requestActions(t, s, manifestURI)
		require.Len(t, actions, 1)
		action := actions[0].(map[string]any)
		require.Nil(t, action["command"])
		require.Nil(t, action["data"])
		edit := action["edit"].(map[string]any)
		docChanges := edit["documentChanges"].([]any)
		require.Len(t, docChanges, 1)
		textDoc := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
		assert.EqualValues(t, 7, textDoc["version"], "open document must retain direct version guard")
	})
}

func TestLoadExceptionsSnapshot_FileCreatedAfterReadFoundItMissing(t *testing.T) {
	exceptionsPath := filepath.Join(t.TempDir(), "exceptions.json")
	noOpenDocs := func(string) (document, bool) { return document{}, false }

	origRead := readPolicyFile
	t.Cleanup(func() { readPolicyFile = origRead })
	readPolicyFile = func(path string) ([]byte, error) {
		data, err := origRead(path)
		// Another writer creates a regular policy file right after the read.
		require.NoError(t, os.WriteFile(path, []byte("[]\n"), 0o600))
		return data, err
	}

	_, err := loadExceptionsSnapshot(exceptionsPath, noOpenDocs, true, true)
	require.ErrorIs(t, err, errExceptionsFileAppeared)
	assert.NotContains(t, err.Error(), "symlink", "a regular file is not a dangling symlink")
}

func TestCheckExceptionsPathMissing(t *testing.T) {
	dir := t.TempDir()

	assert.NoError(t, checkExceptionsPathMissing(filepath.Join(dir, "missing.json")))

	regular := filepath.Join(dir, "regular.json")
	require.NoError(t, os.WriteFile(regular, []byte("[]\n"), 0o600))
	assert.ErrorIs(t, checkExceptionsPathMissing(regular), errExceptionsFileAppeared)

	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "target.json"), dangling); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := checkExceptionsPathMissing(dangling)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dangling symlink")
}
