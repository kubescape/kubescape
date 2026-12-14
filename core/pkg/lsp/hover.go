package lsp

import (
	"context"
	"fmt"
	"strings"

	"go.lsp.dev/protocol"
)

// Hover returns Markdown documentation and remediation guidance for any
// Kubescape findings at the requested document position.
func (s *server) Hover(_ context.Context, params *protocol.HoverParams) (*protocol.Hover, error) {
	coord := s.ready()
	if coord == nil || params == nil {
		return nil, nil
	}
	path, err := pathFromURI(string(params.TextDocument.URI))
	if err != nil {
		return nil, nil
	}
	doc, open := s.docs.get(path)
	if !open {
		return nil, nil
	}
	findings, ok := coord.findingsFor(path, doc.openID, doc.version)
	if !ok || len(findings) == 0 {
		return nil, nil
	}

	matched := matchingFindingsAt(findings, params.Position)
	if len(matched) == 0 {
		return nil, nil
	}

	hoverRange := matched[0].Diagnostic.Range
	return &protocol.Hover{
		Contents: &protocol.MarkupContent{
			Kind:  protocol.MarkupKindMarkdown,
			Value: formatHoverMarkdown(matched),
		},
		Range: &hoverRange,
	}, nil
}

func matchingFindingsAt(findings []fileFinding, pos protocol.Position) []fileFinding {
	var matched []fileFinding
	for _, f := range findings {
		if positionMatchesDiagnostic(pos, f.Diagnostic.Range) {
			matched = append(matched, f)
		}
	}
	return matched
}

func positionMatchesDiagnostic(pos protocol.Position, r protocol.Range) bool {
	if pos.Line < r.Start.Line || pos.Line > r.End.Line {
		return false
	}
	// Diagnostics from locationresolver often have zero-width ranges (Start == End);
	// matching anywhere on that line lets hover and code actions work reliably.
	if r.Start == r.End || pos.Line == r.Start.Line {
		return true
	}
	if pos.Line == r.End.Line && pos.Character > r.End.Character {
		return false
	}
	return true
}

func formatHoverMarkdown(findings []fileFinding) string {
	var sb strings.Builder
	for i, f := range findings {
		if i > 0 {
			sb.WriteString("\n\n---\n\n")
		}
		title := f.ControlID
		if f.DocsURL != "" {
			title = fmt.Sprintf("[%s](%s)", f.ControlID, f.DocsURL)
		}
		fmt.Fprintf(&sb, "### %s: %s\n\n", title, f.ControlName)
		if f.Severity != "" {
			fmt.Fprintf(&sb, "**Severity:** %s", f.Severity)
		}
		if f.ResourceKind != "" || f.ResourceName != "" {
			if f.Severity != "" {
				sb.WriteString(" · ")
			}
			target := strings.Trim(f.ResourceKind+"/"+f.ResourceName, "/")
			fmt.Fprintf(&sb, "**Workload:** `%s`", target)
			// The namespace goes after the workload's code span, not inside it:
			// a code span cannot hold a backtick, so nesting one would end it early.
			if f.ResourceNamespace != "" {
				fmt.Fprintf(&sb, " (namespace `%s`)", f.ResourceNamespace)
			}
		}
		sb.WriteString("\n")
		if len(f.FailedPaths) > 0 {
			fmt.Fprintf(&sb, "\n**Failed path(s):** `%s`\n", strings.Join(f.FailedPaths, "`, `"))
		}
		if len(f.FixPaths) > 0 {
			fmt.Fprintf(&sb, "\n**Suggested fix path(s):** `%s`\n", strings.Join(f.FixPaths, "`, `"))
		}
		if f.Remediation != "" {
			fmt.Fprintf(&sb, "\n**Remediation:** %s\n", f.Remediation)
		}
	}
	return strings.TrimSpace(sb.String())
}
