package lsp

import (
	"regexp"
	"strings"

	"go.lsp.dev/protocol"
)

var placeholderPattern = regexp.MustCompile(`\bYOUR_[A-Z0-9_]+\b`)

// hasFixPlaceholder reports whether patched text still contains a Kubescape
// YOUR_* placeholder that the user must fill in manually.
func hasFixPlaceholder(text string) bool {
	return placeholderPattern.MatchString(text)
}

// computeTextEdits computes minimal LSP TextEdits transforming original into
// patched. Positions use UTF-16 code units as required by LSP.
func computeTextEdits(original, patched string) []protocol.TextEdit {
	if original == patched {
		return nil
	}

	origLines := splitLinesWithOffsets(original)
	patchLines := splitLinesWithOffsets(patched)

	prefix := 0
	for prefix < len(origLines) && prefix < len(patchLines) && origLines[prefix].raw == patchLines[prefix].raw {
		prefix++
	}

	suffix := 0
	for suffix < len(origLines)-prefix && suffix < len(patchLines)-prefix &&
		origLines[len(origLines)-1-suffix].raw == patchLines[len(patchLines)-1-suffix].raw {
		suffix++
	}

	origMid := origLines[prefix : len(origLines)-suffix]
	patchMid := patchLines[prefix : len(patchLines)-suffix]

	// For very large diffs, emit one bounded edit covering the changed middle
	// region to keep memory O(1).
	if len(origMid)*len(patchMid) > 400_000 {
		return []protocol.TextEdit{
			makeRangeEdit(origLines, prefix, len(origLines)-suffix, joinRawLines(patchMid)),
		}
	}

	return lcsLineEdits(origLines, prefix, origMid, patchMid)
}

type lineSpan struct {
	raw     string // line text including trailing newline (if any)
	content string // line text without trailing \r\n, \n, or \r
}

func splitLinesWithOffsets(s string) []lineSpan {
	if s == "" {
		return []lineSpan{{}}
	}
	var out []lineSpan
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\n':
			out = append(out, lineSpan{
				raw:     s[start : i+1],
				content: s[start:i],
			})
			start = i + 1
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				out = append(out, lineSpan{
					raw:     s[start : i+2],
					content: s[start:i],
				})
				i++
				start = i + 1
			} else {
				out = append(out, lineSpan{
					raw:     s[start : i+1],
					content: s[start:i],
				})
				start = i + 1
			}
		}
	}
	// If the string ends with a newline, add the trailing empty line so
	// end-of-file positions map cleanly to (len-1, 0).
	out = append(out, lineSpan{
		raw:     s[start:],
		content: s[start:],
	})
	return out
}

func joinRawLines(lines []lineSpan) string {
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(l.raw)
	}
	return sb.String()
}

func lineStartPos(lines []lineSpan, idx int) protocol.Position {
	if idx < 0 {
		return protocol.Position{}
	}
	if idx >= len(lines) {
		last := len(lines) - 1
		return protocol.Position{Line: uint32(last), Character: utf16Len(lines[last].content)} //nolint:gosec // bounded
	}
	return protocol.Position{Line: uint32(idx), Character: 0} //nolint:gosec // bounded
}

func makeRangeEdit(origLines []lineSpan, startIdx, endIdx int, newText string) protocol.TextEdit {
	return protocol.TextEdit{
		Range: protocol.Range{
			Start: lineStartPos(origLines, startIdx),
			End:   lineStartPos(origLines, endIdx),
		},
		NewText: newText,
	}
}

func lcsLineEdits(origLines []lineSpan, offset int, origMid, patchMid []lineSpan) []protocol.TextEdit {
	m, n := len(origMid), len(patchMid)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if origMid[i].raw == patchMid[j].raw {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var edits []protocol.TextEdit
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && origMid[i].raw == patchMid[j].raw {
			i++
			j++
			continue
		}
		startI, startJ := i, j
		for i < m || j < n {
			if i < m && j < n && origMid[i].raw == patchMid[j].raw {
				break
			}
			if i < m && (j == n || dp[i+1][j] >= dp[i][j+1]) {
				i++
			} else if j < n {
				j++
			}
		}
		edits = append(edits, makeRangeEdit(origLines, offset+startI, offset+i, joinRawLines(patchMid[startJ:j])))
	}
	return edits
}
