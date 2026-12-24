package mcpserver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	diffReportsPostureBase = `{"results":[],"summaryDetails":{"controls":{}}}`
	diffReportsPostureHead = `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`
	diffReportsImageBase = `{"matches":[
		{"vulnerability":{"id":"CVE-OLD","severity":"High","fix":{"versions":[]}},"artifact":{"name":"openssl","version":"3.0.1","type":"apk"}}
	],"source":{"target":{"userInput":"app:1.0"}}}`
	diffReportsImageHead = `{"matches":[
		{"vulnerability":{"id":"CVE-NEW-HIGH","severity":"High","fix":{"versions":["2.0"]}},"artifact":{"name":"curl","version":"1.0","type":"apk"}}
	],"source":{"target":{"userInput":"app:1.1"}}}`
)

func newDiffReportsTestServer(t *testing.T) *KubescapeMcpserver {
	t.Helper()
	ksServer := &KubescapeMcpserver{
		s: server.NewMCPServer(
			"kubescape-test",
			"test",
			server.WithToolCapabilities(false),
			server.WithRecovery(),
		),
	}
	createDiffReportsTools(ksServer)
	return ksServer
}

func writeDiffReportFixture(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestDiffReports_PostureComparison(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsPostureBase)
	head := writeDiffReportFixture(t, diffReportsPostureHead)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
	}))
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var parsed diffReportsResult
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))

	assert.Equal(t, "posture", parsed.Kind)
	assert.Equal(t, base, parsed.BaseReport)
	assert.Equal(t, head, parsed.HeadReport)
	assert.Nil(t, parsed.Vulnerability)
	require.NotNil(t, parsed.Posture)
	require.Len(t, parsed.Posture.New, 1)
	assert.Equal(t, "C-HIGH", parsed.Posture.New[0].ControlID)

	require.NotNil(t, result.StructuredContent)
	structured, ok := result.StructuredContent.(diffReportsResult)
	require.True(t, ok, "StructuredContent must be a diffReportsResult, got %T", result.StructuredContent)
	assert.Equal(t, "posture", structured.Kind)
	require.NotNil(t, structured.Posture)
	// Compare them as a client receives them. postureDiff hides the embedded
	// unchanged bucket from JSON, so that field does not survive the round trip.
	parsedJSON, err := json.Marshal(parsed.Posture)
	require.NoError(t, err)
	structuredJSON, err := json.Marshal(structured.Posture)
	require.NoError(t, err)
	assert.JSONEq(t, string(parsedJSON), string(structuredJSON))
}

func TestDiffReports_VulnerabilityComparison(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsImageBase)
	head := writeDiffReportFixture(t, diffReportsImageHead)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
	}))
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var parsed diffReportsResult
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))

	assert.Equal(t, "vulnerability", parsed.Kind)
	assert.Nil(t, parsed.Posture)
	require.NotNil(t, parsed.Vulnerability)
	require.Len(t, parsed.Vulnerability.New, 1)
	assert.Equal(t, "CVE-NEW-HIGH", parsed.Vulnerability.New[0].ID)
	require.Len(t, parsed.Vulnerability.Resolved, 1)
	assert.Equal(t, "CVE-OLD", parsed.Vulnerability.Resolved[0].ID)

	require.NotNil(t, result.StructuredContent)
	structured, ok := result.StructuredContent.(diffReportsResult)
	require.True(t, ok, "StructuredContent must be a diffReportsResult, got %T", result.StructuredContent)
	assert.Equal(t, "vulnerability", structured.Kind)
	require.NotNil(t, structured.Vulnerability)
	require.Len(t, structured.Vulnerability.New, 1)
	assert.Equal(t, "CVE-NEW-HIGH", structured.Vulnerability.New[0].ID)
	require.Len(t, structured.Vulnerability.Resolved, 1)
	assert.Equal(t, "CVE-OLD", structured.Vulnerability.Resolved[0].ID)
}

func TestDiffReports_MissingReportPathReturnsInvalidArgument(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	head := writeDiffReportFixture(t, diffReportsPostureHead)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": filepath.Join(t.TempDir(), "missing.json"),
		"head_report": head,
	}))
	te := parsePSSToolError(t, result)
	assert.Equal(t, ErrCodeInvalidArgument, te.Code)
}

func TestDiffReports_MixedReportKindsReturnsInvalidArgument(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsPostureBase)
	head := writeDiffReportFixture(t, diffReportsImageHead)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
	}))
	te := parsePSSToolError(t, result)
	assert.Equal(t, ErrCodeInvalidArgument, te.Code)
	assert.Contains(t, te.Message, "cannot compare an image vulnerability report with a posture report")
	assert.Equal(t, "posture", te.Details["base_report_kind"])
	assert.Equal(t, "vulnerability", te.Details["head_report_kind"])
}

func TestDiffReports_MissingArgumentsReturnInvalidArgument(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	head := writeDiffReportFixture(t, diffReportsPostureHead)

	t.Run("missing base_report", func(t *testing.T) {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
			"head_report": head,
		}))
		te := parsePSSToolError(t, result)
		assert.Equal(t, ErrCodeInvalidArgument, te.Code)
		assert.Equal(t, "base_report", te.Details["argument"])
	})

	t.Run("missing head_report", func(t *testing.T) {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
			"base_report": head,
		}))
		te := parsePSSToolError(t, result)
		assert.Equal(t, ErrCodeInvalidArgument, te.Code)
		assert.Equal(t, "head_report", te.Details["argument"])
	})

	t.Run("no arguments at all", func(t *testing.T) {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{}))
		te := parsePSSToolError(t, result)
		assert.Equal(t, ErrCodeInvalidArgument, te.Code)
	})
}

const (
	diffReportsPostureBaseWithStillFailing = `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-STILL","name":"Still","status":{"status":"failed"}},
			{"controlID":"C-HIGH","name":"High","status":{"status":"passed"}}
		]}],
		"summaryDetails":{"controls":{"C-STILL":{"scoreFactor":5.0},"C-HIGH":{"scoreFactor":7.0}}}
	}`
	diffReportsPostureHeadWithStillFailing = `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-STILL","name":"Still","status":{"status":"failed"}},
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-STILL":{"scoreFactor":5.0},"C-HIGH":{"scoreFactor":7.0}}}
	}`
	diffReportsImageHeadWithStillPresent = `{"matches":[
		{"vulnerability":{"id":"CVE-OLD","severity":"High","fix":{"versions":[]}},"artifact":{"name":"openssl","version":"3.0.1","type":"apk"}},
		{"vulnerability":{"id":"CVE-NEW-HIGH","severity":"High","fix":{"versions":["2.0"]}},"artifact":{"name":"curl","version":"1.0","type":"apk"}}
	],"source":{"target":{"userInput":"app:1.1"}}}`
)

// diffReportsSection calls diff_reports and returns the decoded counts and the
// raw JSON of the posture or vulnerability section, so a test can check
// whether the unchanged key is present at all.
func diffReportsSection(t *testing.T, args map[string]any, section string) (diffReportsCounts, map[string]json.RawMessage) {
	t.Helper()
	ksServer := newDiffReportsTestServer(t)
	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", args))
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var top struct {
		Counts diffReportsCounts `json:"counts"`
	}
	text := []byte(toolResultText(t, result))
	require.NoError(t, json.Unmarshal(text, &top))
	var sections map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(text, &sections))
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(sections[section], &fields))
	return top.Counts, fields
}

func TestDiffReports_UnchangedOnlyCountedByDefault(t *testing.T) {
	t.Run("posture", func(t *testing.T) {
		counts, fields := diffReportsSection(t, map[string]any{
			"base_report": writeDiffReportFixture(t, diffReportsPostureBaseWithStillFailing),
			"head_report": writeDiffReportFixture(t, diffReportsPostureHeadWithStillFailing),
		}, "posture")
		assert.Equal(t, diffReportsCounts{New: 1, Unchanged: 1}, counts)
		assert.NotContains(t, fields, "unchanged")
		assert.Contains(t, fields, "new")
	})

	t.Run("vulnerability", func(t *testing.T) {
		counts, fields := diffReportsSection(t, map[string]any{
			"base_report": writeDiffReportFixture(t, diffReportsImageBase),
			"head_report": writeDiffReportFixture(t, diffReportsImageHeadWithStillPresent),
		}, "vulnerability")
		assert.Equal(t, diffReportsCounts{New: 1, Unchanged: 1}, counts)
		assert.NotContains(t, fields, "unchanged")
		assert.Contains(t, fields, "new")
	})
}

func TestDiffReports_CountsAlwaysHaveAllFourFields(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": writeDiffReportFixture(t, diffReportsImageBase),
		"head_report": writeDiffReportFixture(t, diffReportsImageHead),
	}))
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var top struct {
		Counts map[string]int `json:"counts"`
	}
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &top))
	assert.Equal(t, map[string]int{"new": 1, "resolved": 1, "unchanged": 0, "incomparable": 0}, top.Counts)
}

func TestDiffReports_IncludeUnchanged(t *testing.T) {
	t.Run("posture", func(t *testing.T) {
		counts, fields := diffReportsSection(t, map[string]any{
			"base_report":       writeDiffReportFixture(t, diffReportsPostureBaseWithStillFailing),
			"head_report":       writeDiffReportFixture(t, diffReportsPostureHeadWithStillFailing),
			"include_unchanged": true,
		}, "posture")
		assert.Equal(t, 1, counts.Unchanged)
		var unchanged []map[string]any
		require.NoError(t, json.Unmarshal(fields["unchanged"], &unchanged))
		require.Len(t, unchanged, 1)
		assert.Equal(t, "C-STILL", unchanged[0]["controlID"])
	})

	t.Run("vulnerability", func(t *testing.T) {
		counts, fields := diffReportsSection(t, map[string]any{
			"base_report":       writeDiffReportFixture(t, diffReportsImageBase),
			"head_report":       writeDiffReportFixture(t, diffReportsImageHeadWithStillPresent),
			"include_unchanged": true,
		}, "vulnerability")
		assert.Equal(t, 1, counts.Unchanged)
		var unchanged []map[string]any
		require.NoError(t, json.Unmarshal(fields["unchanged"], &unchanged))
		require.Len(t, unchanged, 1)
		assert.Equal(t, "CVE-OLD", unchanged[0]["id"])
	})

	t.Run("nothing unchanged is an empty list, not null", func(t *testing.T) {
		counts, fields := diffReportsSection(t, map[string]any{
			"base_report":       writeDiffReportFixture(t, diffReportsPostureBase),
			"head_report":       writeDiffReportFixture(t, diffReportsPostureHead),
			"include_unchanged": true,
		}, "posture")
		assert.Equal(t, 0, counts.Unchanged)
		assert.JSONEq(t, `[]`, string(fields["unchanged"]))
	})
}

func TestDiffReports_IncludeUnchangedMustBeBoolean(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report":       writeDiffReportFixture(t, diffReportsPostureBase),
		"head_report":       writeDiffReportFixture(t, diffReportsPostureHead),
		"include_unchanged": "yes",
	}))
	te := parsePSSToolError(t, result)
	assert.Equal(t, ErrCodeInvalidArgument, te.Code)
	assert.Equal(t, "include_unchanged", te.Details["argument"])
}

func TestDiffReports_MinSeverity(t *testing.T) {
	t.Run("posture filters new, resolved, unchanged, and incomparable findings", func(t *testing.T) {
		base := writeDiffReportFixture(t, `{
			"results":[{"resourceID":"res1","controls":[
				{"controlID":"C-RESOLVED-LOW","name":"ResolvedLow","status":{"status":"failed"}},
				{"controlID":"C-STILL-LOW","name":"StillLow","status":{"status":"failed"}},
				{"controlID":"C-STILL-HIGH","name":"StillHigh","status":{"status":"failed"}},
				{"controlID":"C-NEW-LOW","name":"NewLow","status":{"status":"passed"}},
				{"controlID":"C-NEW-HIGH","name":"NewHigh","status":{"status":"passed"}}
			]}],
			"summaryDetails":{"controls":{
				"C-RESOLVED-LOW":{"scoreFactor":2.0},
				"C-STILL-LOW":{"scoreFactor":2.0},
				"C-STILL-HIGH":{"scoreFactor":7.0},
				"C-NEW-LOW":{"scoreFactor":2.0},
				"C-NEW-HIGH":{"scoreFactor":7.0}
			}}
		}`)
		head := writeDiffReportFixture(t, `{
			"results":[{"resourceID":"res1","controls":[
				{"controlID":"C-NEW-LOW","name":"NewLow","status":{"status":"failed"}},
				{"controlID":"C-NEW-HIGH","name":"NewHigh","status":{"status":"failed"}},
				{"controlID":"C-INCOMP-HIGH","name":"IncompHigh","status":{"status":"failed"}},
				{"controlID":"C-STILL-LOW","name":"StillLow","status":{"status":"failed"}},
				{"controlID":"C-STILL-HIGH","name":"StillHigh","status":{"status":"failed"}}
			]}],
			"summaryDetails":{"controls":{
				"C-NEW-LOW":{"scoreFactor":2.0},
				"C-NEW-HIGH":{"scoreFactor":7.0},
				"C-INCOMP-HIGH":{"scoreFactor":7.0},
				"C-STILL-LOW":{"scoreFactor":2.0},
				"C-STILL-HIGH":{"scoreFactor":7.0}
			}}
		}`)

		ksServer := newDiffReportsTestServer(t)
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
			"base_report":       base,
			"head_report":       head,
			"include_unchanged": true,
			"min_severity":      "high",
		}))
		require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

		var parsed diffReportsResult
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		assert.Equal(t, diffReportsCounts{New: 1, Resolved: 0, Unchanged: 1, Incomparable: 1}, parsed.Counts)
		require.NotNil(t, parsed.Posture)
		require.Len(t, parsed.Posture.New, 1)
		assert.Equal(t, "C-NEW-HIGH", parsed.Posture.New[0].ControlID)
		assert.Empty(t, parsed.Posture.Resolved)
		require.Len(t, parsed.Posture.Incomparable, 1)
		assert.Equal(t, "C-INCOMP-HIGH", parsed.Posture.Incomparable[0].ControlID)
		require.NotNil(t, parsed.Posture.Unchanged)
		require.Len(t, *parsed.Posture.Unchanged, 1)
		assert.Equal(t, "C-STILL-HIGH", (*parsed.Posture.Unchanged)[0].ControlID)
	})

	t.Run("vulnerability filters new, resolved, and unchanged findings", func(t *testing.T) {
		base := writeDiffReportFixture(t, `{"matches":[
			{"vulnerability":{"id":"CVE-RES-LOW","severity":"Low","fix":{"versions":[]}},"artifact":{"name":"a","version":"1","type":"apk"}},
			{"vulnerability":{"id":"CVE-STILL-NEG","severity":"Negligible","fix":{"versions":[]}},"artifact":{"name":"b","version":"1","type":"apk"}},
			{"vulnerability":{"id":"CVE-STILL-CRIT","severity":"Critical","fix":{"versions":[]}},"artifact":{"name":"c","version":"1","type":"apk"}}
		],"source":{"target":{"userInput":"app:1.0"}}}`)
		head := writeDiffReportFixture(t, `{"matches":[
			{"vulnerability":{"id":"CVE-NEW-MED","severity":"Medium","fix":{"versions":[]}},"artifact":{"name":"d","version":"1","type":"apk"}},
			{"vulnerability":{"id":"CVE-NEW-HIGH","severity":"High","fix":{"versions":[]}},"artifact":{"name":"e","version":"1","type":"apk"}},
			{"vulnerability":{"id":"CVE-STILL-NEG","severity":"Negligible","fix":{"versions":[]}},"artifact":{"name":"b","version":"1","type":"apk"}},
			{"vulnerability":{"id":"CVE-STILL-CRIT","severity":"Critical","fix":{"versions":[]}},"artifact":{"name":"c","version":"1","type":"apk"}}
		],"source":{"target":{"userInput":"app:1.1"}}}`)

		ksServer := newDiffReportsTestServer(t)
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
			"base_report":       base,
			"head_report":       head,
			"include_unchanged": true,
			"min_severity":      "High",
		}))
		require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

		var parsed diffReportsResult
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		assert.Equal(t, diffReportsCounts{New: 1, Resolved: 0, Unchanged: 1}, parsed.Counts)
		require.NotNil(t, parsed.Vulnerability)
		require.Len(t, parsed.Vulnerability.New, 1)
		assert.Equal(t, "CVE-NEW-HIGH", parsed.Vulnerability.New[0].ID)
		assert.Empty(t, parsed.Vulnerability.Resolved)
		require.NotNil(t, parsed.Vulnerability.Unchanged)
		require.Len(t, *parsed.Vulnerability.Unchanged, 1)
		assert.Equal(t, "CVE-STILL-CRIT", (*parsed.Vulnerability.Unchanged)[0].ID)
	})

	t.Run("invalid min_severity returns INVALID_ARGUMENT", func(t *testing.T) {
		ksServer := newDiffReportsTestServer(t)
		base := writeDiffReportFixture(t, diffReportsPostureBase)
		head := writeDiffReportFixture(t, diffReportsPostureHead)

		for _, bad := range []any{"Extreme", "Negligible", 123} {
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
				"base_report":  base,
				"head_report":  head,
				"min_severity": bad,
			}))
			te := parsePSSToolError(t, result)
			assert.Equal(t, ErrCodeInvalidArgument, te.Code)
			assert.Equal(t, "min_severity", te.Details["argument"])
		}
	})
}

// diffReportsPostureHeadWithFailures renders a posture report whose single
// control fails on n distinct resources, so a comparison reports n new
// changes.
func diffReportsPostureHeadWithFailures(n int) string {
	var b strings.Builder
	b.WriteString(`{"results":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"resourceID":"res%d","controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}`, i)
	}
	b.WriteString(`],"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}}`)
	return b.String()
}

func TestDiffReports_PagingCutsEachBucket(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsPostureBase)
	head := writeDiffReportFixture(t, diffReportsPostureHeadWithFailures(150))

	first := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
	}))
	require.False(t, first.IsError, "unexpected tool error: %s", toolResultText(t, first))

	var firstPage diffReportsResult
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, first)), &firstPage))
	require.NotNil(t, firstPage.Posture)
	assert.Equal(t, 150, firstPage.Counts.New, "counts must report the full bucket, not the page")
	assert.Len(t, firstPage.Posture.New, defaultDiffChangesLimit)
	assert.Equal(t, defaultDiffChangesLimit, firstPage.Paging.Limit)
	assert.Equal(t, 0, firstPage.Paging.Offset)
	assert.True(t, firstPage.Paging.Truncated)
	require.NotNil(t, firstPage.Paging.NextOffset)
	assert.Equal(t, defaultDiffChangesLimit, *firstPage.Paging.NextOffset)

	second := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
		"offset":      *firstPage.Paging.NextOffset,
	}))
	require.False(t, second.IsError, "unexpected tool error: %s", toolResultText(t, second))

	var secondPage diffReportsResult
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, second)), &secondPage))
	require.NotNil(t, secondPage.Posture)
	assert.Equal(t, 150, secondPage.Counts.New)
	assert.Len(t, secondPage.Posture.New, 50)
	assert.False(t, secondPage.Paging.Truncated)
	assert.Nil(t, secondPage.Paging.NextOffset)
	assert.NotEqual(t, firstPage.Posture.New[0].ControlID+firstPage.Posture.New[0].ResourceID,
		secondPage.Posture.New[0].ControlID+secondPage.Posture.New[0].ResourceID,
		"the second page must not repeat the first")
}

func TestDiffReports_PagingLimitMustBeInRange(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsPostureBase)
	head := writeDiffReportFixture(t, diffReportsPostureHead)

	for _, limit := range []int{0, maxDiffChangesLimit + 1} {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
			"base_report": base,
			"head_report": head,
			"limit":       limit,
		}))
		assert.True(t, result.IsError, "limit %d must be rejected", limit)
	}
}

func TestDiffReports_PagingOffsetMustNotBeNegative(t *testing.T) {
	ksServer := newDiffReportsTestServer(t)
	base := writeDiffReportFixture(t, diffReportsPostureBase)
	head := writeDiffReportFixture(t, diffReportsPostureHead)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
		"base_report": base,
		"head_report": head,
		"offset":      -1,
	}))
	assert.True(t, result.IsError)
}

func TestDiffReports_PaginationCompletenessAcrossBucketsAndKinds(t *testing.T) {
	t.Run("posture with different-sized buckets and include_unchanged", func(t *testing.T) {
		var baseResults, headResults []string
		var wantNew, wantResolved, wantUnchanged, wantIncomp []string

		for i := 0; i < 3; i++ {
			id := fmt.Sprintf("res-resolved-%d", i)
			baseResults = append(baseResults, fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}`, id))
			headResults = append(headResults, fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"passed"}}]}`, id))
			wantResolved = append(wantResolved, "C-HIGH:"+id)
		}
		for i := 0; i < 5; i++ {
			id := fmt.Sprintf("res-new-%d", i)
			baseResults = append(baseResults, fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"passed"}}]}`, id))
			headResults = append(headResults, fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}`, id))
			wantNew = append(wantNew, "C-HIGH:"+id)
		}
		for i := 0; i < 2; i++ {
			id := fmt.Sprintf("res-unchanged-%d", i)
			entry := fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}`, id)
			baseResults = append(baseResults, entry)
			headResults = append(headResults, entry)
			wantUnchanged = append(wantUnchanged, "C-HIGH:"+id)
		}
		incompID := "res-incomp-0"
		headResults = append(headResults, fmt.Sprintf(`{"resourceID":%q,"controls":[{"controlID":"C-INCOMP-HIGH","name":"IncompHigh","status":{"status":"failed"}}]}`, incompID))
		wantIncomp = append(wantIncomp, "C-INCOMP-HIGH:"+incompID)

		base := writeDiffReportFixture(t, fmt.Sprintf(`{"results":[%s],"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}}`, strings.Join(baseResults, ",")))
		head := writeDiffReportFixture(t, fmt.Sprintf(`{"results":[%s],"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0},"C-INCOMP-HIGH":{"scoreFactor":7.0}}}}`, strings.Join(headResults, ",")))

		ksServer := newDiffReportsTestServer(t)
		var gotNew, gotResolved, gotUnchanged, gotIncomp []string
		offset := 0
		pages := 0
		for {
			require.Less(t, pages, 10, "pagination loop exceeded expected page bound")
			res := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
				"base_report":       base,
				"head_report":       head,
				"include_unchanged": true,
				"limit":             2,
				"offset":            offset,
			}))
			require.False(t, res.IsError, "unexpected tool error: %s", toolResultText(t, res))

			rawText := toolResultText(t, res)
			var page diffReportsResult
			require.NoError(t, json.Unmarshal([]byte(rawText), &page))
			require.NotNil(t, page.Posture)
			assert.Equal(t, diffReportsCounts{New: 5, Resolved: 3, Unchanged: 2, Incomparable: 1}, page.Counts)
			assert.Equal(t, 2, page.Paging.Limit)
			assert.Equal(t, offset, page.Paging.Offset)

			for _, item := range page.Posture.New {
				gotNew = append(gotNew, item.ControlID+":"+item.ResourceID)
			}
			for _, item := range page.Posture.Resolved {
				gotResolved = append(gotResolved, item.ControlID+":"+item.ResourceID)
			}
			if page.Posture.Unchanged != nil {
				for _, item := range *page.Posture.Unchanged {
					gotUnchanged = append(gotUnchanged, item.ControlID+":"+item.ResourceID)
				}
			}
			for _, item := range page.Posture.Incomparable {
				gotIncomp = append(gotIncomp, item.ControlID+":"+item.ResourceID)
			}

			pages++
			if !page.Paging.Truncated {
				require.Nil(t, page.Paging.NextOffset)
				var raw map[string]any
				require.NoError(t, json.Unmarshal([]byte(rawText), &raw))
				rawPaging := raw["paging"].(map[string]any)
				truncatedVal, hasTruncated := rawPaging["truncated"]
				require.True(t, hasTruncated, "final page paging must explicitly include truncated")
				require.Equal(t, false, truncatedVal)
				require.NotContains(t, rawPaging, "next_offset")
				break
			}
			require.NotNil(t, page.Paging.NextOffset)
			require.Equal(t, offset+2, *page.Paging.NextOffset)
			offset = *page.Paging.NextOffset
		}

		assert.Equal(t, 3, pages)
		assert.ElementsMatch(t, wantNew, gotNew)
		assert.ElementsMatch(t, wantResolved, gotResolved)
		assert.ElementsMatch(t, wantUnchanged, gotUnchanged)
		assert.ElementsMatch(t, wantIncomp, gotIncomp)
	})

	t.Run("vulnerability with different-sized buckets and include_unchanged", func(t *testing.T) {
		var baseMatches, headMatches []string
		var wantNew, wantResolved, wantUnchanged []string

		for i := 0; i < 3; i++ {
			id := fmt.Sprintf("CVE-RES-%d", i)
			pkg := fmt.Sprintf("pkg-res-%d", i)
			baseMatches = append(baseMatches, fmt.Sprintf(`{"vulnerability":{"id":%q,"severity":"High","fix":{"versions":[]}},"artifact":{"name":%q,"version":"1.0","type":"apk"}}`, id, pkg))
			wantResolved = append(wantResolved, id+":"+pkg)
		}
		for i := 0; i < 5; i++ {
			id := fmt.Sprintf("CVE-NEW-%d", i)
			pkg := fmt.Sprintf("pkg-new-%d", i)
			headMatches = append(headMatches, fmt.Sprintf(`{"vulnerability":{"id":%q,"severity":"Critical","fix":{"versions":[]}},"artifact":{"name":%q,"version":"1.0","type":"apk"}}`, id, pkg))
			wantNew = append(wantNew, id+":"+pkg)
		}
		for i := 0; i < 2; i++ {
			id := fmt.Sprintf("CVE-SAME-%d", i)
			pkg := fmt.Sprintf("pkg-same-%d", i)
			entry := fmt.Sprintf(`{"vulnerability":{"id":%q,"severity":"Medium","fix":{"versions":[]}},"artifact":{"name":%q,"version":"1.0","type":"apk"}}`, id, pkg)
			baseMatches = append(baseMatches, entry)
			headMatches = append(headMatches, entry)
			wantUnchanged = append(wantUnchanged, id+":"+pkg)
		}

		base := writeDiffReportFixture(t, fmt.Sprintf(`{"matches":[%s],"source":{"target":{"userInput":"app:1.0"}}}`, strings.Join(baseMatches, ",")))
		head := writeDiffReportFixture(t, fmt.Sprintf(`{"matches":[%s],"source":{"target":{"userInput":"app:1.1"}}}`, strings.Join(headMatches, ",")))

		ksServer := newDiffReportsTestServer(t)
		var gotNew, gotResolved, gotUnchanged []string
		offset := 0
		pages := 0
		for {
			require.Less(t, pages, 10, "pagination loop exceeded expected page bound")
			res := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "diff_reports", map[string]any{
				"base_report":       base,
				"head_report":       head,
				"include_unchanged": true,
				"limit":             2,
				"offset":            offset,
			}))
			require.False(t, res.IsError, "unexpected tool error: %s", toolResultText(t, res))

			rawText := toolResultText(t, res)
			var page diffReportsResult
			require.NoError(t, json.Unmarshal([]byte(rawText), &page))
			require.NotNil(t, page.Vulnerability)
			assert.Equal(t, diffReportsCounts{New: 5, Resolved: 3, Unchanged: 2}, page.Counts)
			assert.Equal(t, 2, page.Paging.Limit)
			assert.Equal(t, offset, page.Paging.Offset)

			for _, item := range page.Vulnerability.New {
				gotNew = append(gotNew, item.ID+":"+item.Package)
			}
			for _, item := range page.Vulnerability.Resolved {
				gotResolved = append(gotResolved, item.ID+":"+item.Package)
			}
			if page.Vulnerability.Unchanged != nil {
				for _, item := range *page.Vulnerability.Unchanged {
					gotUnchanged = append(gotUnchanged, item.ID+":"+item.Package)
				}
			}

			pages++
			if !page.Paging.Truncated {
				require.Nil(t, page.Paging.NextOffset)
				var raw map[string]any
				require.NoError(t, json.Unmarshal([]byte(rawText), &raw))
				rawPaging := raw["paging"].(map[string]any)
				truncatedVal, hasTruncated := rawPaging["truncated"]
				require.True(t, hasTruncated, "final page paging must explicitly include truncated")
				require.Equal(t, false, truncatedVal)
				require.NotContains(t, rawPaging, "next_offset")
				break
			}
			require.NotNil(t, page.Paging.NextOffset)
			require.Equal(t, offset+2, *page.Paging.NextOffset)
			offset = *page.Paging.NextOffset
		}

		assert.Equal(t, 3, pages)
		assert.ElementsMatch(t, wantNew, gotNew)
		assert.ElementsMatch(t, wantResolved, gotResolved)
		assert.ElementsMatch(t, wantUnchanged, gotUnchanged)
	})
}
