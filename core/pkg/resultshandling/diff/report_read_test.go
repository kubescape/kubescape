package diff

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalPostureReport = `{"results":[],"summaryDetails":{"controls":{}}}`

// paddedReport writes a valid posture report followed by whitespace so the
// file is exactly size bytes.
func paddedReport(t *testing.T, size int) string {
	t.Helper()
	content := append([]byte(minimalPostureReport), bytes.Repeat([]byte(" "), size-len(minimalPostureReport))...)
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

func TestReadReportRejectsDirectory(t *testing.T) {
	_, err := readReport(t.TempDir())
	require.ErrorIs(t, err, errReportNotRegular)
}

func TestReadReportEnforcesSizeLimit(t *testing.T) {
	data, err := readReport(paddedReport(t, maxReportSize))
	require.NoError(t, err)
	assert.Len(t, data, maxReportSize)

	_, err = readReport(paddedReport(t, maxReportSize+1))
	require.ErrorIs(t, err, errReportTooLarge)
}

func TestLoadersUseBoundedRead(t *testing.T) {
	oversized := paddedReport(t, maxReportSize+1)

	_, err := loadReport(oversized)
	require.ErrorIs(t, err, errReportTooLarge)

	_, err = loadVulnerabilityReport(oversized)
	require.ErrorIs(t, err, errReportTooLarge)

	// An oversized report is unreadable even when its deciding key comes first.
	early := filepath.Join(t.TempDir(), "early.json")
	content := append([]byte(`{"results":[],"pad":"`), bytes.Repeat([]byte("a"), maxReportSize)...)
	content = append(content, []byte(`"}`)...)
	require.NoError(t, os.WriteFile(early, content, 0o600))
	assert.Equal(t, UnreadableReport, ReportKindOf(early))

	report, err := loadReport(paddedReport(t, maxReportSize))
	require.NoError(t, err)
	assert.Empty(t, report.Results)
}

func TestCompareReportsKeepsMixedKindsAndRejectsDirectory(t *testing.T) {
	posture := writeRawReport(t, minimalPostureReport)
	vulnerability := writeJSONReport(t, imageDocument("app:1"))

	_, _, _, err := CompareReports(posture, vulnerability, Options{})
	require.ErrorIs(t, err, ErrMixedReportKinds)

	kind, _, _, err := CompareReports(posture, t.TempDir(), Options{})
	require.ErrorIs(t, err, errReportNotRegular)
	assert.Equal(t, PostureReport, kind)

	kind, _, _, err = CompareReports(vulnerability, t.TempDir(), Options{})
	require.ErrorIs(t, err, errReportNotRegular)
	assert.Equal(t, VulnerabilityReport, kind)
	assert.Contains(t, err.Error(), "loading head report")

	kind, _, _, err = CompareReports(t.TempDir(), vulnerability, Options{})
	require.ErrorIs(t, err, errReportNotRegular)
	assert.Equal(t, VulnerabilityReport, kind)
	assert.Contains(t, err.Error(), "loading base report")
}

func TestCompareReportsVulnerabilityWithUnreadableFile(t *testing.T) {
	vulnerability := writeJSONReport(t, imageDocument("app:1"))
	missing := filepath.Join(t.TempDir(), "missing.json")
	oversized := paddedReport(t, maxReportSize+1)

	t.Run("missing head file", func(t *testing.T) {
		kind, _, _, err := CompareReports(vulnerability, missing, Options{})
		require.Error(t, err)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading head report")
		assert.Contains(t, err.Error(), "no such file or directory")
	})

	t.Run("missing base file", func(t *testing.T) {
		kind, _, _, err := CompareReports(missing, vulnerability, Options{})
		require.Error(t, err)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading base report")
		assert.Contains(t, err.Error(), "no such file or directory")
	})

	t.Run("oversized head file", func(t *testing.T) {
		kind, _, _, err := CompareReports(vulnerability, oversized, Options{})
		require.ErrorIs(t, err, errReportTooLarge)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading head report")
	})

	t.Run("oversized base file", func(t *testing.T) {
		kind, _, _, err := CompareReports(oversized, vulnerability, Options{})
		require.ErrorIs(t, err, errReportTooLarge)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading base report")
	})

	t.Run("truncated JSON head file", func(t *testing.T) {
		truncated := writeRawReport(t, `{"results":[]`)
		kind, _, _, err := CompareReports(vulnerability, truncated, Options{})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrMixedReportKinds)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading head report")
	})

	t.Run("truncated JSON base file", func(t *testing.T) {
		truncated := writeRawReport(t, `{"results":[]`)
		kind, _, _, err := CompareReports(truncated, vulnerability, Options{})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrMixedReportKinds)
		assert.Equal(t, VulnerabilityReport, kind)
		assert.Contains(t, err.Error(), "loading base report")
	})
}

// resultsOnlyMetadataReport writes a valid posture report without raw
// resources whose extra metadata pushes the file size to at least targetSize
// bytes, modeling a report pushed across the 64 MiB boundary by identity or
// inventory metadata even when --omit-raw-resources is enabled.
func resultsOnlyMetadataReport(t *testing.T, controlStatus string, targetSize int) string {
	t.Helper()
	prefix := `{"results":[{"resourceID":"path=1/api=/v1/default/Pod/web","controls":[{"controlID":"C-0057","name":"Privileged container","status":{"status":"` + controlStatus + `"},"rules":[{"name":"privileged-container","status":"` + controlStatus + `"}]}]}],"summaryDetails":{"controls":{"C-0057":{"scoreFactor":7,"severity":"High"}}},"metadata":{"extraInventory":"`
	suffix := `"}}`
	padLen := targetSize - len(prefix) - len(suffix)
	if padLen < 0 {
		padLen = 0
	}
	content := make([]byte, 0, len(prefix)+padLen+len(suffix))
	content = append(content, prefix...)
	content = append(content, bytes.Repeat([]byte("x"), padLen)...)
	content = append(content, suffix...)
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

func TestMaxReportSizeOption(t *testing.T) {
	underLimit := resultsOnlyMetadataReport(t, "passed", MaxReportSize-1024)
	overLimit := resultsOnlyMetadataReport(t, "failed", MaxReportSize+1024)

	t.Run("default 64 MiB limit accepts report just below and rejects report just above", func(t *testing.T) {
		cs, err := ComputeWithOptions(underLimit, underLimit, Options{})
		require.NoError(t, err)
		assert.Empty(t, cs.New)

		_, err = ComputeWithOptions(underLimit, overLimit, Options{})
		require.ErrorIs(t, err, ErrReportTooLarge)
		assert.Contains(t, err.Error(), "loading head report")

		_, _, _, err = CompareReports(underLimit, overLimit, Options{})
		require.ErrorIs(t, err, ErrReportTooLarge)
	})

	t.Run("raised bounded limit compares reports above 64 MiB and still enforces new ceiling", func(t *testing.T) {
		raised := int64(MaxReportSize + 4096)
		kind, cs, _, err := CompareReports(underLimit, overLimit, Options{MaxReportSize: raised})
		require.NoError(t, err)
		assert.Equal(t, PostureReport, kind)
		require.Len(t, cs.New, 1)
		assert.Equal(t, "C-0057", cs.New[0].ControlID)

		// Raising the limit keeps reads bounded: a report above the raised limit still fails.
		aboveRaised := resultsOnlyMetadataReport(t, "failed", int(raised)+1)
		_, _, _, err = CompareReports(underLimit, aboveRaised, Options{MaxReportSize: raised})
		require.ErrorIs(t, err, ErrReportTooLarge)
	})

	t.Run("in-memory ComputeFromJSON and ReportKindOfWithLimit honor MaxReportSize", func(t *testing.T) {
		small := []byte(minimalPostureReport)
		_, err := ComputeFromJSON(small, small, Options{MaxReportSize: int64(len(small) - 1)})
		require.ErrorIs(t, err, ErrReportTooLarge)

		cs, err := ComputeFromJSON(small, small, Options{MaxReportSize: int64(len(small))})
		require.NoError(t, err)
		assert.Empty(t, cs.New)

		assert.Equal(t, UnreadableReport, ReportKindOfWithLimit(overLimit, MaxReportSize))
		assert.Equal(t, PostureReport, ReportKindOfWithLimit(overLimit, int64(MaxReportSize+4096)))
	})

	t.Run("negative MaxReportSize is rejected", func(t *testing.T) {
		_, err := ComputeWithOptions(underLimit, underLimit, Options{MaxReportSize: -1})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be a positive number of bytes")
	})
}
