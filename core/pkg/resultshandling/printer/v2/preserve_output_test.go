package printer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type outputPrinter interface {
	SetWriter(context.Context, string) error
	ActionPrint(context.Context, *cautils.OPASessionObj, []cautils.ImageScanData) error
	CloseWriter() error
}

func TestPrintersPreserveExistingOutputWhenNoData(t *testing.T) {
	const existing = "existing-report-content\n"

	tests := []struct {
		name      string
		ext       string
		outputExt string
		newP      func() outputPrinter
		session   *cautils.OPASessionObj
		images    []cautils.ImageScanData
		wantError bool
	}{
		{
			name:      "csv nil session",
			ext:       ".csv",
			newP:      func() outputPrinter { return NewCsvPrinter(false) },
			wantError: true,
		},
		{
			name:      "csv nil report",
			ext:       ".csv",
			newP:      func() outputPrinter { return NewCsvPrinter(false) },
			session:   &cautils.OPASessionObj{},
			wantError: true,
		},
		{
			name:      "prometheus nil session",
			ext:       ".prom",
			newP:      func() outputPrinter { return NewPrometheusPrinter(false) },
			wantError: true,
		},
		{
			name:      "prometheus empty session",
			ext:       ".prom",
			newP:      func() outputPrinter { return NewPrometheusPrinter(false) },
			session:   &cautils.OPASessionObj{},
			wantError: true,
		},
		{
			name:      "exceptions nil session",
			ext:       ".json",
			outputExt: ".json.exceptions.json",
			newP:      func() outputPrinter { return NewExceptionsPrinter() },
			wantError: true,
		},
		{
			name:      "exceptions image scan rejected",
			ext:       ".json",
			outputExt: ".json.exceptions.json",
			newP:      func() outputPrinter { return NewExceptionsPrinter() },
			session:   &cautils.OPASessionObj{},
			images:    []cautils.ImageScanData{{Image: "nginx:latest"}},
			wantError: true,
		},
		{
			name:      "markdown nil session",
			ext:       ".md",
			newP:      func() outputPrinter { return NewMarkdownPrinter() },
			wantError: true,
		},
		{
			name:      "markdown nil report",
			ext:       ".md",
			newP:      func() outputPrinter { return NewMarkdownPrinter() },
			session:   &cautils.OPASessionObj{},
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "report"+tc.ext)
			outExt := tc.outputExt
			if outExt == "" {
				outExt = tc.ext
			}
			actualPath := filepath.Join(dir, "report"+outExt)
			require.NoError(t, os.WriteFile(actualPath, []byte(existing), 0o600))

			p := tc.newP()
			require.NoError(t, p.SetWriter(context.Background(), path))
			err := p.ActionPrint(context.Background(), tc.session, tc.images)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if pp, ok := p.(*PrometheusPrinter); ok {
				pp.Score(75)
			}
			require.NoError(t, p.CloseWriter())

			got, readErr := os.ReadFile(actualPath)
			require.NoError(t, readErr)
			assert.Equal(t, existing, string(got), "existing output file must not be truncated when no report is written")
		})
	}
}

func TestCsvPrinterNilWriterReturnsSpecificError(t *testing.T) {
	p := NewCsvPrinter(false)
	err := p.ActionPrint(context.Background(), &cautils.OPASessionObj{}, nil)
	assert.EqualError(t, err, "failed to write CSV results: output writer is nil")
}
