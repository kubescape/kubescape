package imageprinter

import (
	"bytes"
	"io"
	"os"
	"testing"

	v5 "github.com/anchore/grype/grype/db/v5"
	"github.com/stretchr/testify/assert"
)

func TestPrintImageScanningTable(t *testing.T) {
	test := []struct {
		name    string
		summary ImageScanSummary
		want    string
	}{
		{
			name: "check CVEs are sorted by severity",
			summary: ImageScanSummary{
				CVEs: []CVE{
					{
						ID:         "CVE-2020-0001",
						Severity:   "Low",
						Package:    "package1",
						Version:    "1.0.0",
						FixedState: string(v5.NotFixedState),
						Image:      "nginx:latest",
					},
					{
						ID:         "CVE-2020-0002",
						Severity:   "High",
						Package:    "package2",
						Version:    "1.0.0",
						FixedState: string(v5.NotFixedState),
						Image:      "alpine:3.18",
					},
					{
						ID:         "CVE-2020-0003",
						Severity:   "Medium",
						Package:    "package3",
						Version:    "1.0.0",
						FixedState: string(v5.NotFixedState),
						Image:      "ubuntu:22.04",
					},
				},
			},
			want: "╭──────────┬───────────────┬─────┬──────┬───────────┬─────────┬──────────┬──────────────╮\n│ Severity │ Vulnerability │ KEV │ EPSS │ Component │ Version │ Fixed in │ Image        │\n├──────────┼───────────────┼─────┼──────┼───────────┼─────────┼──────────┼──────────────┤\n│   High   │ CVE-2020-0002 │     │  N/A │ package2  │ 1.0.0   │          │ alpine:3.18  │\n│  Medium  │ CVE-2020-0003 │     │  N/A │ package3  │ 1.0.0   │          │ ubuntu:22.04 │\n│    Low   │ CVE-2020-0001 │     │  N/A │ package1  │ 1.0.0   │          │ nginx:latest │\n╰──────────┴───────────────┴─────┴──────┴───────────┴─────────┴──────────┴──────────────╯\n",
		},
		{
			name: "check fixed CVEs show versions",
			summary: ImageScanSummary{
				CVEs: []CVE{
					{
						ID:         "CVE-2020-0001",
						Severity:   "Low",
						Package:    "package1",
						Version:    "1.0.0",
						FixedState: string(v5.NotFixedState),
						Image:      "test:latest",
					},
					{
						ID:          "CVE-2020-0002",
						Severity:    "High",
						Package:     "package2",
						Version:     "1.0.0",
						FixVersions: []string{"v1", "v2"},
						FixedState:  string(v5.FixedState),
						Image:       "golang:1.24",
					},
				},
			},
			want: "╭──────────┬───────────────┬─────┬──────┬───────────┬─────────┬──────────┬─────────────╮\n│ Severity │ Vulnerability │ KEV │ EPSS │ Component │ Version │ Fixed in │ Image       │\n├──────────┼───────────────┼─────┼──────┼───────────┼─────────┼──────────┼─────────────┤\n│   High   │ CVE-2020-0002 │     │  N/A │ package2  │ 1.0.0   │ v1,v2    │ golang:1.24 │\n│    Low   │ CVE-2020-0001 │     │  N/A │ package1  │ 1.0.0   │          │ test:latest │\n╰──────────┴───────────────┴─────┴──────┴───────────┴─────────┴──────────┴─────────────╯\n",
		},
	}

	for _, tt := range test {
		t.Run(tt.name, func(t *testing.T) {
			// Create a temporary file to capture output
			f, err := os.CreateTemp("", "print-next-steps")
			if err != nil {
				panic(err)
			}
			defer f.Close()

			// Redirect stderr to the temporary file
			oldStderr := os.Stderr
			defer func() {
				os.Stderr = oldStderr
			}()
			os.Stderr = f

			tw := NewTableWriter()
			tw.PrintImageScanningTable(f, tt.summary)

			// Read the contents of the temporary file
			f.Seek(0, 0)
			got, err := io.ReadAll(f)
			if err != nil {
				panic(err)
			}

			assert.Equal(t, tt.want, string(got))
		})

	}
}

func TestNewTableWriter(t *testing.T) {
	tw := NewTableWriter()
	assert.NotNil(t, tw)
	assert.Empty(t, tw)
}

func TestTableWriter_NilSafety(t *testing.T) {
	var buf bytes.Buffer
	nonEmptySummary := ImageScanSummary{
		CVEs: []CVE{
			{
				ID:         "CVE-2020-0001",
				Severity:   "High",
				Package:    "pkg",
				Version:    "1.0.0",
				FixedState: string(v5.NotFixedState),
				Image:      "nginx:latest",
			},
		},
	}

	var nilTW *TableWriter
	assert.NotPanics(t, func() {
		nilTW.PrintImageScanningTable(&buf, nonEmptySummary)
		assert.Empty(t, buf.String())
	})

	tw := NewTableWriter()
	assert.NotPanics(t, func() {
		tw.PrintImageScanningTable(nil, nonEmptySummary)
	})
}
