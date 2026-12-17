package prettyprinter

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
)

func TestNewImagePrinter(t *testing.T) {
	// Test case 1: Valid writer and verbose mode
	verbose := true
	printer := NewImagePrinter(os.Stdout, verbose)
	assert.NotNil(t, printer)
	assert.Equal(t, os.Stdout, printer.writer)
	assert.Equal(t, verbose, printer.verboseMode)
	assert.NotNil(t, printer.imageTablePrinter)

	// Test case 2: Valid writer and non-verbose mode
	verbose = false
	printer = NewImagePrinter(os.Stdout, verbose)
	assert.NotNil(t, printer)
	assert.Equal(t, os.Stdout, printer.writer)
	assert.Equal(t, verbose, printer.verboseMode)
	assert.NotNil(t, printer.imageTablePrinter)

	// Test case 3: Nil writer and verbose mode
	var writer *os.File
	verbose = true
	printer = NewImagePrinter(writer, verbose)
	assert.NotNil(t, printer)
	assert.Nil(t, printer.writer)
	assert.Equal(t, verbose, printer.verboseMode)
	assert.NotNil(t, printer.imageTablePrinter)

	// Test case 4: Nil writer and non-verbose mode
	verbose = false
	printer = NewImagePrinter(writer, verbose)
	assert.NotNil(t, printer)
	assert.Nil(t, printer.writer)
	assert.Equal(t, verbose, printer.verboseMode)
	assert.NotNil(t, printer.imageTablePrinter)
}

func TestPrintNextSteps_ImageScan(t *testing.T) {
	tests := []struct {
		name    string
		verbose bool
		want    string
	}{
		{
			name:    "Verbose mode on",
			verbose: true,
			want:    "\nWhat now?\n─────────\n\n* Install Kubescape in your cluster for continuous monitoring and a full vulnerability report: https://kubescape.io/docs/install-operator/\n\n",
		},
		{
			name:    "Verbose mode off",
			verbose: false,
			want:    "\nWhat now?\n─────────\n\n* Run with '--verbose'/'-v' flag for detailed vulnerabilities view\n* Install Kubescape in your cluster for continuous monitoring and a full vulnerability report: https://kubescape.io/docs/install-operator/\n\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a temporary file to capture output
			f, err := os.CreateTemp("", "print-next-steps")
			if err != nil {
				panic(err)
			}
			defer f.Close()

			ip := NewImagePrinter(f, tt.verbose)

			// Redirect stderr to the temporary file
			oldStderr := os.Stderr
			defer func() {
				os.Stderr = oldStderr
			}()
			os.Stderr = f

			// Print the score using the `Score` function
			ip.PrintNextSteps()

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

func TestPrintImageScanningSummary_DBLinePresentWhenBuilt(t *testing.T) {
	builtAt := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	summary := imageprinter.ImageScanSummary{
		CVEs:                  []imageprinter.CVE{},
		PackageScores:         map[string]*imageprinter.PackageScore{},
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{},
		Images:                []string{"img:1"},
		VulnDBBuilt:           &builtAt,
	}

	f, err := os.CreateTemp("", "db-line")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	printImageScanningSummary(f, summary, false)

	f.Seek(0, 0)
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	assert.Contains(t, string(got), "Vulnerability DB built: "+builtAt.UTC().Format("2006-01-02"))
}

func TestPrintImageScanningSummary_NoDBLineWhenNil(t *testing.T) {
	summary := imageprinter.ImageScanSummary{
		CVEs:                  []imageprinter.CVE{},
		PackageScores:         map[string]*imageprinter.PackageScore{},
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{},
		Images:                []string{"img:1"},
	}

	f, err := os.CreateTemp("", "db-line")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	printImageScanningSummary(f, summary, false)

	f.Seek(0, 0)
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	assert.False(t, strings.Contains(string(got), "Vulnerability DB built:"))
}

func TestPrintImageScanningSummary_KEVCount(t *testing.T) {
	tests := []struct {
		name    string
		cves    []imageprinter.CVE
		wantKEV bool
	}{
		{
			name: "counts KEV findings",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Critical"},
				{ID: "CVE-2", Severity: "Medium", KEV: true},
				{ID: "CVE-3", Severity: "Low", KEV: true},
			},
			wantKEV: true,
		},
		{
			name: "omits the line without KEV findings",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Critical"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary := imageprinter.ImageScanSummary{
				CVEs:                  tt.cves,
				PackageScores:         map[string]*imageprinter.PackageScore{},
				MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{},
				Images:                []string{"img:1"},
			}

			f, err := os.CreateTemp(t.TempDir(), "kev-line")
			require.NoError(t, err)
			defer f.Close()

			printImageScanningSummary(f, summary, false)

			_, err = f.Seek(0, 0)
			require.NoError(t, err)
			got, err := io.ReadAll(f)
			require.NoError(t, err)
			if tt.wantKEV {
				assert.Contains(t, string(got), "2 known exploited (CISA KEV)")
			} else {
				assert.NotContains(t, string(got), "CISA KEV")
			}
		})
	}
}

func TestImagePrinter_NilPackageAndSeverityEntriesDoNotPanic(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "pretty-nil-*")
	require.NoError(t, err)
	defer f.Close()

	summary := &imageprinter.ImageScanSummary{
		Images: []string{"nginx:latest"},
		CVEs: []imageprinter.CVE{
			{ID: "CVE-2026-0001", Severity: "Critical", Package: "openssl", Version: "3.0.0", Image: "nginx:latest"},
		},
		PackageScores: map[string]*imageprinter.PackageScore{
			"openssl": {
				Name:    "openssl",
				Version: "3.0.0",
				Score:   10,
				MapSeverityToCVEsNumber: map[string]int{
					"Critical": 1,
				},
			},
			"nil-package": nil,
		},
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{
			"Critical": {NumberOfCVEs: 1},
			"High":     nil,
		},
	}

	require.NotPanics(t, func() {
		sortedPkgs := getSortPackageScores(summary.PackageScores)
		assert.Equal(t, []string{"openssl"}, sortedPkgs)

		sortedSevs := getSortedSeverityKeys(summary.MapsSeverityToSummary)
		assert.Equal(t, []string{"Critical"}, sortedSevs)

		ip := NewImagePrinter(f, false)
		ip.PrintImageScanning(summary)
	})
}
