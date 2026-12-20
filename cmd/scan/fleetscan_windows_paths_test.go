package scan

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const windowsFleetReportName = "report.prod.json"

// windowsSpellings returns spellings of the same report in the working
// directory. Only drive-letter volumes have rooted and drive-relative cases.
func windowsSpellings(t *testing.T) (dir string, spellings map[string]string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("rooted and drive-relative paths are Windows path forms")
	}
	dir = t.TempDir()
	t.Chdir(dir)
	abs := filepath.Join(dir, windowsFleetReportName)
	return dir, windowsReportSpellings(abs, filepath.VolumeName(abs))
}

func windowsReportSpellings(abs, volume string) map[string]string {
	spellings := map[string]string{
		"absolute": abs,
		"relative": windowsFleetReportName,
	}
	if len(volume) == 2 && volume[1] == ':' &&
		('A' <= volume[0] && volume[0] <= 'Z' || 'a' <= volume[0] && volume[0] <= 'z') {
		spellings["rooted"] = strings.TrimPrefix(abs, volume)
		spellings["drive-relative"] = volume + windowsFleetReportName
	}
	return spellings
}

func TestWindowsReportSpellings(t *testing.T) {
	t.Run("drive-letter", func(t *testing.T) {
		assert.Equal(t, map[string]string{
			"absolute":       `c:\work\report.prod.json`,
			"relative":       windowsFleetReportName,
			"rooted":         `\work\report.prod.json`,
			"drive-relative": `c:report.prod.json`,
		}, windowsReportSpellings(`c:\work\report.prod.json`, "c:"))
	})
	t.Run("UNC", func(t *testing.T) {
		assert.Equal(t, map[string]string{
			"absolute": `\\server\share\work\report.prod.json`,
			"relative": windowsFleetReportName,
		}, windowsReportSpellings(`\\server\share\work\report.prod.json`, `\\server\share`))
	})
}

func requireWindowsReportSpelling(t *testing.T, spellings map[string]string, name string) string {
	t.Helper()
	path, ok := spellings[name]
	if !ok {
		t.Skipf("%s path requires a drive-letter working directory", name)
	}
	return path
}

func TestResolvePath_WindowsRootedAndDriveRelativePaths(t *testing.T) {
	_, spellings := windowsSpellings(t)
	want, err := resolvePath(windowsFleetReportName)
	require.NoError(t, err)
	for name, path := range spellings {
		t.Run(name, func(t *testing.T) {
			got, err := resolvePath(path)
			require.NoError(t, err)
			assert.Equal(t, want, got, "%s names the file the working directory's report.prod.json names", path)
		})
	}
}

func TestFleetScan_RejectsWindowsRootedFleetReportBeforeScanning(t *testing.T) {
	for _, name := range []string{"rooted", "drive-relative"} {
		t.Run(name, func(t *testing.T) {
			_, spellings := windowsSpellings(t)
			ks := &fleetFileWritingKubescape{}
			scanInfo := cautils.ScanInfo{
				KubeContexts: []string{"prod", "dev"},
				Output:       "report.json",
				FleetReport:  requireWindowsReportSpelling(t, spellings, name),
				ScanType:     cautils.ScanTypeCluster,
			}

			err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

			require.ErrorContains(t, err, "resolves to the per-context report")
			assert.Empty(t, ks.callsOutputs, "a collision is a configuration error and must be reported before any cluster is touched")
		})
	}
}

func TestFleetScan_WindowsRootedFleetReportWithFailedContextWritesNothing(t *testing.T) {
	for _, name := range []string{"rooted", "drive-relative"} {
		t.Run(name, func(t *testing.T) {
			dir, spellings := windowsSpellings(t)
			ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
				"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
			}}
			scanInfo := cautils.ScanInfo{
				KubeContexts: []string{"prod"},
				Output:       "report.json",
				FleetReport:  requireWindowsReportSpelling(t, spellings, name),
				ScanType:     cautils.ScanTypeCluster,
			}

			err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

			require.ErrorContains(t, err, "resolves to the per-context report")
			assert.NoFileExists(t, filepath.Join(dir, windowsFleetReportName), "fleet JSON must not be written at the per-context path")
		})
	}
}
