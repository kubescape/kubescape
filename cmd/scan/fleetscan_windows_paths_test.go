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

// windowsSpellings returns the per-context report path in dir as an absolute
// path, rooted on the current drive (\dir\report.prod.json) and relative to
// the current drive's current directory (C:report.prod.json). dir is the
// working directory, so all three name the same file.
func windowsSpellings(t *testing.T) (dir string, spellings map[string]string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("rooted and drive-relative paths are Windows path forms")
	}
	dir = t.TempDir()
	t.Chdir(dir)
	abs := filepath.Join(dir, "report.prod.json")
	volume := filepath.VolumeName(abs)
	return dir, map[string]string{
		"absolute":       abs,
		"rooted":         strings.TrimPrefix(abs, volume),
		"drive-relative": volume + "report.prod.json",
	}
}

func TestResolvePath_WindowsRootedAndDriveRelativePaths(t *testing.T) {
	_, spellings := windowsSpellings(t)
	want, err := resolvePath("report.prod.json")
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
	for _, name := range []string{"rooted"} {
		t.Run(name, func(t *testing.T) {
			_, spellings := windowsSpellings(t)
			ks := &fleetFileWritingKubescape{}
			scanInfo := cautils.ScanInfo{
				KubeContexts: []string{"prod", "dev"},
				Output:       "report.json",
				FleetReport:  spellings[name],
				ScanType:     cautils.ScanTypeCluster,
			}

			err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

			require.ErrorContains(t, err, "resolves to the per-context report")
			assert.Empty(t, ks.callsOutputs, "a collision is a configuration error and must be reported before any cluster is touched")
		})
	}
}

func TestFleetScan_WindowsRootedFleetReportWithFailedContextWritesNothing(t *testing.T) {
	for _, name := range []string{"rooted"} {
		t.Run(name, func(t *testing.T) {
			dir, spellings := windowsSpellings(t)
			ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
				"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
			}}
			scanInfo := cautils.ScanInfo{
				KubeContexts: []string{"prod"},
				Output:       "report.json",
				FleetReport:  spellings[name],
				ScanType:     cautils.ScanTypeCluster,
			}

			err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

			require.ErrorContains(t, err, "resolves to the per-context report")
			assert.NoFileExists(t, filepath.Join(dir, "report.prod.json"), "fleet JSON must not be written at the per-context path")
		})
	}
}
