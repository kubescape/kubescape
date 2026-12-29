package scan

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

type fakeSymlinkInfo struct{ name string }

func (f fakeSymlinkInfo) Name() string       { return f.name }
func (f fakeSymlinkInfo) Size() int64        { return 0 }
func (f fakeSymlinkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (f fakeSymlinkInfo) ModTime() time.Time { return time.Time{} }
func (f fakeSymlinkInfo) IsDir() bool        { return false }
func (f fakeSymlinkInfo) Sys() any           { return nil }

func stubSymlinks(t *testing.T, links map[string]string) {
	t.Helper()
	origLstat, origReadlink := lstatPath, readlinkPath
	lstatPath = func(path string) (os.FileInfo, error) {
		if _, ok := links[path]; ok {
			return fakeSymlinkInfo{name: filepath.Base(path)}, nil
		}
		return nil, os.ErrNotExist
	}
	readlinkPath = func(path string) (string, error) {
		if target, ok := links[path]; ok {
			return target, nil
		}
		return "", os.ErrNotExist
	}
	t.Cleanup(func() {
		lstatPath = origLstat
		readlinkPath = origReadlink
	})
}

func stubDriveWorkingDir(t *testing.T, dirs map[string]string) {
	t.Helper()
	orig := driveWorkingDir
	driveWorkingDir = func(volume string) (string, error) {
		if dir, ok := dirs[volume]; ok {
			return dir, nil
		}
		return orig(volume)
	}
	t.Cleanup(func() { driveWorkingDir = orig })
}

func otherDriveVolume(dir string) string {
	if strings.EqualFold(filepath.VolumeName(dir), "Z:") {
		return "Y:"
	}
	return "Z:"
}

func TestResolvePath_WindowsDifferentDriveRelativePaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("drive-relative paths exist only on Windows")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	otherDrive := otherDriveVolume(dir)

	t.Run("defaults different drive without active cwd to its drive root", func(t *testing.T) {
		liveDir, err := driveWorkingDir(otherDrive)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(strings.ToUpper(liveDir), strings.ToUpper(otherDrive+`\`)),
			"expected real driveWorkingDir(%q) to stay on %s, got %q", otherDrive, otherDrive, liveDir)

		stubDriveWorkingDir(t, map[string]string{
			otherDrive: otherDrive + `\`,
		})
		want := otherDrive + `\` + windowsFleetReportName
		for _, input := range []string{
			otherDrive + windowsFleetReportName,
			otherDrive + `sub\..\` + windowsFleetReportName,
		} {
			got, err := resolvePath(input)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			assert.NotEqual(t, filepath.Join(dir, windowsFleetReportName), got)
		}
	})

	t.Run("uses that drives working directory rather than the process cwd", func(t *testing.T) {
		stubDriveWorkingDir(t, map[string]string{
			"E:": `E:\team\reports`,
		})
		got, err := resolvePath("E:" + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `E:\team\reports\`+windowsFleetReportName, got)

		gotParent, err := resolvePath(`E:..\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `E:\team\`+windowsFleetReportName, gotParent)
	})
}

func TestResolvePath_WindowsRootedSymlinkTargets(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows rooted symlink volume semantics exist only on Windows")
	}
	dir := t.TempDir()
	t.Chdir(dir)

	t.Run("rooted target starts at the links own drive root", func(t *testing.T) {
		stubSymlinks(t, map[string]string{
			`D:\links\myLink`: `\real\sub`,
		})

		got, err := resolvePath(`D:\links\myLink\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `D:\real\sub\`+windowsFleetReportName, got)

		gotNested, err := resolvePath(`D:\links\myLink\nested\..\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `D:\real\sub\`+windowsFleetReportName, gotNested)

		// Win32 normalizes "." and ".." lexically before opening ordinary paths,
		// so myLink\.. collapses to the link's parent (matching os.OpenRoot).
		for _, dotDotPath := range []string{
			`D:\links\myLink\..\` + windowsFleetReportName,
			`D:\links\myLink\.\..\` + windowsFleetReportName,
			`D:\links\myLink\sub\..\..\` + windowsFleetReportName,
		} {
			gotParent, err := resolvePath(dotDotPath)
			require.NoError(t, err)
			assert.Equal(t, `D:\links\`+windowsFleetReportName, gotParent, dotDotPath)
		}
	})

	t.Run("rooted target on a UNC link resolves on that share", func(t *testing.T) {
		stubSymlinks(t, map[string]string{
			`\\server\share\links\myLink`: `\real\sub`,
		})

		got, err := resolvePath(`\\server\share\links\myLink\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `\\server\share\real\sub\`+windowsFleetReportName, got)
	})

	t.Run("cross-drive symlink chain ending in rooted target", func(t *testing.T) {
		stubSymlinks(t, map[string]string{
			`C:\entry\hop`:    `D:\links\myLink`,
			`D:\links\myLink`: `\real\sub`,
		})

		got, err := resolvePath(`C:\entry\hop\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `D:\real\sub\`+windowsFleetReportName, got)

		gotParent, err := resolvePath(`C:\entry\hop\..\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, `C:\entry\`+windowsFleetReportName, gotParent)
	})

	t.Run("real rooted symlink when host permits symlink creation", func(t *testing.T) {
		vol := filepath.VolumeName(dir)
		if len(vol) != 2 || vol[1] != ':' {
			t.Skip("rooted drive-volume symlink test requires a drive-letter temp directory")
		}
		link := filepath.Join(dir, "realRootedLink")
		targetTail := filepath.Join(strings.TrimPrefix(dir, vol), "target", "sub")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "target", "sub"), 0o750))
		rootedTarget := `\` + strings.TrimPrefix(targetTail, `\`)
		if err := os.Symlink(rootedTarget, link); err != nil {
			t.Skipf("symlink creation not permitted in this environment: %v", err)
		}

		gotThrough, err := resolvePath(link + `\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "target", "sub", windowsFleetReportName), gotThrough)

		got, err := resolvePath(link + `\..\` + windowsFleetReportName)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, windowsFleetReportName), got)
	})
}

func TestFleetScan_RejectsWindowsDifferentDriveAndRootedSymlinkFleetReport(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows drive-relative and rooted symlink paths exist only on Windows")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	otherDrive := otherDriveVolume(dir)

	t.Run("different drive relative does not collide with cwd output", func(t *testing.T) {
		stubDriveWorkingDir(t, map[string]string{
			otherDrive: otherDrive + `\`,
		})
		err := validateFleetReportPath(
			otherDrive+windowsFleetReportName,
			map[string]string{"prod": filepath.Join(dir, windowsFleetReportName)},
			[]string{"json"},
			false,
		)
		require.NoError(t, err)
	})

	t.Run("rejects different drive relative colliding with output on that drive", func(t *testing.T) {
		stubDriveWorkingDir(t, map[string]string{
			otherDrive: otherDrive + `\`,
		})
		ks := &fleetFileWritingKubescape{}
		scanInfo := cautils.ScanInfo{
			KubeContexts: []string{"prod", "dev"},
			Output:       otherDrive + `\report.json`,
			FleetReport:  otherDrive + windowsFleetReportName,
			ScanType:     cautils.ScanTypeCluster,
		}
		err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
		require.ErrorContains(t, err, "resolves to the per-context report")
		assert.Empty(t, ks.callsOutputs)
	})

	t.Run("rejects different drive relative with active drive cwd before scanning", func(t *testing.T) {
		stubDriveWorkingDir(t, map[string]string{
			"E:": `E:\team\reports`,
		})
		ks := &fleetFileWritingKubescape{}
		scanInfo := cautils.ScanInfo{
			KubeContexts: []string{"prod", "dev"},
			Output:       `E:\team\reports\report.json`,
			FleetReport:  "E:" + windowsFleetReportName,
			ScanType:     cautils.ScanTypeCluster,
		}
		err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
		require.ErrorContains(t, err, "resolves to the per-context report")
		assert.Empty(t, ks.callsOutputs)
	})

	t.Run("rejects single-component rooted symlink dot-dot colliding with link parent", func(t *testing.T) {
		stubSymlinks(t, map[string]string{
			`C:\work\link`: `\real`,
		})
		viaLink := `C:\work\link\..\` + windowsFleetReportName

		// Matches os.OpenRoot: C:\work\link\.. resolves to C:\work, not C:\.
		err := validateFleetReportPath(viaLink, map[string]string{"prod": `C:\` + windowsFleetReportName}, []string{"json"}, false)
		require.NoError(t, err)

		ks := &fleetFileWritingKubescape{}
		scanInfo := cautils.ScanInfo{
			KubeContexts: []string{"prod", "dev"},
			Output:       `C:\work\report.json`,
			FleetReport:  viaLink,
			ScanType:     cautils.ScanTypeCluster,
		}
		err = fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
		require.ErrorContains(t, err, "resolves to the per-context report")
		assert.Empty(t, ks.callsOutputs)
	})

	t.Run("rejects rooted symlink without dot-dot before scanning", func(t *testing.T) {
		stubSymlinks(t, map[string]string{
			`D:\links\myLink`: `\real\sub`,
		})
		ks := &fleetFileWritingKubescape{}
		scanInfo := cautils.ScanInfo{
			KubeContexts: []string{"prod", "dev"},
			Output:       `D:\real\sub\report.json`,
			FleetReport:  `D:\links\myLink\` + windowsFleetReportName,
			ScanType:     cautils.ScanTypeCluster,
		}
		err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
		require.ErrorContains(t, err, "resolves to the per-context report")
		assert.Empty(t, ks.callsOutputs)
	})

	assertDotDotLinkPreservesProdReport := func(t *testing.T, workDir, realDir, link string) {
		t.Helper()
		prodReport := filepath.Join(workDir, windowsFleetReportName)
		sentinel := []byte(`{"context":"prod"}`)
		require.NoError(t, os.WriteFile(prodReport, sentinel, 0o600))

		viaLink := link + `\..\` + windowsFleetReportName
		viaInfo, err := os.Stat(viaLink)
		require.NoError(t, err)
		prodInfo, err := os.Stat(prodReport)
		require.NoError(t, err)
		assert.True(t, os.SameFile(viaInfo, prodInfo))

		ks := &fleetFileWritingKubescape{}
		scanInfo := cautils.ScanInfo{
			KubeContexts: []string{"prod"},
			Output:       filepath.Join(workDir, "report.json"),
			FleetReport:  viaLink,
			ScanType:     cautils.ScanTypeCluster,
		}
		err = fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
		require.ErrorContains(t, err, "resolves to the per-context report")
		assert.Empty(t, ks.callsOutputs)

		gotProd, err := os.ReadFile(prodReport)
		require.NoError(t, err)
		assert.Equal(t, string(sentinel), string(gotProd))

		// Verify cautils.WriteFileAtomically actually writes into the link's parent
		// directory rather than the link target's parent.
		probeViaLink := link + `\..\probe.json`
		probeData := []byte(`{"writer":"openroot"}`)
		require.NoError(t, cautils.WriteFileAtomically(probeViaLink, probeData, 0o600))
		gotProbe, err := os.ReadFile(filepath.Join(workDir, "probe.json"))
		require.NoError(t, err)
		assert.Equal(t, string(probeData), string(gotProbe))
		assert.NoFileExists(t, filepath.Join(filepath.Dir(realDir), "probe.json"))
	}

	t.Run("end-to-end junction dot-dot preserves existing per-context report", func(t *testing.T) {
		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		realDir := filepath.Join(root, "target", "sub")
		require.NoError(t, os.MkdirAll(workDir, 0o750))
		require.NoError(t, os.MkdirAll(realDir, 0o750))
		link := filepath.Join(workDir, "link")
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, realDir).CombinedOutput()
		require.NoError(t, err, "mklink /J failed: %s", out)

		assertDotDotLinkPreservesProdReport(t, workDir, realDir, link)
	})

	t.Run("end-to-end real rooted symlink dot-dot preserves existing per-context report", func(t *testing.T) {
		root := t.TempDir()
		vol := filepath.VolumeName(root)
		if len(vol) != 2 || vol[1] != ':' {
			t.Skip("rooted drive-volume symlink test requires a drive-letter temp directory")
		}
		workDir := filepath.Join(root, "work")
		realDir := filepath.Join(root, "real")
		require.NoError(t, os.MkdirAll(workDir, 0o750))
		require.NoError(t, os.MkdirAll(realDir, 0o750))
		link := filepath.Join(workDir, "link")
		rootedTarget := `\` + strings.TrimPrefix(strings.TrimPrefix(realDir, vol), `\`)
		if err := os.Symlink(rootedTarget, link); err != nil {
			t.Skipf("symlink creation not permitted in this environment: %v", err)
		}

		assertDotDotLinkPreservesProdReport(t, workDir, realDir, link)
	})

	t.Run("end-to-end junction dot-dot replaces final symlink without overwriting per-context report", func(t *testing.T) {
		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		realDir := filepath.Join(root, "target", "sub")
		require.NoError(t, os.MkdirAll(workDir, 0o750))
		require.NoError(t, os.MkdirAll(realDir, 0o750))
		link := filepath.Join(workDir, "link")
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, realDir).CombinedOutput()
		require.NoError(t, err, "mklink /J failed: %s", out)

		prodReport := filepath.Join(workDir, windowsFleetReportName)
		sentinel := []byte(`{"context":"prod"}`)
		require.NoError(t, os.WriteFile(prodReport, sentinel, 0o600))
		fleetPath := filepath.Join(workDir, "fleet.json")
		if err := os.Symlink(prodReport, fleetPath); err != nil {
			t.Skipf("symlink creation not permitted in this environment: %v", err)
		}
		viaLink := link + `\..\fleet.json`

		err = validateFleetReportPath(
			viaLink,
			map[string]string{"prod": prodReport},
			[]string{"json"},
			false,
		)
		require.NoError(t, err, "the writer replaces work\\fleet.json rather than following it")

		fleetData := []byte(`{"fleet":true}`)
		require.NoError(t, cautils.WriteFileAtomically(viaLink, fleetData, 0o600))

		gotProd, err := os.ReadFile(prodReport)
		require.NoError(t, err)
		assert.Equal(t, string(sentinel), string(gotProd), "the per-context report must remain intact")
		gotFleet, err := os.ReadFile(fleetPath)
		require.NoError(t, err)
		assert.Equal(t, string(fleetData), string(gotFleet))
		info, err := os.Lstat(fleetPath)
		require.NoError(t, err)
		assert.Zero(t, info.Mode()&os.ModeSymlink, "the fleet report replaces the symlink entry")
		assert.NoFileExists(t, filepath.Join(filepath.Dir(realDir), "fleet.json"))
	})
}

func TestValidateFleetReportPath_RejectsWindowsExtendedPathParentAlias(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("extended-length paths exist only on Windows")
	}
	dir := t.TempDir()
	extended := `\\?\` + filepath.Join(dir, windowsFleetReportName)

	err := validateFleetReportPath(
		extended,
		map[string]string{"prod": filepath.Join(dir, windowsFleetReportName)},
		[]string{"json"},
		false,
	)

	require.ErrorContains(t, err, `per-context report for "prod"`)
}

func TestValidateFleetReportPath_RejectsWindowsShortNameParentAlias(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("8.3 short paths exist only on Windows")
	}
	dir := t.TempDir()
	out, err := exec.Command("cmd", "/c", `for %I in ("`+dir+`") do @echo %~sI`).Output() //nolint:gosec // G204: test-only; dir is created by t.TempDir(), not external input.
	if err != nil {
		t.Skipf("cannot query 8.3 short path: %v", err)
	}
	short := strings.TrimSpace(string(out))
	if short == "" || strings.EqualFold(filepath.Clean(short), filepath.Clean(dir)) {
		t.Skip("8.3 short names are unavailable on this volume")
	}

	err = validateFleetReportPath(
		filepath.Join(short, windowsFleetReportName),
		map[string]string{"prod": filepath.Join(dir, windowsFleetReportName)},
		[]string{"json"},
		false,
	)

	require.ErrorContains(t, err, `per-context report for "prod"`)
}

func TestResolvePath_DotDotAfterRegularFile(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "notadir")
	target := filepath.Join(dir, windowsFleetReportName)
	require.NoError(t, os.WriteFile(notADir, []byte("file"), 0o600))
	require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))

	viaFile := notADir + string(filepath.Separator) + ".." + string(filepath.Separator) + windowsFleetReportName
	if runtime.GOOS == "windows" {
		// Windows removes "notadir\.." lexically before opening, so validation
		// must match cautils.WriteFileAtomically / os.OpenRoot.
		got, err := resolvePath(viaFile)
		require.NoError(t, err)
		assert.Equal(t, target, got)

		err = validateFleetReportPath(viaFile, map[string]string{"prod": target}, []string{"json"}, false)
		require.ErrorContains(t, err, "resolves to the per-context report")

		require.NoError(t, cautils.WriteFileAtomically(viaFile, []byte(`{"via":"notadir"}`), 0o600))
		written, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, `{"via":"notadir"}`, string(written))
		return
	}

	_, err := resolvePath(viaFile)
	require.ErrorContains(t, err, "not a directory")
}
