package lsp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/core"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/require"
)

func TestChangedCloneSARIF(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "pod.yaml")
	pod := podManifest("web", false)
	require.NoError(t, os.WriteFile(path, []byte(pod), 0600))
	scan, err := realScanner(t).Scan(ctx, core.LocalInput{Paths: []string{dir}})
	require.NoError(t, err)
	scan.Session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Repo
	scan.Session.Metadata.ContextMetadata = reporthandlingv2.ContextMetadata{RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{}}
	// Model a clone with no public root and a different working-directory file.
	for id, source := range scan.Session.ResourceSource {
		scan.Session.CloneRoots[id] = dir
		source.Path = ""
		scan.Session.ResourceSource[id] = source
	}
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("pod.yaml", []byte("\n\n"+pod), 0600))
	type finding struct {
		PartialFingerprints map[string]string
		Locations           []struct {
			PhysicalLocation struct{ Region struct{ StartLine int } }
		}
	}
	read := func() finding {
		t.Helper()
		output := filepath.Join(t.TempDir(), "scan.sarif")
		p := printerv2.NewSARIFPrinter(false)
		require.NoError(t, p.SetWriter(ctx, output))
		require.NoError(t, p.ActionPrint(ctx, scan.Session, nil))
		require.NoError(t, p.CloseWriter())
		raw, err := os.ReadFile(output)
		require.NoError(t, err)
		var report struct{ Runs []struct{ Results []finding } }
		require.NoError(t, json.Unmarshal(raw, &report))
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		return report.Runs[0].Results[0]
	}
	before := read()
	require.Equal(t, 1, before.Locations[0].PhysicalLocation.Region.StartLine)
	const logical = "kubescapeLogicalFindingFingerprint"
	const precise = "kubescapeFindingFingerprint"
	require.NotEmpty(t, before.PartialFingerprints[logical])
	require.NotContains(t, before.PartialFingerprints, precise)
	require.NoError(t, os.WriteFile(path, []byte(pod+"\n# changed\n"), 0600))
	after := read()
	require.Equal(t, 1, after.Locations[0].PhysicalLocation.Region.StartLine)
	require.Equal(t, before.PartialFingerprints[logical], after.PartialFingerprints[logical])
	require.NotContains(t, after.PartialFingerprints, precise)
}

func TestSARIFLogicalFingerprintTracksNamedWorkloadAcrossReorder(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "pods.yaml")
	bad, good := podManifest("web", false), podManifest("other", true)
	scanFingerprints := func(data string) []string {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
		scan, err := realScanner(t).Scan(ctx, core.LocalInput{Paths: []string{dir}})
		require.NoError(t, err)
		output := filepath.Join(t.TempDir(), "scan.sarif")
		p := printerv2.NewSARIFPrinter(false)
		require.NoError(t, p.SetWriter(ctx, output))
		require.NoError(t, p.ActionPrint(ctx, scan.Session, nil))
		require.NoError(t, p.CloseWriter())
		raw, err := os.ReadFile(output)
		require.NoError(t, err)
		var report struct {
			Runs []struct {
				Results []struct{ PartialFingerprints map[string]string }
			}
		}
		require.NoError(t, json.Unmarshal(raw, &report))
		require.Len(t, report.Runs, 1)
		var keys []string
		for _, finding := range report.Runs[0].Results {
			key := finding.PartialFingerprints["kubescapeLogicalFindingFingerprint"]
			require.NotEmpty(t, key)
			keys = append(keys, key)
		}
		return keys
	}
	before := scanFingerprints(bad + "---\n" + good)
	after := scanFingerprints(good + "---\n" + bad)
	require.Len(t, before, 1)
	require.Equal(t, before, after)
	duplicates := scanFingerprints(bad + "---\n" + bad)
	require.Len(t, duplicates, 2)
	require.NotEqual(t, duplicates[0], duplicates[1], "duplicate identities must remain distinct")
}
