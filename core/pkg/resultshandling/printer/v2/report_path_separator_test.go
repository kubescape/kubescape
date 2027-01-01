package printer

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The tests in this file extend relpath_separator_test.go to the report formats
// that are not CI annotations: JSON, YAML, JUnit, CSV, Prometheus and the
// pretty printer. nestedManifestSession records the manifest's relative path
// with the OS separator, as filesloader does, so on Windows these tests fail
// unless the printer writes "/" separators. On Linux and macOS the separator
// is already "/".

const nestedManifestReportPath = "k8s/prod/deploy.yaml"

// printToFile runs print with a fresh temporary file as the printer's writer
// and returns what it wrote. The file is closed before it is read, so Windows
// can remove the temporary directory afterwards.
func printToFile(t *testing.T, pattern string, print func(f *os.File) error) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), pattern)
	require.NoError(t, err)
	printErr := print(f)
	require.NoError(t, f.Close())
	require.NoError(t, printErr)
	raw, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	return string(raw)
}

// markControlFailed records controlID as failed on every resource of the
// session in the summary, as a scan does; the JUnit and Prometheus printers
// read failures from the summary rather than from the resource results.
func markControlFailed(session *cautils.OPASessionObj, controlID string) {
	control := session.Report.SummaryDetails.Controls[controlID]
	control.Status = apis.StatusFailed
	control.StatusInfo = apis.StatusInfo{InnerStatus: apis.StatusFailed}
	ids := helpersv1.AllLists{}
	for id := range session.ResourcesResult {
		ids.Append(apis.StatusFailed, id)
	}
	control.ResourceIDs = ids
	session.Report.SummaryDetails.Controls[controlID] = control
}

// requireNativeSourceKept checks that a printer left the session's own source
// path alone: the SARIF, GitHub Actions and GitLab printers read the manifest
// through it, and a later printer of the same scan may run after this one.
func requireNativeSourceKept(t *testing.T, session *cautils.OPASessionObj) {
	t.Helper()
	for id, src := range session.ResourceSource {
		require.Equal(t, filepath.Join("k8s", "prod", "deploy.yaml"), src.RelativePath, "session source of %s was changed", id)
	}
}

func TestJSONPrinter_SourceRelativePathUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)

	out := printToFile(t, "report-*.json", func(f *os.File) error {
		jp := NewJsonPrinter()
		jp.writer = f
		return jp.ActionPrint(context.Background(), session, nil)
	})

	var report struct {
		Resources []struct {
			ResourceID string                 `json:"resourceID"`
			Source     *reporthandling.Source `json:"source"`
		} `json:"resources"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	require.Len(t, report.Resources, 1)
	require.NotNil(t, report.Resources[0].Source)
	assert.Equal(t, nestedManifestReportPath, report.Resources[0].Source.RelativePath)
	// Only the path text changes: the resource keeps its ID, whose path hash is
	// taken over the object's own sourcePath, and its absolute root.
	assert.Equal(t, session.AllResources["apps/v1/Deployment/default/demo"].GetID(), report.Resources[0].ResourceID)
	assert.Equal(t, session.ResourceSource["apps/v1/Deployment/default/demo"].Path, report.Resources[0].Source.Path)
	requireNativeSourceKept(t, session)
}

func TestYAMLPrinter_SourceRelativePathUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)

	out := printToFile(t, "report-*.yaml", func(f *os.File) error {
		yp := NewYamlPrinter()
		yp.writer = f
		return yp.ActionPrint(context.Background(), session, nil)
	})

	var report struct {
		Resources []struct {
			Source struct {
				RelativePath string `yaml:"relativePath"`
			} `yaml:"source"`
		} `yaml:"resources"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &report))
	require.Len(t, report.Resources, 1)
	assert.Equal(t, nestedManifestReportPath, report.Resources[0].Source.RelativePath)
	requireNativeSourceKept(t, session)
}

func TestFinalizeResults_SourceRelativePathUsesForwardSlashes(t *testing.T) {
	// FinalizeResults also builds the fleet report and the report handed to
	// remediation, so the path form is checked on it directly.
	session := nestedManifestSession(t)

	report := FinalizeResults(session)

	require.NotNil(t, report)
	require.Len(t, report.Resources, 1)
	require.NotNil(t, report.Resources[0].Source)
	assert.Equal(t, nestedManifestReportPath, report.Resources[0].Source.RelativePath)
	requireNativeSourceKept(t, session)
}

func TestJUnitPrinter_SourcePathUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)
	markControlFailed(session, "C-0057")

	out := printToFile(t, "report-*.xml", func(f *os.File) error {
		jp := NewJunitPrinter(false)
		jp.writer = f
		return jp.ActionPrint(context.Background(), session, nil)
	})

	assert.Contains(t, out, "sourcePath: "+nestedManifestReportPath)
	requireNativeSourceKept(t, session)
}

func TestCSVPrinter_SourcePathUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)

	out := printToFile(t, "report-*.csv", func(f *os.File) error {
		cp := NewCsvPrinter(false)
		cp.writer = f
		return cp.ActionPrint(context.Background(), session, nil)
	})

	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(rows), 2, "a header and at least one row")
	column := -1
	for i, name := range rows[0] {
		if name == "Source Path" {
			column = i
		}
	}
	require.NotEqual(t, -1, column, "the CSV has a Source Path column")
	for _, row := range rows[1:] {
		assert.Equal(t, nestedManifestReportPath, row[column])
	}
	requireNativeSourceKept(t, session)
}

func TestPrometheusPrinter_PathLabelUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)
	markControlFailed(session, "C-0057")

	out := printToFile(t, "report-*.txt", func(f *os.File) error {
		pp := NewPrometheusPrinter(true)
		pp.writer = f
		return pp.ActionPrint(context.Background(), session, nil)
	})

	assert.Contains(t, out, `path="`+nestedManifestReportPath+`"`)
	assert.NotContains(t, out, `prod\\deploy.yaml`)
	requireNativeSourceKept(t, session)
}

func TestPrettyPrinter_ResourceTableSourceUsesForwardSlashes(t *testing.T) {
	session := nestedManifestSession(t)

	out := renderResourceTable(t, session, true)

	assert.Contains(t, out, "Source: "+nestedManifestReportPath)
	assert.Contains(t, out, "@ "+nestedManifestReportPath)
	// The manifest is still read from its native path, so the evidence keeps
	// its line number.
	assert.Contains(t, out, "(line 13)")
	requireNativeSourceKept(t, session)
}

func TestReportRelativePath(t *testing.T) {
	assert.Equal(t, "", reportRelativePath(""))
	assert.Equal(t, "deploy.yaml", reportRelativePath("deploy.yaml"))
	assert.Equal(t, "k8s/prod/deploy.yaml", reportRelativePath(filepath.Join("k8s", "prod", "deploy.yaml")))
	assert.Equal(t, "../shared/deploy.yaml", reportRelativePath(filepath.Join("..", "shared", "deploy.yaml")))

	// An absolute path names a file on the scanning machine and is kept as is.
	abs := filepath.Join(t.TempDir(), "k8s", "deploy.yaml")
	assert.Equal(t, abs, reportRelativePath(abs))
	if runtime.GOOS == "windows" {
		assert.Equal(t, `D:\repo\deploy.yaml`, reportRelativePath(`D:\repo\deploy.yaml`))
		// A drive-relative path is not repository-relative either.
		assert.Equal(t, `D:repo\deploy.yaml`, reportRelativePath(`D:repo\deploy.yaml`))
	} else {
		// A backslash is an ordinary file name character outside Windows.
		assert.Equal(t, `odd\name.yaml`, reportRelativePath(`odd\name.yaml`))
	}
}
