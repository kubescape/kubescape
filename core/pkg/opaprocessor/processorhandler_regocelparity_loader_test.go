package opaprocessor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParityCasesReportUnreadLayouts covers the case layouts the fixture
// loader cannot read. Each one used to be skipped without a word, so a control
// could pass on its other cases while an intended fixture never ran.
func TestParityCasesReportUnreadLayouts(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n"

	rulesDir := t.TempDir()
	testDir := filepath.Join(rulesDir, "some-rule", "test")
	write := func(rel, name string) {
		t.Helper()
		path := filepath.Join(testDir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(pod, name)), 0o600))
	}
	writeJSON := func(rel, name string) {
		t.Helper()
		path := filepath.Join(testDir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":%q}}`, name)), 0o600))
	}

	// Read: the two layouts regolibrary uses.
	write("in-dir/input/pod.yaml", "in-dir")
	write("single-file/input.yaml", "single-file")
	writeJSON("single-json/input.json", "single-json")
	// Read from input.yaml; input.json beside it is ignored and reported.
	write("both-files/input.yaml", "both-files")
	writeJSON("both-files/input.json", "both-files-ignored")
	// Not read: the manifest sits directly in the case directory, the layout
	// regolibrary used for the workload_passed cases.
	write("root-only/deployment1.yaml", "root-only")
	// Read from input/, but the copy beside it is not: what cp -r leaves
	// after those cases were moved into input/.
	write("beside-input/input/pod.yaml", "beside-input")
	write("beside-input/deployment1.yaml", "beside-input-stale")
	// Read from input/, while input.yaml next to it is ignored.
	write("both/input/pod.yaml", "both")
	write("both/input.yaml", "both-ignored")
	// regolibrary's expected output is not a manifest and is not reported.
	write("with-expected/input/pod.yaml", "with-expected")
	write("with-expected/expected.json", "unused")

	cases, unread := parityCasesIn(t, rulesDir, []string{"some-rule", "not-vendored"})

	var names []string
	for _, c := range cases {
		names = append(names, c.name)
	}
	assert.ElementsMatch(t, []string{
		"some-rule/beside-input",
		"some-rule/both",
		"some-rule/both-files",
		"some-rule/in-dir",
		"some-rule/single-file",
		"some-rule/single-json",
		"some-rule/with-expected",
	}, names)

	assert.ElementsMatch(t, []string{
		filepath.Join(testDir, "beside-input", "deployment1.yaml"),
		filepath.Join(testDir, "both", "input.yaml"),
		filepath.Join(testDir, "both-files", "input.json"),
		filepath.Join(testDir, "root-only", "deployment1.yaml"),
		filepath.Join(testDir, "root-only"),
	}, unread)
}
