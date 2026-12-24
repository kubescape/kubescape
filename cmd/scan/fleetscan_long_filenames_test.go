package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestPerContextOutputPathLongFilename(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		context string
		want    string
	}{
		{
			name:    "percent_encoding_expansion",
			output:  "report.json",
			context: strings.Repeat("%", 90),
		},
		{
			name:    "exact_component_limit",
			output:  "report.json",
			context: strings.Repeat("a", 243),
			want:    "report." + strings.Repeat("a", 243) + ".json",
		},
		{
			name:    "above_component_limit",
			output:  "report.json",
			context: strings.Repeat("a", 244),
		},
		{
			name:    "long_basename",
			output:  strings.Repeat("r", 150) + ".json",
			context: strings.Repeat("%", 90),
		},
		{
			name:    "unicode_context",
			output:  "report.json",
			context: strings.Repeat("界", 100),
		},
		{
			name:    "short_context_unchanged",
			output:  "report.json",
			context: "prod:blue",
			want:    "report.prod%3ablue.json",
		},
		{
			name:    "without_extension",
			output:  "report",
			context: strings.Repeat("%", 90),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := filepath.Join("reports", tt.output)

			got, err := perContextOutputPath(output, tt.context)
			require.NoError(t, err)

			require.LessOrEqual(t, len(filepath.Base(got)), 255,
				"report filename exceeds the component length limit")

			require.True(t, utf8.ValidString(got))
			require.Equal(t, filepath.Dir(output), filepath.Dir(got))

			if ext := filepath.Ext(output); ext != "" {
				require.True(t, strings.HasSuffix(got, ext))
			}

			repeated, err := perContextOutputPath(output, tt.context)
			require.NoError(t, err)
			require.Equal(t, got, repeated)

			if tt.want != "" {
				require.Equal(t, filepath.Join("reports", tt.want), got)
			}
		})
	}
}

func TestPerContextOutputPathLongFilenameDistinct(t *testing.T) {
	prefix := strings.Repeat("%", 90)

	first, err := perContextOutputPath("report.json", prefix+"a")
	require.NoError(t, err)

	second, err := perContextOutputPath("report.json", prefix+"b")
	require.NoError(t, err)

	require.LessOrEqual(t, len(filepath.Base(first)), 255)
	require.LessOrEqual(t, len(filepath.Base(second)), 255)
	require.NotEqual(t, first, second)

	// A literal context must not impersonate a shortened context.
	literal := strings.TrimSuffix(
		strings.TrimPrefix(filepath.Base(first), "report."),
		".json",
	)

	literalPath, err := perContextOutputPath("report.json", literal)
	require.NoError(t, err)
	require.NotEqual(t, first, literalPath)
}

func TestPerContextOutputPathLongFilenameWrite(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "report.json")
	prefix := strings.Repeat("%", 90)

	first, err := perContextOutputPath(output, prefix+"a")
	require.NoError(t, err)

	second, err := perContextOutputPath(output, prefix+"b")
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(first, []byte("first report"), 0600))
	require.NoError(t, os.WriteFile(second, []byte("second report"), 0600))

	data, err := os.ReadFile(first)
	require.NoError(t, err)
	require.Equal(t, "first report", string(data))

	data, err = os.ReadFile(second)
	require.NoError(t, err)
	require.Equal(t, "second report", string(data))
}

func TestPerContextOutputPathLongFilenameInsufficientBudget(t *testing.T) {
	output := strings.Repeat("r", 250) + ".json"

	_, err := perContextOutputPath(output, strings.Repeat("%", 90))
	require.Error(t, err)
}

func TestPerContextOutputPathLongFilenameDiscard(t *testing.T) {
	got, err := perContextOutputPath(os.DevNull, strings.Repeat("%", 90))
	require.NoError(t, err)
	require.Equal(t, os.DevNull, got)
}

// A printer adds the format extension, and for CSV image scans a companion
// suffix, to the derived name. The bound has to cover the name it writes.
func TestPerContextOutputPathsBoundsWrittenFilename(t *testing.T) {
	tests := []struct {
		name       string
		formats    []string
		scanImages bool
		context    string
		keepName   bool
	}{
		{name: "extension_added", formats: []string{"json"}, context: strings.Repeat("a", 244)},
		{name: "extension_fits", formats: []string{"json"}, context: strings.Repeat("a", 243), keepName: true},
		{name: "csv_image_companion", formats: []string{"csv"}, scanImages: true, context: strings.Repeat("a", 230)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths, err := perContextOutputPaths(filepath.Join("reports", "report"), []string{tt.context}, tt.formats, tt.scanImages)
			require.NoError(t, err)

			destinations := printerDestinations(paths[tt.context], tt.formats, tt.scanImages)
			require.NotEmpty(t, destinations, "the check needs the files the printers write")
			for _, destination := range destinations {
				require.LessOrEqual(t, len(filepath.Base(destination)), 255, "written filename %q is over the limit", destination)
			}
			if tt.keepName {
				require.Equal(t, filepath.Join("reports", "report."+tt.context), paths[tt.context])
			}
		})
	}
}

// Hashing drops the ".csv" a context gave the name, so the printer adds it back
// and writes a longer companion than the one first measured. A basename with no
// room for that is refused before the scan rather than at write time.
func TestPerContextOutputPathsMeasuresHashedName(t *testing.T) {
	context := strings.Repeat("a", 66) + ".csv"
	_, err := perContextOutputPaths(filepath.Join("reports", strings.Repeat("r", 169)), []string{context}, []string{"csv"}, true)
	require.ErrorContains(t, err, "use a shorter output basename")
}
