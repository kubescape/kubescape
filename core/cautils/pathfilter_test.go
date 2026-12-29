package cautils

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	giturl "github.com/kubescape/go-git-url"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

func TestPathFilterExcluded(t *testing.T) {
	root := t.TempDir()

	tests := []struct {
		name     string
		patterns []string
		path     string
		isDir    bool
		want     bool
	}{
		{
			name:     "basename matches at any depth",
			patterns: []string{"secret.yaml"},
			path:     "deploy/overlays/secret.yaml",
			want:     true,
		},
		{
			name:     "basename matches at the root",
			patterns: []string{"secret.yaml"},
			path:     "secret.yaml",
			want:     true,
		},
		{
			name:     "unrelated path is kept",
			patterns: []string{"secret.yaml"},
			path:     "deploy/deployment.yaml",
			want:     false,
		},
		{
			name:     "wildcard matches the extension",
			patterns: []string{"*.json"},
			path:     "manifests/pod.json",
			want:     true,
		},
		{
			name:     "directory pattern excludes its contents",
			patterns: []string{"testdata/"},
			path:     "testdata/fixtures/pod.yaml",
			want:     true,
		},
		{
			name:     "directory pattern does not match a file of the same name",
			patterns: []string{"testdata/"},
			path:     "testdata",
			want:     false,
		},
		{
			name:     "directory pattern matches the directory itself",
			patterns: []string{"testdata/"},
			path:     "testdata",
			isDir:    true,
			want:     true,
		},
		{
			name:     "anchored pattern only matches at the root",
			patterns: []string{"/vendor"},
			path:     "charts/vendor/pod.yaml",
			want:     false,
		},
		{
			name:     "anchored pattern matches at the root",
			patterns: []string{"/vendor"},
			path:     "vendor/pod.yaml",
			want:     true,
		},
		{
			name:     "embedded separator anchors the pattern",
			patterns: []string{"charts/values.yaml"},
			path:     "charts/values.yaml",
			want:     true,
		},
		{
			name:     "embedded separator does not match deeper",
			patterns: []string{"charts/values.yaml"},
			path:     "nested/charts/values.yaml",
			want:     false,
		},
		{
			name:     "doublestar spans directories",
			patterns: []string{"charts/**/values.yaml"},
			path:     "charts/redis/subchart/values.yaml",
			want:     true,
		},
		{
			name:     "leading doublestar matches at any depth",
			patterns: []string{"**/generated/*.yaml"},
			path:     "apps/web/generated/pod.yaml",
			want:     true,
		},
		{
			name:     "later pattern wins over an earlier one",
			patterns: []string{"test/**", "!test/prod.yaml"},
			path:     "test/prod.yaml",
			want:     false,
		},
		{
			name:     "negation is limited to what it names",
			patterns: []string{"test/**", "!test/prod.yaml"},
			path:     "test/dev.yaml",
			want:     true,
		},
		{
			name:     "descendant pattern keeps the directory scannable",
			patterns: []string{"test/**"},
			path:     "test",
			isDir:    true,
			want:     false,
		},
		{
			name:     "negation survives a descendant prefix carrying glob metadata",
			patterns: []string{"**/build/**", "!**/build/final.yaml"},
			path:     "sub/build/final.yaml",
			want:     false,
		},
		{
			name:     "a glob-metadata descendant prefix still excludes its other contents",
			patterns: []string{"**/build/**", "!**/build/final.yaml"},
			path:     "sub/build/other.yaml",
			want:     true,
		},
		{
			name:     "repeated trailing globstars do not exempt the contents",
			patterns: []string{"build/**/**"},
			path:     "build/other.yaml",
			want:     true,
		},
		{
			name:     "an excluded directory cannot be re-included from below",
			patterns: []string{"test/", "!test/prod.yaml"},
			path:     "test/prod.yaml",
			want:     true,
		},
		{
			name:     "comments and blank lines carry no rule",
			patterns: []string{"# secret.yaml", "   ", "pod.yaml"},
			path:     "secret.yaml",
			want:     false,
		},
		{
			name:     "trailing separators are normalized",
			patterns: []string{"testdata///"},
			path:     "testdata/pod.yaml",
			want:     true,
		},
		{
			name:     "explicit relative prefix is accepted",
			patterns: []string{"./testdata"},
			path:     "testdata/pod.yaml",
			want:     true,
		},
		{
			name:     "explicit relative prefix anchors a single name at the root",
			patterns: []string{"./testdata"},
			path:     "src/testdata/pod.yaml",
			want:     false,
		},
		{
			name:     "explicit relative prefix anchors a directory pattern at the root",
			patterns: []string{"./testdata/"},
			path:     "src/testdata/pod.yaml",
			want:     false,
		},
		{
			name:     "explicit relative prefix anchors a wildcard at the root",
			patterns: []string{"./*.yaml"},
			path:     "deploy/pod.yaml",
			want:     false,
		},
		{
			name:     "explicit relative prefix still matches a wildcard at the root",
			patterns: []string{"./*.yaml"},
			path:     "pod.yaml",
			want:     true,
		},
		{
			name:     "explicit relative prefix re-includes only at the root",
			patterns: []string{"*.yaml", "!./keep.yaml"},
			path:     "keep.yaml",
			want:     false,
		},
		{
			name:     "explicit relative prefix leaves a nested re-include excluded",
			patterns: []string{"*.yaml", "!./keep.yaml"},
			path:     "sub/keep.yaml",
			want:     true,
		},
		{
			name:     "literal empty braces in a directory name match literally",
			patterns: []string{"manifests/{}/pod.yaml"},
			path:     "manifests/{}/pod.yaml",
			want:     true,
		},
		{
			name:     "literal empty braces do not collapse away",
			patterns: []string{"manifests/{}/pod.yaml"},
			path:     "manifests/pod.yaml",
			want:     false,
		},
		{
			name:     "literal braces in a file name match literally",
			patterns: []string{"config/{dev}.yaml"},
			path:     "config/{dev}.yaml",
			want:     true,
		},
		{
			name:     "literal braces do not match the text inside them",
			patterns: []string{"config/{dev}.yaml"},
			path:     "config/dev.yaml",
			want:     false,
		},
		{
			name:     "literal braces in an unanchored name match at any depth",
			patterns: []string{"{}.yaml"},
			path:     "deploy/{}.yaml",
			want:     true,
		},
		{
			name:     "unmatched opening brace matches literally",
			patterns: []string{"weird{name.yaml"},
			path:     "deploy/weird{name.yaml",
			want:     true,
		},
		{
			name:     "unmatched closing brace matches literally",
			patterns: []string{"weird}name.yaml"},
			path:     "deploy/weird}name.yaml",
			want:     true,
		},
		{
			name:     "comma brace alternation still matches each alternative",
			patterns: []string{"*.{yaml,json}"},
			path:     "manifests/pod.json",
			want:     true,
		},
		{
			name:     "comma brace alternation does not match literal braces",
			patterns: []string{"*.{yaml,json}"},
			path:     "manifests/pod.{yaml,json}",
			want:     false,
		},
		{
			name:     "nested wrapper around comma alternation matches each alternative",
			patterns: []string{"*.{{yaml,json}}"},
			path:     "manifests/pod.yaml",
			want:     true,
		},
		{
			name:     "nested alternation wrapper does not match literal braces",
			patterns: []string{"*.{{yaml,json}}"},
			path:     "manifests/pod.{yaml,json}",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := NewPathFilter(root, tt.patterns)
			require.NoError(t, err)
			require.NotNil(t, filter)

			got := filter.Excluded(filepath.Join(root, filepath.FromSlash(tt.path)), tt.isDir)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPathFilterIgnoresPathsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	filter, err := NewPathFilter(root, []string{"pod.yaml"})
	require.NoError(t, err)

	assert.False(t, filter.Excluded(filepath.Join(filepath.Dir(root), "pod.yaml"), false))
	assert.False(t, filter.Excluded(root, true))
}

func TestPathFilterNilIsInert(t *testing.T) {
	var filter *PathFilter

	assert.False(t, filter.Excluded("/any/path.yaml", false))
	assert.Nil(t, filter.Patterns())
	assert.Empty(t, filter.Root())
}

func TestNewPathFilterRejectsMalformedPatterns(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		wantErr error
	}{
		{name: "unclosed character class", pattern: "pod[.yaml", wantErr: ErrInvalidIgnorePattern},
		{name: "negation with no pattern", pattern: "!", wantErr: ErrEmptyIgnorePattern},
		{name: "separator only", pattern: "/", wantErr: ErrEmptyIgnorePattern},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := NewPathFilter(t.TempDir(), []string{tt.pattern})
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, filter)
		})
	}
}

func TestNewPathFilterWithoutRulesReturnsNil(t *testing.T) {
	filter, err := NewPathFilter(t.TempDir(), []string{"# only a comment", ""})
	require.NoError(t, err)
	assert.Nil(t, filter)
}

func TestNewScanPathFilterReadsIgnoreFile(t *testing.T) {
	root := t.TempDir()
	writeIgnoreFile(t, root, "# generated manifests\ngenerated/\n\n*.tmpl.yaml\n")

	filter, err := NewScanPathFilter(root, nil, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.Equal(t, []string{"generated/", "*.tmpl.yaml"}, filter.Patterns())
	assert.True(t, filter.Excluded(filepath.Join(root, "generated", "pod.yaml"), false))
	assert.True(t, filter.Excluded(filepath.Join(root, "deploy", "pod.tmpl.yaml"), false))
	assert.False(t, filter.Excluded(filepath.Join(root, "deploy", "pod.yaml"), false))
}

func TestNewScanPathFilterMatchesLiteralBracesFromIgnoreFile(t *testing.T) {
	root := t.TempDir()
	patterns := []string{"manifests/{}/pod.yaml", "config/{dev}.yaml", "weird{name.yaml"}
	writeIgnoreFile(t, root, strings.Join(patterns, "\n")+"\n")

	filter, err := NewScanPathFilter(root, nil, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.Equal(t, []string{"/manifests/{}/pod.yaml", "/config/{dev}.yaml", "weird{name.yaml"}, filter.Patterns())
	assert.True(t, filter.Excluded(filepath.Join(root, "manifests", "{}", "pod.yaml"), false))
	assert.False(t, filter.Excluded(filepath.Join(root, "manifests", "pod.yaml"), false))
	assert.True(t, filter.Excluded(filepath.Join(root, "config", "{dev}.yaml"), false))
	assert.False(t, filter.Excluded(filepath.Join(root, "config", "dev.yaml"), false))
	assert.True(t, filter.Excluded(filepath.Join(root, "deploy", "weird{name.yaml"), false))
	assert.False(t, filter.Excluded(filepath.Join(root, "deploy", "weirdname.yaml"), false))
}

func TestNewScanPathFilterCommandLinePatternsWinOverIgnoreFile(t *testing.T) {
	root := t.TempDir()
	writeIgnoreFile(t, root, "test/**\n")

	filter, err := NewScanPathFilter(root, []string{"!test/prod.yaml"}, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.False(t, filter.Excluded(filepath.Join(root, "test", "prod.yaml"), false))
	assert.True(t, filter.Excluded(filepath.Join(root, "test", "dev.yaml"), false))
}

func TestNewScanPathFilterSkipsIgnoreFileWhenDisabled(t *testing.T) {
	root := t.TempDir()
	writeIgnoreFile(t, root, "test/**\n")

	filter, err := NewScanPathFilter(root, nil, false)
	require.NoError(t, err)
	assert.Nil(t, filter)
}

func TestNewScanPathFilterAnchorsAFileInputAtItsDirectory(t *testing.T) {
	root := t.TempDir()
	writeIgnoreFile(t, root, "skipped.yaml\n")
	manifest := filepath.Join(root, "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte("kind: Pod\n"), 0o600))

	filter, err := NewScanPathFilter(manifest, nil, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.Equal(t, filepath.Clean(root), filter.Root())
	assert.True(t, filter.Excluded(filepath.Join(root, "skipped.yaml"), false))
}

func TestNewScanPathFilterIgnoreFileWithBOM(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	tests := []struct {
		name     string
		content  string
		patterns []string
	}{
		{name: "without BOM", content: "a.yaml\n", patterns: []string{"a.yaml"}},
		{name: "with BOM", content: bom + "a.yaml\n", patterns: []string{"a.yaml"}},
		{name: "with BOM and comment first", content: bom + "# skip\na.yaml\n", patterns: []string{"a.yaml"}},
		{name: "with BOM and CRLF lines", content: bom + "a.yaml\r\nb/\r\n", patterns: []string{"a.yaml", "b/"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeIgnoreFile(t, root, tc.content)

			filter, err := NewScanPathFilter(root, nil, true)
			require.NoError(t, err)
			require.NotNil(t, filter)

			assert.Equal(t, tc.patterns, filter.Patterns())
			assert.True(t, filter.Excluded(filepath.Join(root, "a.yaml"), false))
			assert.False(t, filter.Excluded(filepath.Join(root, "c.yaml"), false))
		})
	}
}

func TestLoadIgnoreFilePatternsUTF16(t *testing.T) {
	encode := func(t *testing.T, content string, bigEndian bool) []byte {
		t.Helper()
		endianness := unicode.LittleEndian
		if bigEndian {
			endianness = unicode.BigEndian
		}
		var buf bytes.Buffer
		writer := transform.NewWriter(&buf, unicode.UTF16(endianness, unicode.UseBOM).NewEncoder())
		_, err := writer.Write([]byte(content))
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		return buf.Bytes()
	}

	for _, bigEndian := range []bool{false, true} {
		root := t.TempDir()
		content := encode(t, "secrets/\n*.tmp\n", bigEndian)
		require.NotEmpty(t, content)
		require.NoError(t, os.WriteFile(filepath.Join(root, IgnoreFileName), content, 0o600))

		filter, err := NewScanPathFilter(root, nil, true)
		require.NoError(t, err)
		require.NotNil(t, filter)

		assert.Equal(t, []string{"secrets/", "*.tmp"}, filter.Patterns())
		assert.True(t, filter.Excluded(filepath.Join(root, "secrets", "token.yaml"), false))
		assert.True(t, filter.Excluded(filepath.Join(root, "build.tmp"), false))
		assert.False(t, filter.Excluded(filepath.Join(root, "deploy.yaml"), false))
	}
}

func TestLoadIgnoreFilePatternsUTF32Rejected(t *testing.T) {
	// UTF-32LE starts with the UTF-16LE byte order mark, so it would be decoded
	// as UTF-16 and yield garbage patterns unless it is rejected first.
	for name, content := range map[string][]byte{
		"little endian": []byte("\xff\xfe\x00\x00s\x00\x00\x00e\x00\x00\x00"),
		"big endian":    []byte("\x00\x00\xfe\xff\x00\x00\x00s\x00\x00\x00e"),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, IgnoreFileName), content, 0o600))

			filter, err := NewScanPathFilter(root, nil, true)
			require.Error(t, err)
			assert.Nil(t, filter)
			assert.Contains(t, err.Error(), "UTF-32")
		})
	}
}

func TestLoadIgnoreFilePatternsUTF16LiteralReplacementCharacter(t *testing.T) {
	// U+FFFD is a valid character, so a file that holds one is not malformed.
	for _, endianness := range []unicode.Endianness{unicode.LittleEndian, unicode.BigEndian} {
		var buf bytes.Buffer
		writer := transform.NewWriter(&buf, unicode.UTF16(endianness, unicode.UseBOM).NewEncoder())
		_, err := writer.Write([]byte("# copied from a log with a � in it\nsecrets/\n"))
		require.NoError(t, err)
		require.NoError(t, writer.Close())

		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, IgnoreFileName), buf.Bytes(), 0o600))

		filter, err := NewScanPathFilter(root, nil, true)
		require.NoError(t, err)
		require.NotNil(t, filter)
		assert.Equal(t, []string{"secrets/"}, filter.Patterns())
	}
}

func TestLoadIgnoreFilePatternsMalformedUTF16Rejected(t *testing.T) {
	for name, content := range map[string][]byte{
		"truncated code unit":           []byte("\xff\xfes\x00e"),
		"unpaired surrogate":            []byte("\xff\xfe\x00\xd8s\x00"),
		"lone low surrogate":            []byte("\xff\xfe\x00\xdcs\x00"),
		"high surrogate at the end":     []byte("\xff\xfes\x00\x00\xd8"),
		"big endian unpaired surrogate": []byte("\xfe\xff\xd8\x00\x00s"),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, IgnoreFileName), content, 0o600))

			filter, err := NewScanPathFilter(root, nil, true)
			require.Error(t, err)
			assert.Nil(t, filter)
			assert.Contains(t, err.Error(), "invalid UTF-16")
		})
	}
}

func TestLoadIgnoreFilePatternsBOMOnlyFile(t *testing.T) {
	root := t.TempDir()
	writeIgnoreFile(t, root, "\xef\xbb\xbf")

	patterns, err := LoadIgnoreFilePatterns(root)
	require.NoError(t, err)
	assert.Empty(t, patterns)
}

func TestLoadIgnoreFilePatternsWithoutFile(t *testing.T) {
	patterns, err := LoadIgnoreFilePatterns(t.TempDir())
	require.NoError(t, err)
	assert.Empty(t, patterns)
}

func writeIgnoreFile(t *testing.T, root, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(root, IgnoreFileName), []byte(content), 0o600))
}

func TestLoadResourcesFromFilesFilteredSkipsExcludedManifests(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "testdata"), 0o750))
	writeManifest(t, filepath.Join(root, "pod.yaml"), "scanned")
	writeManifest(t, filepath.Join(root, "testdata", "pod.yaml"), "fixture")

	filter, err := NewPathFilter(root, []string{"testdata/"})
	require.NoError(t, err)

	workloads, _, err := LoadResourcesFromFilesFiltered(context.Background(), root, root, nil, filter)
	require.NoError(t, err)
	require.Len(t, workloads, 1)

	for source := range workloads {
		assert.Equal(t, filepath.Join(root, "pod.yaml"), source)
	}
}

func TestLoadResourcesFromFilesFilteredRejectsAnExcludedFileInput(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "pod.yaml")
	writeManifest(t, manifest, "scanned")

	filter, err := NewPathFilter(root, []string{"pod.yaml"})
	require.NoError(t, err)

	_, _, err = LoadResourcesFromFilesFiltered(context.Background(), manifest, root, nil, filter)
	require.ErrorIs(t, err, ErrNoManifestFiles)
	assert.Contains(t, err.Error(), "path exclusions are in effect")
}

func TestLoadResourcesFromHelmChartsFilteredSkipsExcludedCharts(t *testing.T) {
	root := filepath.Join("testdata", "helm_chart_layout")

	filter, err := NewPathFilter(root, []string{"mychart/"})
	require.NoError(t, err)

	workloads, charts, rendered, err := LoadResourcesFromHelmChartsFiltered(context.Background(), root, HelmValueOptions{}, nil, filter)
	require.NoError(t, err)
	assert.Empty(t, workloads)
	assert.Empty(t, charts)
	assert.Empty(t, rendered)
}

func TestLoadResourcesFromHelmChartsFilteredKeepsUnexcludedCharts(t *testing.T) {
	root := filepath.Join("testdata", "helm_chart_layout")

	filter, err := NewPathFilter(root, []string{"plain-pod.yaml"})
	require.NoError(t, err)

	_, charts, rendered, err := LoadResourcesFromHelmChartsFiltered(context.Background(), root, HelmValueOptions{}, nil, filter)
	require.NoError(t, err)
	assert.NotEmpty(t, charts)
	assert.NotEmpty(t, rendered)
}

func writeManifest(t *testing.T, path, name string) {
	t.Helper()
	manifest := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\n  namespace: default\n"
	require.NoError(t, os.WriteFile(path, []byte(manifest), 0o600))
}

// TestPathFilterMatchesGitignoreSemantics checks the syntax promise the flag help makes,
// against git itself.
func TestPathFilterMatchesGitignoreSemantics(t *testing.T) {
	patterns := []string{
		"test/", "!test/prod.yaml",
		"*.tmpl.yaml", "!keep.tmpl.yaml",
		"/vendor",
		"**/generated/",
		"charts/*/values.yaml",
		"a/**/b.yaml",
		"node_modules",
		"build/**", "!build/final.yaml",
		"**/dist/**", "!**/dist/final.yaml",
		"a/*/gen/**", "!a/*/gen/keep.yaml",
	}
	paths := []string{
		"pod.yaml", "test/prod.yaml", "test/dev.yaml", "test/deep/x.yaml",
		"app.tmpl.yaml", "keep.tmpl.yaml", "sub/keep.tmpl.yaml",
		"vendor/x.yaml", "sub/vendor/x.yaml",
		"generated/x.yaml", "a/generated/x.yaml",
		"charts/redis/values.yaml", "charts/a/b/values.yaml",
		"a/b.yaml", "a/x/b.yaml", "a/x/y/b.yaml",
		"node_modules/p.yaml", "sub/node_modules/p.yaml",
		"build/final.yaml", "build/other.yaml", "build/deep/final.yaml",
		"dist/final.yaml", "dist/other.yaml",
		"sub/dist/final.yaml", "sub/dist/other.yaml", "deep/sub/dist/final.yaml",
		"a/x/gen/keep.yaml", "a/x/gen/drop.yaml",
	}

	root := t.TempDir()
	// Pin git to an empty configuration; a global core.excludesFile would otherwise
	// decide part of the comparison.
	noConfig := filepath.Join(t.TempDir(), "gitconfig-none")
	git := func(args ...string) *exec.Cmd {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...) //nolint:gosec // G204: test-only; args are literals from this test and root is a t.TempDir().
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL="+noConfig,
			"GIT_CONFIG_SYSTEM="+noConfig,
			"GIT_CONFIG_NOSYSTEM=1",
		)
		return cmd
	}
	if out, err := git("init", "-q").CombinedOutput(); err != nil {
		t.Skipf("git is unavailable: %v: %s", err, out)
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte(strings.Join(patterns, "\n")+"\n"), 0o600))
	for _, path := range paths {
		full := filepath.Join(root, filepath.FromSlash(path))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
		require.NoError(t, os.WriteFile(full, []byte("kind: Pod\n"), 0o600))
	}

	filter, err := NewPathFilter(root, patterns)
	require.NoError(t, err)
	require.NotNil(t, filter)

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			gitIgnores := git("check-ignore", "-q", path).Run() == nil
			assert.Equal(t, gitIgnores, filter.Excluded(filepath.Join(root, filepath.FromSlash(path)), false))
		})
	}
}

// TestNewScanPathFilterAnchorsAGlobInputAtItsLiteralDirectory checks that glob inputs load exclusions from their literal ancestor.
func TestNewScanPathFilterAnchorsAGlobInputAtItsLiteralDirectory(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "manifests"), 0o750))
	writeIgnoreFile(t, filepath.Join(root, "manifests"), "app/**\n")

	filter, err := NewScanPathFilter(filepath.Join(root, "manifests", "**", "*.yaml"), nil, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.Equal(t, filepath.Join(root, "manifests"), filter.Root())
	assert.True(t, filter.Excluded(filepath.Join(root, "manifests", "app", "pod.yaml"), false))
}

// TestLiteralDir checks that glob ancestors are removed even when followed by literal directories.
func TestLiteralDir(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "file", path: "manifests/pod.yaml", want: "manifests"},
		{name: "file glob", path: "manifests/*.yaml", want: "manifests"},
		{name: "directory glob", path: "manifests/**/*.yaml", want: "manifests"},
		{name: "literal directory after glob", path: "manifests/*/nested/*.yaml", want: "manifests"},
		{name: "literal directory after globstar", path: "manifests/**/nested/*.yaml", want: "manifests"},
		{name: "multiple directory globs", path: "manifests/*/nested/?/resources/pod.yaml", want: "manifests"},
		{name: "character class", path: "manifests/[ab]/nested/pod.yaml", want: "manifests"},
		{name: "relative root", path: "*/nested/pod.yaml", want: "."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, filepath.FromSlash(tt.want), literalDir(filepath.FromSlash(tt.path)))
		})
	}
}

// TestLiteralDirPreservesExistingDirectories checks literal ancestors across supported glob forms.
func TestLiteralDirPreservesExistingDirectories(t *testing.T) {
	for _, directory := range []string{"manifests[old]", filepath.Join("manifests[old]", "nested")} {
		t.Run(directory, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), directory)
			require.NoError(t, os.MkdirAll(root, 0o750))
			for _, pattern := range []string{
				"*.yaml",
				"*/nested/*.yaml",
				"**/nested/*.yaml",
				"?/nested/*.yaml",
				"[ab]/nested/*.yaml",
			} {
				t.Run(pattern, func(t *testing.T) {
					assert.Equal(t, root, literalDir(filepath.Join(root, filepath.FromSlash(pattern))))
				})
			}
		})
	}
}

// TestNewScanPathFilterAnchorsGlobWithLiteralSubdirectory verifies both exclusion sources use the literal root.
func TestNewScanPathFilterAnchorsGlobWithLiteralSubdirectory(t *testing.T) {
	for _, useIgnoreFile := range []bool{true, false} {
		name := "command line exclusions"
		if useIgnoreFile {
			name = "ignore file exclusions"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			manifest := filepath.Join(root, "app", "nested", "pod.yaml")
			require.NoError(t, os.MkdirAll(filepath.Dir(manifest), 0o750))
			require.NoError(t, os.WriteFile(manifest, []byte("kind: Pod\n"), 0o600))

			var patterns []string
			if useIgnoreFile {
				writeIgnoreFile(t, root, "app/nested/pod.yaml\n")
			} else {
				patterns = []string{"app/nested/pod.yaml"}
			}
			filter, err := NewScanPathFilter(filepath.Join(root, "*", "nested", "*.yaml"), patterns, useIgnoreFile)
			require.NoError(t, err)
			require.NotNil(t, filter)
			assert.Equal(t, root, filter.Root())
			assert.True(t, filter.Excluded(manifest, false))
			assert.False(t, filter.Excluded(filepath.Join(root, "other", "nested", "pod.yaml"), false))
		})
	}
}

// TestNewScanPathFilterAnchorsGlobInsideBracketedDirectory preserves existing literal ancestors of glob inputs.
func TestNewScanPathFilterAnchorsGlobInsideBracketedDirectory(t *testing.T) {
	for _, useIgnoreFile := range []bool{true, false} {
		name := "command line exclusions"
		if useIgnoreFile {
			name = "ignore file exclusions"
		}
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "manifests[old]")
			manifest := filepath.Join(root, "app", "nested", "pod.yaml")
			require.NoError(t, os.MkdirAll(filepath.Dir(manifest), 0o750))
			require.NoError(t, os.WriteFile(manifest, []byte("kind: Pod\n"), 0o600))

			var patterns []string
			if useIgnoreFile {
				writeIgnoreFile(t, root, "/app/nested/pod.yaml\n")
			} else {
				patterns = []string{"/app/nested/pod.yaml"}
			}
			filter, err := NewScanPathFilter(filepath.Join(root, "*", "nested", "*.yaml"), patterns, useIgnoreFile)
			require.NoError(t, err)
			require.NotNil(t, filter)
			assert.Equal(t, root, filter.Root())
			assert.True(t, filter.Excluded(manifest, false))
			assert.False(t, filter.Excluded(filepath.Join(root, "other", "nested", "pod.yaml"), false))
		})
	}
}

// TestNewScanPathFilterPreservesExistingFileRoot verifies that glob characters in literal paths do not change the exclusion root.
func TestNewScanPathFilterPreservesExistingFileRoot(t *testing.T) {
	for _, directory := range []string{"manifests[old]", filepath.Join("manifests[old]", "nested")} {
		t.Run(directory, func(t *testing.T) {
			for _, useIgnoreFile := range []bool{true, false} {
				name := "command line exclusions"
				if useIgnoreFile {
					name = "ignore file exclusions"
				}
				t.Run(name, func(t *testing.T) {
					root := filepath.Join(t.TempDir(), directory)
					require.NoError(t, os.MkdirAll(root, 0o750))
					manifest := filepath.Join(root, "pod.yaml")
					require.NoError(t, os.WriteFile(manifest, []byte("kind: Pod\n"), 0o600))

					var patterns []string
					if useIgnoreFile {
						writeIgnoreFile(t, root, "/pod.yaml\n")
					} else {
						patterns = []string{"/pod.yaml"}
					}
					filter, err := NewScanPathFilter(manifest, patterns, useIgnoreFile)
					require.NoError(t, err)
					require.NotNil(t, filter)
					assert.Equal(t, root, filter.Root())
					assert.True(t, filter.Excluded(manifest, false))
					assert.False(t, filter.Excluded(filepath.Join(root, "other.yaml"), false))
				})
			}
		})
	}
}

// A repository input is scanned from its clone, so the filter has to anchor there too:
// the ignore file lives in the clone, not next to the URL the user typed.
func TestNewScanPathFilterAnchorsARepositoryInputAtItsClone(t *testing.T) {
	const repoURL = "https://github.com/kubescape/example-path-filter"

	clone := t.TempDir()
	writeIgnoreFile(t, clone, "testdata/\n")

	gitURL, err := giturl.NewGitAPI(repoURL)
	require.NoError(t, err)
	key := repoWorkspaceKey(gitURL)

	tmpDirPathsMu.Lock()
	tmpDirPaths[key] = clone
	tmpDirPathsMu.Unlock()
	t.Cleanup(func() {
		tmpDirPathsMu.Lock()
		delete(tmpDirPaths, key)
		tmpDirPathsMu.Unlock()
	})

	filter, err := NewScanPathFilter(repoURL, nil, true)
	require.NoError(t, err)
	require.NotNil(t, filter)

	assert.Equal(t, filepath.Clean(clone), filter.Root())
	assert.True(t, filter.Excluded(filepath.Join(clone, "testdata", "pod.yaml"), false))
	assert.False(t, filter.Excluded(filepath.Join(clone, "pod.yaml"), false))
}

// An unusable ignore file fails the filter with an IgnoreFileError that carries
// the path it read, with the message and wrapped errors it had before.
func TestNewScanPathFilterReportsTheIgnoreFileItRead(t *testing.T) {
	invalid := t.TempDir()
	writeIgnoreFile(t, invalid, "[\n")

	notAFile := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(notAFile, IgnoreFileName), 0o700))

	// A repository is found through its clone, which the scan's clone depth keys.
	const repoURL = "https://github.com/kubescape/example-ignore-file-error"
	const depth = 5
	clone := t.TempDir()
	writeIgnoreFile(t, clone, "[\n")
	gitURL, err := giturl.NewGitAPI(repoURL)
	require.NoError(t, err)
	key := repoWorkspaceKey(gitURL, depth)
	tmpDirPathsMu.Lock()
	tmpDirPaths[key] = clone
	tmpDirPathsMu.Unlock()
	t.Cleanup(func() {
		tmpDirPathsMu.Lock()
		delete(tmpDirPaths, key)
		tmpDirPathsMu.Unlock()
	})

	for name, tc := range map[string]struct {
		input   string
		depth   []int
		root    string
		wrapped error
	}{
		"invalid pattern":            {input: invalid, root: invalid, wrapped: ErrInvalidIgnorePattern},
		"ignore file is a directory": {input: notAFile, root: notAFile, wrapped: ErrIgnoreFileNotRegular},
		"repository clone":           {input: repoURL, depth: []int{depth}, root: clone, wrapped: ErrInvalidIgnorePattern},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewScanPathFilter(tc.input, nil, true, tc.depth...)
			var ignoreErr *IgnoreFileError
			require.ErrorAs(t, err, &ignoreErr)
			ignoreFile := filepath.Join(tc.root, IgnoreFileName)
			assert.Equal(t, ignoreFile, ignoreErr.Path)
			assert.ErrorIs(t, err, tc.wrapped)
			assert.Contains(t, err.Error(), ignoreFile)
		})
	}
}

func TestLoadIgnoreFilePatterns_OversizedFileRejected(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "")
	dir := t.TempDir()
	filePath := filepath.Join(dir, IgnoreFileName)
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(DefaultMaxFileSize+1))
	require.NoError(t, f.Close())

	_, err = LoadIgnoreFilePatterns(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrIgnoreFileTooLarge)
}

func TestLoadIgnoreFilePatterns_NonRegularFileRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		dir := t.TempDir()
		require.NoError(t, os.Symlink("/dev/null", filepath.Join(dir, IgnoreFileName)))

		_, err := LoadIgnoreFilePatterns(dir)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrIgnoreFileNotRegular)
	}
}

func TestLoadIgnoreFilePatterns_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, IgnoreFileName), 0o755))

	_, err := LoadIgnoreFilePatterns(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrIgnoreFileNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestLoadIgnoreFilePatterns_MaxFileSizeEnvVar(t *testing.T) {
	t.Run("lower override", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "100")

		dir := t.TempDir()
		overLimitFile := filepath.Join(dir, IgnoreFileName)
		require.NoError(t, os.WriteFile(overLimitFile, make([]byte, 200), 0o600))

		_, err := LoadIgnoreFilePatterns(dir)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrIgnoreFileTooLarge)

		underLimitDir := t.TempDir()
		underLimitFile := filepath.Join(underLimitDir, IgnoreFileName)
		require.NoError(t, os.WriteFile(underLimitFile, []byte("node_modules/\n"), 0o600))

		patterns, err := LoadIgnoreFilePatterns(underLimitDir)
		require.NoError(t, err)
		assert.Equal(t, []string{"node_modules/"}, patterns)
	})

	t.Run("higher override", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "1000")

		dir := t.TempDir()
		file := filepath.Join(dir, IgnoreFileName)
		content := strings.Repeat("test/\n", 50) // 300 bytes, > 100 and < 1000
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))

		patterns, err := LoadIgnoreFilePatterns(dir)
		require.NoError(t, err)
		assert.Len(t, patterns, 50)
	})
}
