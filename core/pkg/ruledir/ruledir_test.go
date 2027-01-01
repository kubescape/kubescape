package ruledir

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/unicode"
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		require.NoError(t, err)
	}
}

const sampleMetadata = `{
  "name": "approve-csr-v1",
  "ruleLanguage": "Rego",
  "description": "subjects that can approve their own CSRs",
  "remediation": "Do not grant approve on signers",
  "ruleQuery": "armo_builtins",
  "match": [{"apiGroups": ["rbac.authorization.k8s.io"], "apiVersions": ["v1"], "resources": ["ClusterRole"]}]
}`

func writeRule(t *testing.T, parent, name string, files map[string]string) string {
	t.Helper()

	dir := filepath.Join(parent, name)
	require.NoError(t, os.MkdirAll(dir, 0o750))
	for file, contents := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(contents), 0o600))
	}
	return dir
}

func completeRule(t *testing.T, parent, name string) string {
	t.Helper()

	return writeRule(t, parent, name, map[string]string{
		RegoFileName:     "package armo_builtins",
		MetadataFileName: sampleMetadata,
	})
}

func TestIs(t *testing.T) {
	parent := t.TempDir()

	complete := completeRule(t, parent, "complete")
	regoOnly := writeRule(t, parent, "rego-only", map[string]string{RegoFileName: "package armo_builtins"})
	metaOnly := writeRule(t, parent, "meta-only", map[string]string{MetadataFileName: sampleMetadata})

	assert.True(t, Is(complete))
	assert.False(t, Is(regoOnly))
	assert.False(t, Is(metaOnly))
	assert.False(t, Is(filepath.Join(parent, "missing")))
}

func TestLoadReadsMetadataAndRego(t *testing.T) {
	dir := completeRule(t, t.TempDir(), "approve-csr-v1")

	rule, ok, err := Load(dir)

	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "approve-csr-v1", rule.Name)
	assert.Equal(t, dir, rule.Dir)
	assert.Equal(t, "package armo_builtins", rule.Rule.Rule)
	assert.Equal(t, "Rego", string(rule.Rule.RuleLanguage))
	assert.Equal(t, "Do not grant approve on signers", rule.Rule.Remediation)

	require.Len(t, rule.Rule.Match, 1)
	assert.Equal(t, []string{"rbac.authorization.k8s.io"}, rule.Rule.Match[0].APIGroups)
	assert.Equal(t, []string{"ClusterRole"}, rule.Rule.Match[0].Resources)
}

func TestLoadNotARuleDirectory(t *testing.T) {
	dir := writeRule(t, t.TempDir(), "rego-only", map[string]string{RegoFileName: "package armo_builtins"})

	rule, ok, err := Load(dir)

	assert.NoError(t, err)
	assert.False(t, ok)
	assert.Zero(t, rule)
}

func TestLoadMalformedMetadata(t *testing.T) {
	dir := writeRule(t, t.TempDir(), "broken", map[string]string{
		RegoFileName:     "package armo_builtins",
		MetadataFileName: `{"name": `,
	})

	_, _, err := Load(dir)

	require.Error(t, err)
	assert.Contains(t, err.Error(), MetadataFileName)
}

func TestDiscoverReturnsChildrenInNameOrder(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"c-rule", "a-rule", "b-rule"} {
		completeRule(t, root, name)
	}
	writeRule(t, root, "not-a-rule", map[string]string{"README.md": "ignored"})
	require.NoError(t, os.WriteFile(filepath.Join(root, "loose.rego"), []byte("package armo_builtins"), 0o600))

	rules, err := Discover(root)

	require.NoError(t, err)
	require.Len(t, rules, 3)
	assert.Equal(t, "a-rule", rules[0].Name)
	assert.Equal(t, "b-rule", rules[1].Name)
	assert.Equal(t, "c-rule", rules[2].Name)
}

func TestDiscoverMissingRoot(t *testing.T) {
	_, err := Discover(filepath.Join(t.TempDir(), "missing"))
	assert.Error(t, err)
}

func TestDiscoverFollowsSymlinkedRuleDirectories(t *testing.T) {
	root := t.TempDir()
	completeRule(t, root, "local-rule")
	target := completeRule(t, t.TempDir(), "linked-rule")
	symlinkOrSkip(t, target, filepath.Join(root, "linked-rule"))

	emptyTarget := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.Mkdir(emptyTarget, 0o750))
	symlinkOrSkip(t, emptyTarget, filepath.Join(root, "linked-empty"))
	symlinkOrSkip(t, filepath.Join(t.TempDir(), "missing"), filepath.Join(root, "dangling"))

	rules, err := Discover(root)

	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, "linked-rule", rules[0].Name)
	assert.Equal(t, filepath.Join(root, "linked-rule"), rules[0].Dir)
	assert.Equal(t, "local-rule", rules[1].Name)
}

func TestDiscoverRealRuleDirectoryWinsOverSymlinkToSameRule(t *testing.T) {
	root := t.TempDir()
	target := completeRule(t, root, "no-latest")
	symlinkOrSkip(t, target, filepath.Join(root, "current"))

	rules, err := Discover(root)

	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, "no-latest", rules[0].Name)
	assert.Equal(t, target, rules[0].Dir)
}

func TestDiscoverPathAcceptsARuleDirectoryOrItsParent(t *testing.T) {
	root := t.TempDir()
	dir := completeRule(t, root, "approve-csr-v1")

	fromParent, err := DiscoverPath(root)
	require.NoError(t, err)
	require.Len(t, fromParent, 1)

	fromRule, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Len(t, fromRule, 1)

	assert.Equal(t, fromParent[0].Name, fromRule[0].Name)
	assert.Equal(t, fromParent[0].Dir, fromRule[0].Dir)
}

// TestDiscoverRepositoryRules pins the loader against the layout this
// repository actually ships, so a change to either side is caught here.
func TestDiscoverRepositoryRules(t *testing.T) {
	rules, err := Discover(filepath.Join("..", "..", "..", "rules"))

	require.NoError(t, err)
	require.NotEmpty(t, rules)
	for _, rule := range rules {
		assert.NotEmpty(t, rule.Rule.Rule, "rule %s: %s must be loaded", rule.Name, RegoFileName)
		assert.NotEmpty(t, rule.Rule.Name, "rule %s: metadata must carry a name", rule.Name)
	}
}

func TestIsRejectsRuleFilesThatAreNotRegular(t *testing.T) {
	parent := t.TempDir()

	for _, name := range []string{RegoFileName, MetadataFileName} {
		dir := completeRule(t, parent, "dir-"+name)
		require.NoError(t, os.Remove(filepath.Join(dir, name)))
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o750))

		assert.False(t, Is(dir), "a directory named %s is not a rule file", name)
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(path, []byte("package armo_builtins"), 0o600))

	data, err := ReadFile(path)

	require.NoError(t, err)
	assert.Equal(t, "package armo_builtins", string(data))
}

func TestReadFileMissing(t *testing.T) {
	_, err := ReadFile(filepath.Join(t.TempDir(), "missing"))

	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestReadFileRejectsDirectory(t *testing.T) {
	_, err := ReadFile(t.TempDir())

	assert.ErrorIs(t, err, ErrNotRegularFile)
}

func TestReadFileSizeLimit(t *testing.T) {
	sized := func(t *testing.T, size int64) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "file")
		f, err := os.Create(path)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(size))
		require.NoError(t, f.Close())
		return path
	}

	t.Run("a file of exactly the limit is read in full", func(t *testing.T) {
		data, err := ReadFile(sized(t, maxRuleFileBytes))

		require.NoError(t, err)
		assert.Len(t, data, int(maxRuleFileBytes))
	})

	t.Run("a file one byte over the limit is rejected, not truncated", func(t *testing.T) {
		data, err := ReadFile(sized(t, maxRuleFileBytes+1))

		assert.ErrorIs(t, err, ErrFileTooLarge)
		assert.Nil(t, data)
	})
}

func TestLoadOversizedRuleFile(t *testing.T) {
	for _, name := range []string{RegoFileName, MetadataFileName} {
		dir := completeRule(t, t.TempDir(), "big")
		require.NoError(t, os.Truncate(filepath.Join(dir, name), maxRuleFileBytes+1))

		_, _, err := Load(dir)

		require.ErrorIs(t, err, ErrFileTooLarge, name)
		assert.Contains(t, err.Error(), name)
	}
}

// encodings are the ways Windows tools save a text file: with a UTF-8 byte
// order mark, or as UTF-16.
func encodings(t *testing.T, text string) map[string][]byte {
	t.Helper()

	encoded := map[string][]byte{"UTF-8 with a mark": append([]byte{0xEF, 0xBB, 0xBF}, text...)}
	for name, order := range map[string]unicode.Endianness{"UTF-16 LE": unicode.LittleEndian, "UTF-16 BE": unicode.BigEndian} {
		data, err := unicode.UTF16(order, unicode.UseBOM).NewEncoder().Bytes([]byte(text))
		require.NoError(t, err)
		encoded[name] = data
	}
	return encoded
}

func TestLoadDecodesByteOrderMarks(t *testing.T) {
	for name, metadata := range encodings(t, sampleMetadata) {
		t.Run(name, func(t *testing.T) {
			dir := writeRule(t, t.TempDir(), "rule", map[string]string{
				MetadataFileName: string(metadata),
				RegoFileName:     string(encodings(t, "package armo_builtins")[name]),
			})

			rule, ok, err := Load(dir)

			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, "approve-csr-v1", rule.Rule.Name)
			assert.Equal(t, "package armo_builtins", rule.Rule.Rule)
		})
	}
}

func TestReadFileRejectsInvalidUTF16(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte{0xFF, 0xFE, 'a'}, 0o600))

	_, err := ReadFile(path)

	assert.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
}
