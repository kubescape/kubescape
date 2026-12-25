package cautils

import (
	"crypto/sha256"
	"errors"
	"path/filepath"

	"github.com/kubescape/opa-utils/reporthandling"
)

// ManifestDigests ties document indices to the plain files read by one scan.
// Keep only a digest, never another copy of a potentially sensitive manifest.
type ManifestDigests map[string][sha256.Size]byte

// IsPlainManifestSource reports whether this resource was indexed by the
// plain manifest loader whose scan-time bytes can be checked.
func IsPlainManifestSource(source reporthandling.Source) bool {
	return source.FileType == reporthandling.SourceTypeYaml || source.FileType == reporthandling.SourceTypeJson
}

func manifestKey(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func (m ManifestDigests) record(path string, data []byte) {
	key := manifestKey(path)
	m.merge(key, sha256.Sum256(data))
}

// markUnreliable keeps partial parses ineligible for precise locations.
func (m ManifestDigests) markUnreliable(path string) {
	m.merge(manifestKey(path), [sha256.Size]byte{})
}

// Merge commits evidence only after the loader accepts the input.
func (m ManifestDigests) Merge(input ManifestDigests) {
	for key, sum := range input {
		m.merge(key, sum)
	}
}

func (m ManifestDigests) merge(key string, sum [sha256.Size]byte) {
	if previous, ok := m[key]; ok && previous != sum {
		// Overlapping inputs saw different revisions. Neither is safe for all indices.
		sum = [sha256.Size]byte{}
	}
	m[key] = sum
}

// Forget removes provenance for a file consumed by a different loader.
func (m ManifestDigests) Forget(path string) {
	delete(m, manifestKey(path))
}

// Has reports whether a file was scanned as a plain manifest.
func (m ManifestDigests) Has(path string) bool {
	_, ok := m[manifestKey(path)]
	return ok
}

var ErrManifestChanged = errors.New("manifest changed since scan")

// Check rejects stale source locations. Rendered resources and older sessions
// without scan-time digests retain their existing location handling.
func (m ManifestDigests) Check(path string, data []byte) error {
	if want, ok := m[manifestKey(path)]; ok && sha256.Sum256(data) != want {
		return ErrManifestChanged
	}
	return nil
}
