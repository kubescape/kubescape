package cautils

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
)

// ManifestDigests ties document indices to the plain files read by one scan.
// Keep only a digest, never another copy of a potentially sensitive manifest.
type ManifestDigests map[string][sha256.Size]byte

func manifestKey(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func (m ManifestDigests) record(path string, data []byte) {
	key := manifestKey(path)
	sum := sha256.Sum256(data)
	if previous, ok := m[key]; ok && previous != sum {
		// Overlapping inputs saw different revisions. Neither is safe for all indices.
		sum = [sha256.Size]byte{}
	}
	m[key] = sum
}

// Check rejects stale source locations. Rendered resources and older sessions
// without scan-time digests retain their existing location handling.
func (m ManifestDigests) Check(path string, data []byte) error {
	if want, ok := m[manifestKey(path)]; ok && sha256.Sum256(data) != want {
		return errors.New("manifest changed since scan")
	}
	return nil
}
