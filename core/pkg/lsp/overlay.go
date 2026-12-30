package lsp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.lsp.dev/protocol"
)

// rootMap pairs a staged overlay path with the real path it stands in for.
type rootMap struct {
	staged string
	real   string
}

// scanWithDirtyOverlay stages a temporary workspace overlay containing the
// unsaved in-memory buffers of dirty open documents so scan-on-change can
// evaluate edits without touching the user's files on disk.
func scanWithDirtyOverlay(
	ctx context.Context,
	scan func(context.Context, []string) (scanFindings, error),
	roots []string,
	docs []document,
) (scanFindings, error) {
	dirtyByKey := make(map[string]document)
	for _, d := range docs {
		if d.dirty {
			dirtyByKey[canonicalKey(d.path)] = d
		}
	}
	if len(dirtyByKey) == 0 {
		scanPaths := roots
		if len(scanPaths) == 0 {
			var paths []string
			for _, d := range docs {
				paths = append(paths, d.path)
			}
			scanPaths = existing(paths)
		}
		if len(scanPaths) == 0 {
			return scanFindings{complete: true}, nil
		}
		return scan(ctx, scanPaths)
	}

	overlayRoot, err := os.MkdirTemp("", "kubescape-lsp-overlay-*")
	if err != nil {
		return scanFindings{}, err
	}
	defer func() {
		_ = os.RemoveAll(overlayRoot)
	}()
	overlayRoot = canonical(overlayRoot)

	// Map each staged root (or standalone file) back to its real path.
	var mappings []rootMap
	var stagedInputs []string

	if len(roots) > 0 {
		for idx, root := range roots {
			realRoot := canonical(root)
			stagedRoot := filepath.Join(overlayRoot, fmt.Sprintf("root-%d", idx), filepath.Base(realRoot))
			if err := stageRootOverlay(realRoot, stagedRoot, dirtyByKey); err != nil {
				return scanFindings{}, err
			}
			mappings = append(mappings, rootMap{staged: stagedRoot, real: realRoot})
			stagedInputs = append(stagedInputs, stagedRoot)
		}
	} else {
		for idx, d := range docs {
			realPath := canonical(d.path)
			base := filepath.Base(realPath)
			stagedDir := filepath.Join(overlayRoot, fmt.Sprintf("doc-%d", idx))
			stagedPath := filepath.Join(stagedDir, base)
			if d.dirty {
				if err := os.MkdirAll(stagedDir, 0o750); err != nil {
					return scanFindings{}, err
				}
				if err := os.WriteFile(stagedPath, []byte(d.text), 0o600); err != nil {
					return scanFindings{}, err
				}
			} else if data, err := readBounded(realPath); err == nil {
				if err := os.MkdirAll(stagedDir, 0o750); err != nil {
					return scanFindings{}, err
				}
				if err := os.WriteFile(stagedPath, data, 0o600); err != nil {
					return scanFindings{}, err
				}
			} else {
				continue
			}
			mappings = append(mappings, rootMap{staged: stagedPath, real: realPath})
			stagedInputs = append(stagedInputs, stagedPath)
		}
	}

	if len(stagedInputs) == 0 {
		return scanFindings{complete: true}, nil
	}

	findings, err := scan(ctx, stagedInputs)
	if err != nil {
		return scanFindings{}, err
	}

	remapPath := func(p string) string {
		cp := canonical(p)
		for _, m := range mappings {
			// Compare each ancestor as a path key, but retain the original
			// components for the returned path. Case folding may change byte
			// lengths, so a normalized prefix is not a safe slice offset.
			for current, rel := cp, ""; ; {
				if pathKey(current) == pathKey(m.staged) {
					return filepath.Join(m.real, rel)
				}
				parent := filepath.Dir(current)
				if parent == current {
					break
				}
				rel = filepath.Join(filepath.Base(current), rel)
				current = parent
			}
		}
		return p
	}

	// Only file paths change. Keep all scan-wide and resource-level metadata.
	remapped := findings
	remapped.byFile = make(map[string][]protocol.Diagnostic, len(findings.byFile))
	remapped.findings = make(map[string][]fileFinding, len(findings.findings))
	remapped.unreliable = make(map[string]struct{}, len(findings.unreliable))
	remapped.refused = make(map[string]struct{}, len(findings.refused))
	for p, ds := range findings.byFile {
		rp := remapPath(p)
		remapped.byFile[rp] = append(remapped.byFile[rp], ds...)
	}
	if findings.namespaceUnknown != nil {
		remapped.namespaceUnknown = make(map[resourceControl]bool, len(findings.namespaceUnknown))
		for key := range findings.namespaceUnknown {
			if filepath.IsAbs(key.localPath) {
				key.localPath = remapPath(key.localPath)
			}
			remapped.namespaceUnknown[key] = true
		}
	}
	for p, fs := range findings.findings {
		fs = slices.Clone(fs)
		for i := range fs {
			if filepath.IsAbs(fs[i].localPath) {
				fs[i].localPath = remapPath(fs[i].localPath)
			}
		}
		rp := remapPath(p)
		remapped.findings[rp] = append(remapped.findings[rp], fs...)
	}
	for p := range findings.unreliable {
		remapped.unreliable[pathKey(remapPath(p))] = struct{}{}
	}
	for p := range findings.refused {
		remapped.refused[canonical(remapPath(p))] = struct{}{}
	}
	if len(remapped.reportBytes) > 0 {
		remapped.reportBytes = remapReportJSON(remapped.reportBytes, mappings)
	}
	return remapped, nil
}

// remapReportJSON rewrites staged overlay paths referenced in a serialized
// report back to their real paths. It decodes the report, rewrites the string
// values, and re-encodes it, so a real path containing a quote, backslash, or
// other JSON metacharacter stays a valid document. A raw byte substitution - as
// an unescaped remap would be - corrupts the report and makes quick-fix
// planning fail. Numbers are decoded as json.Number and re-emitted verbatim so
// integer precision is preserved, and the input is returned unchanged when it
// is not a JSON document.
func remapReportJSON(data []byte, mappings []rootMap) []byte {
	if len(data) == 0 || len(mappings) == 0 {
		return data
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return data
	}

	replacements := make([][2]string, 0, len(mappings)*2)
	for _, m := range mappings {
		replacements = append(replacements, [2]string{m.staged, m.real})
		replacements = append(replacements, [2]string{filepath.ToSlash(m.staged), filepath.ToSlash(m.real)})
	}

	var rewrite func(any) any
	rewrite = func(value any) any {
		switch value := value.(type) {
		case string:
			for _, r := range replacements {
				if strings.Contains(value, r[0]) {
					value = strings.ReplaceAll(value, r[0], r[1])
				}
			}
			return value
		case []any:
			for i := range value {
				value[i] = rewrite(value[i])
			}
			return value
		case map[string]any:
			for key := range value {
				value[key] = rewrite(value[key])
			}
			return value
		default:
			return value
		}
	}

	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(rewrite(document)); err != nil {
		return data
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func stageRootOverlay(realRoot, stagedRoot string, dirtyByKey map[string]document) error {
	written := make(map[string]struct{})
	err := filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return err
		}
		target := stagedRoot
		if rel != "." {
			target = filepath.Join(stagedRoot, rel)
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o750)
		}
		key := canonicalKey(path)
		if dirtyDoc, ok := dirtyByKey[key]; ok {
			written[key] = struct{}{}
			return os.WriteFile(target, []byte(dirtyDoc.text), 0o600)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		data, err := readBounded(path)
		if err != nil {
			// Skip oversized or special files cleanly.
			return nil
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		return err
	}
	for key, dirtyDoc := range dirtyByKey {
		if _, ok := written[key]; ok {
			continue
		}
		realDocPath := canonical(dirtyDoc.path)
		if !below(pathKey(realRoot), pathKey(realDocPath)) {
			continue
		}
		rel, err := filepath.Rel(realRoot, realDocPath)
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			continue
		}
		target := filepath.Join(stagedRoot, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(dirtyDoc.text), 0o600); err != nil {
			return err
		}
	}
	return nil
}
