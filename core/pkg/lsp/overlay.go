package lsp

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"go.lsp.dev/protocol"
)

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
	type rootMap struct {
		staged string
		real   string
	}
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
			if cp == m.staged {
				return m.real
			}
			prefix := m.staged + string(filepath.Separator)
			if strings.HasPrefix(cp, prefix) {
				rel := strings.TrimPrefix(cp, prefix)
				return filepath.Join(m.real, rel)
			}
		}
		return p
	}

	remapped := scanFindings{
		byFile:      make(map[string][]protocol.Diagnostic, len(findings.byFile)),
		findings:    make(map[string][]fileFinding, len(findings.findings)),
		unreliable:  make(map[string]struct{}, len(findings.unreliable)),
		complete:    findings.complete,
		reportBytes: findings.reportBytes,
		reportErr:   findings.reportErr,
	}
	for p, ds := range findings.byFile {
		rp := remapPath(p)
		remapped.byFile[rp] = append(remapped.byFile[rp], ds...)
	}
	for p, fs := range findings.findings {
		rp := remapPath(p)
		remapped.findings[rp] = append(remapped.findings[rp], fs...)
	}
	for p := range findings.unreliable {
		remapped.unreliable[pathKey(remapPath(p))] = struct{}{}
	}
	if len(remapped.reportBytes) > 0 {
		for _, m := range mappings {
			remapped.reportBytes = bytes.ReplaceAll(remapped.reportBytes, []byte(m.staged), []byte(m.real))
			remapped.reportBytes = bytes.ReplaceAll(remapped.reportBytes, []byte(filepath.ToSlash(m.staged)), []byte(filepath.ToSlash(m.real)))
		}
	}
	return remapped, nil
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
