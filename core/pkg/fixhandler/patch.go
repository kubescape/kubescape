package fixhandler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// maxResourceTrials is the most documents of one manifest changedResources
// tries the fixes of one by one.
const maxResourceTrials = 100

// PatchResult is the proposed fixes of a report as one unified diff.
type PatchResult struct {
	// Patch is the diff, empty when no manifest would change.
	Patch string
	// Files is the number of manifests the patch changes. Resources is the
	// number of resources whose own fixes change their manifest, each counted
	// once: a resource the fixer had nothing to do for is not part of the patch,
	// even when another resource in its file is.
	Files     int
	Resources int
}

// BuildPatch renders the fixes ApplyChanges would write as a single unified
// diff, one section per manifest that changes, without writing anything.
//
// It runs the same fixer ApplyChanges does, on the manifest as it is on disk,
// so the patch holds exactly the edits --output-dir and an in-place fix would
// make. Manifests are only ever opened for reading. Sections are in path order
// and paths are relative to the scan's root, so `git apply` or `patch -p1` run
// from that directory applies the patch.
//
// It is all or nothing: if any manifest cannot be fixed, no patch is returned,
// since one that left a file out would read as complete.
func (h *FixHandler) BuildPatch(ctx context.Context, resourcesToFix []ResourceFixInfo) (*PatchResult, error) {
	if h == nil {
		return nil, errors.New("uninitialized fix handler")
	}
	names, err := h.patchNames(resourcesToFix)
	if err != nil {
		return nil, err
	}
	sharedRoot, err := h.sharedScanRoot()
	if err != nil {
		return nil, fmt.Errorf("cannot lay out a patch: %w", err)
	}

	fixesByFile := make(map[string][]ResourceFixInfo)
	overlayFixesByDir := make(map[string][]ResourceFixInfo)
	for _, fix := range resourcesToFix {
		if fix.isKustomizeOverlay {
			overlayFixesByDir[fix.kustomizeOverlayDir] = append(overlayFixesByDir[fix.kustomizeOverlayDir], fix)
		} else if !fix.inMemory {
			fixesByFile[fix.FilePath] = append(fixesByFile[fix.FilePath], fix)
		}
	}
	sources := make([]string, 0, len(fixesByFile))
	for source := range fixesByFile {
		sources = append(sources, source)
	}
	sort.Slice(sources, func(i, j int) bool { return names[sources[i]] < names[sources[j]] })

	result := &PatchResult{}
	var patch strings.Builder
	var failures []error
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("patch export cancelled: %w", err)
		}
		original, err := h.GetFileString(source)
		if err != nil {
			failures = append(failures, fmt.Errorf("failed to fix file %s: %w", source, err))
			continue
		}
		fixed, err := applyFixToManifest(ctx, source, []byte(original), fixesByFile[source])
		if err != nil {
			failures = append(failures, fmt.Errorf("failed to fix file %s: %w", source, err))
			continue
		}
		section := unifiedDiff(names[source], original, fixed)
		if section == "" {
			continue
		}
		changed, err := changedResources(ctx, source, original, fixesByFile[source])
		if err != nil {
			failures = append(failures, fmt.Errorf("failed to fix file %s: %w", source, err))
			continue
		}
		patch.WriteString(section)
		result.Files++
		result.Resources += changed
	}

	overlayDirs := make([]string, 0, len(overlayFixesByDir))
	for dir := range overlayFixesByDir {
		overlayDirs = append(overlayDirs, dir)
	}
	sort.Strings(overlayDirs)

	for _, dir := range overlayDirs {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("patch export cancelled: %w", err)
		}
		fixes := overlayFixesByDir[dir]
		if err := h.checkOverlayProfileImages(ctx, fixes); err != nil {
			failures = append(failures, fmt.Errorf("failed to plan kustomize overlay fixes in %s: %w", dir, err))
			continue
		}
		plan, err := planOverlayChanges(dir, fixes, h.sourceRoot)
		if err != nil {
			failures = append(failures, fmt.Errorf("failed to plan kustomize overlay fixes in %s: %w", dir, err))
			continue
		}

		kustName := names[plan.kustFile]
		if kustName == "" {
			if sharedRoot != "" {
				if rel, err := filepath.Rel(sharedRoot, plan.kustFile); err == nil {
					kustName = path.Clean(filepath.ToSlash(rel))
				}
			}
			if kustName == "" {
				kustName = path.Clean(filepath.ToSlash(plan.kustFile))
			}
		}
		kustDir := path.Dir(kustName)

		for _, patchItem := range plan.patches {
			patchNameInDiff := path.Clean(path.Join(kustDir, "patches", patchItem.fileName))
			var patchSection string
			if patchItem.isNewFile {
				patchSection = unifiedDiffNewFile(patchNameInDiff, patchItem.updatedContent)
			} else {
				patchSection = unifiedDiff(patchNameInDiff, patchItem.originalContent, patchItem.updatedContent)
			}
			if patchSection != "" {
				patch.WriteString(patchSection)
				result.Files++
				result.Resources++
			}
		}
		if plan.updatedKust != plan.originalKust {
			kustSection := unifiedDiff(kustName, plan.originalKust, plan.updatedKust)
			if kustSection != "" {
				patch.WriteString(kustSection)
				result.Files++
			}
		}
	}
	if len(failures) > 0 {
		return nil, errors.Join(failures...)
	}

	result.Patch = patch.String()
	return result, nil
}

// changedResources counts the documents of a manifest whose own fixes change it.
// A document is counted once however many resources the report recorded for it,
// which a scan through overlapping roots does, and not at all when its fixes
// leave it as it is. The fixes of one document are addressed to it alone, so
// applying them by themselves gives what they contribute to the whole.
//
// A file with one document with fixes needs no such trial: the manifest is
// known to have changed, and that document is the one that changed it. Each
// trial edits the whole file, so past maxResourceTrials documents the cost would
// outgrow what a summary is worth; the documents with fixes are then counted
// without it, which still counts a repeated reference once.
func changedResources(ctx context.Context, source, original string, fixes []ResourceFixInfo) (int, error) {
	byDocument := make(map[int][]ResourceFixInfo)
	for _, fix := range fixes {
		byDocument[fix.DocumentIndex] = append(byDocument[fix.DocumentIndex], fix)
	}
	if len(byDocument) == 1 || len(byDocument) > maxResourceTrials {
		return len(byDocument), nil
	}

	changed := 0
	for _, documentFixes := range byDocument {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("patch export cancelled: %w", err)
		}
		fixed, err := applyFixToManifest(ctx, source, []byte(original), documentFixes)
		if err != nil {
			return 0, err
		}
		if fixed != original {
			changed++
		}
	}
	return changed, nil
}

// PatchNames maps each manifest to the slash-separated path its section of the
// patch carries.
func (h *FixHandler) PatchNames(resourcesToFix []ResourceFixInfo) (map[string]string, error) {
	if h == nil {
		return nil, errors.New("uninitialized fix handler")
	}
	return h.patchNames(resourcesToFix)
}

// patchNames maps each manifest to the slash-separated path its section of the
// patch carries. It uses the layout --output-dir recreates, and refuses a plan
// in which two manifests would share a path or one would reach outside the
// patch's root, the relative path being report input.
func (h *FixHandler) patchNames(resourcesToFix []ResourceFixInfo) (map[string]string, error) {
	sharedRoot, err := h.sharedScanRoot()
	if err != nil {
		return nil, fmt.Errorf("cannot lay out a patch: %w", err)
	}

	names := make(map[string]string)
	claimedBy := make(map[string]string)
	for i := range resourcesToFix {
		resource := &resourcesToFix[i]
		if resource.inMemory {
			continue
		}
		source := resource.FilePath
		if _, planned := names[source]; planned {
			continue
		}

		relativePath, err := manifestRelativePath(resource, sharedRoot)
		if err != nil {
			return nil, err
		}
		name := path.Clean(filepath.ToSlash(relativePath))
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || filepath.IsAbs(relativePath) {
			return nil, fmt.Errorf("refusing to put %q in a patch: it is outside the scanned directory", sanitizeForLog(relativePath))
		}
		if other, claimed := claimedBy[name]; claimed {
			return nil, fmt.Errorf("%q and %q would both appear in the patch as %q; export them in separate runs", sanitizeForLog(other), sanitizeForLog(source), name)
		}
		names[source] = name
		claimedBy[name] = source
	}
	return names, nil
}

// readManifest reads a manifest for patching. It opens the file read-only, and
// without waiting on a FIFO, as applyFileChanges does for --output-dir, bounding
// reads up to getMaxManifestSize() to prevent resource exhaustion.
func readManifest(source string) (string, error) {
	bytes, err := readManifestFile(source)
	if err != nil {
		return "", fmt.Errorf("error reading manifest: %w", err)
	}
	return string(bytes), nil
}

const patchExport = "patch"

// CheckPatchDestination refuses directories, other special files, and paths
// that name a scanned manifest or the input report. Overwrite permits replacing
// an existing regular file or symlink. WritePatch replaces the symlink itself.
func (h *FixHandler) CheckPatchDestination(destination string, resourcesToFix []ResourceFixInfo, overwrite bool) error {
	return h.checkExportDestination(destination, resourcesToFix, overwrite, true, patchExport)
}

// CheckHelmValuesDestination applies the same input protection to the
// --output-helm-values file: it must not alias the report or a scanned
// manifest (by path, symlink or hard link), or writing it would destroy the
// very inputs the fix is derived from. An existing values file is refused
// unless overwrite (--no-confirm) is set, the same way a patch file is.
// OutputPathsCollide reports whether two output destinations name the same
// file: equal after cleaning and making absolute, or the same existing file
// through a symlink or hard link. Callers use it to refuse a run whose two
// exports would overwrite each other.
func OutputPathsCollide(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if resolvedA, resolvedB := resolvedDestPath(a), resolvedDestPath(b); resolvedA != "" && resolvedA == resolvedB {
		return true
	}
	if absA, errA := filepath.Abs(a); errA == nil {
		if absB, errB := filepath.Abs(b); errB == nil && absA == absB {
			return true
		}
	}
	infoA, err := os.Stat(a)
	if err != nil {
		return false
	}
	infoB, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(infoA, infoB)
}

// resolvedDestPath resolves a path that may not exist yet: it evaluates the
// symlinks of the nearest existing ancestor and keeps the components below it.
// Two destinations reached through an aliased directory then compare equal
// before either file is written.
func resolvedDestPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	var below []string
	dir := abs
	for {
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs
		}
		below = append([]string{filepath.Base(dir)}, below...)
		dir = parent
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(append([]string{resolved}, below...)...)
		}
	}
}

func (h *FixHandler) CheckHelmValuesDestination(destination string, resourcesToFix []ResourceFixInfo, overwrite bool) error {
	// The values writer creates a missing parent directory, so a path below one
	// is accepted here.
	return h.checkExportDestination(destination, resourcesToFix, overwrite, false, "Helm values")
}

func (h *FixHandler) checkExportDestination(destination string, resourcesToFix []ResourceFixInfo, overwrite, requireParent bool, what string) error {
	if h == nil {
		return errors.New("uninitialized fix handler")
	}
	if strings.TrimSpace(destination) == "" {
		return fmt.Errorf("%s destination path cannot be empty", what)
	}
	destination = filepath.Clean(destination)
	if parent, err := os.Stat(filepath.Dir(destination)); err != nil {
		// A missing directory is only fatal for a writer that cannot create it.
		if requireParent || !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot write the %s: %w", what, err)
		}
	} else if !parent.IsDir() {
		return fmt.Errorf("cannot write the %s: %q is not a directory", what, filepath.Dir(destination))
	}

	sources := make([]string, 0, len(resourcesToFix))
	for i := range resourcesToFix {
		if !resourcesToFix[i].inMemory {
			sources = append(sources, resourcesToFix[i].FilePath)
		}
	}
	if overwritten, ok := h.scannedFiles(sources...).overwritesScannedManifest(destination); ok {
		return fmt.Errorf("refusing to write the %s to %q: it is the scanned manifest %q", what, destination, sanitizeForLog(overwritten))
	}
	if h.fixInfo != nil && h.fixInfo.ReportFile != "" {
		if report, err := os.Stat(h.fixInfo.ReportFile); err == nil {
			if existing, err := os.Stat(destination); err == nil && os.SameFile(report, existing) {
				return fmt.Errorf("refusing to write the %s to %q: it is the report being fixed", what, destination)
			}
		}
	}

	existing, err := os.Lstat(destination)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("cannot write the %s: %w", what, err)
	case existing.IsDir():
		return fmt.Errorf("cannot write the %s: %q is a directory", what, destination)
	case what == patchExport && !existing.Mode().IsRegular() && existing.Mode()&os.ModeSymlink == 0:
		return fmt.Errorf("cannot write the %s: %q is not a regular file", what, destination)
	case !overwrite:
		return fmt.Errorf("%q already exists; pass --no-confirm to replace it", destination)
	}
	return nil
}

// WritePatch writes patch to destination so that the file is either complete or
// not there: it is written beside the destination, flushed, and renamed over
// it, and removed again if anything fails. It is created readable by its owner
// only, as a patch holds the manifests' content and may carry what they do not
// intend to share.
func WritePatch(destination, patch string) (err error) {
	if strings.TrimSpace(destination) == "" {
		return errors.New("patch destination path cannot be empty")
	}
	destination = filepath.Clean(destination)
	temp, err := os.CreateTemp(filepath.Dir(destination), "."+filepath.Base(destination)+".*.tmp")
	if err != nil {
		return fmt.Errorf("error writing the patch: %w", err)
	}
	defer func() {
		if err != nil {
			_ = temp.Close()
			_ = os.Remove(temp.Name())
		}
	}()

	if _, err = temp.WriteString(patch); err != nil {
		return fmt.Errorf("error writing the patch: %w", err)
	}
	if err = temp.Sync(); err != nil {
		return fmt.Errorf("error writing the patch: failed to flush: %w", err)
	}
	if err = temp.Close(); err != nil {
		return fmt.Errorf("error writing the patch: failed to flush: %w", err)
	}
	if err = os.Rename(temp.Name(), destination); err != nil {
		return fmt.Errorf("error writing the patch: %w", err)
	}
	return nil
}
