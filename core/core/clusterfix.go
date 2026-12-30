package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/opa-utils/reporthandling"
)

const (
	noClusterFixesRendered = "No fixes could be rendered for this cluster scan."

	// outputDirNotEmpty guards a stray --output-dir . from scattering manifests
	// over a working tree.
	outputDirNotEmpty = "output directory %q is not empty; pass --no-confirm to write into it anyway"
)

// unsafeFileNameChars is everything a resource name could contain that has no
// business in a filename. Replacing rather than rejecting keeps the command
// working for resources with unusual names.
var unsafeFileNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// sanitizeFileNameComponent makes one identifier safe to put in a filename.
// Separators become dashes and leading dots are trimmed, so no component can
// contribute a path traversal — ".." collapses to "resource" rather than
// climbing out of the output directory.
func sanitizeFileNameComponent(s string) string {
	s = unsafeFileNameChars.ReplaceAllString(s, "-")
	s = strings.Trim(s, ".-")
	if s == "" {
		return "resource"
	}
	return s
}

// clusterFixFileName names the manifest for one resource as
// <namespace>_<kind>_<name>.yaml. Cluster-scoped resources have no namespace
// segment.
func clusterFixFileName(resource *reporthandling.Resource) string {
	parts := make([]string, 0, 3)
	if namespace := resource.GetNamespace(); namespace != "" {
		parts = append(parts, sanitizeFileNameComponent(namespace))
	}
	parts = append(parts,
		sanitizeFileNameComponent(resource.GetKind()),
		sanitizeFileNameComponent(resource.GetName()),
	)
	return strings.Join(parts, "_") + ".yaml"
}

// labelControlChars matches anything that would not survive being placed in a
// single-line YAML comment.
var labelControlChars = regexp.MustCompile(`[\x00-\x1f\x7f]+`)

// sanitizeLabelComponent strips control characters from one identifier.
//
// The identity fields come from the report, which `kubescape fix` treats as
// untrusted input — validateReportStructure checks a report's shape, never its
// resource names. A name carrying a newline would close the comment this label
// sits in and let the rest of the name become further YAML documents in a
// stream the user is about to pipe into kubectl.
func sanitizeLabelComponent(s string) string {
	return labelControlChars.ReplaceAllString(s, "-")
}

// clusterFixFileNames names every manifest in one batch, disambiguating any
// that would otherwise land on the same file.
//
// The base name drops the resource's API group and version, and sanitizing it
// folds separators into dashes, so two distinct resources can produce one
// filename — "a/b" and "a-b" being the plain case. Writing both would silently
// leave the user with one manifest while reporting two. Where that happens,
// every colliding name gains a short digest of the resource ID: deterministic,
// and applied to all of them so no single resource is arbitrarily privileged.
func clusterFixFileNames(rendered []fixhandler.RenderedFix) []string {
	names := make([]string, len(rendered))
	counts := make(map[string]int, len(rendered))
	for i, fix := range rendered {
		names[i] = clusterFixFileName(fix.Resource)
		counts[names[i]]++
	}

	for i, fix := range rendered {
		if counts[names[i]] < 2 {
			continue
		}
		digest := sha256.Sum256([]byte(fix.Resource.GetID()))
		base := strings.TrimSuffix(names[i], ".yaml")
		names[i] = fmt.Sprintf("%s_%s.yaml", base, hex.EncodeToString(digest[:4]))
	}
	return names
}

// clusterResourceLabel identifies a resource in a one-line YAML comment.
func clusterResourceLabel(resource *reporthandling.Resource) string {
	kind := sanitizeLabelComponent(resource.GetKind())
	name := sanitizeLabelComponent(resource.GetName())
	if namespace := sanitizeLabelComponent(resource.GetNamespace()); namespace != "" {
		return fmt.Sprintf("%s/%s/%s", namespace, kind, name)
	}
	return fmt.Sprintf("%s/%s", kind, name)
}

// printClusterFixes writes the manifests as one YAML document stream, so the
// whole output pipes into `kubectl apply -f -`. Every document is preceded by
// its own `---`, which a YAML stream permits even on the first document and
// which avoids an off-by-one separator.
//
// Only manifests go to w (stdout). Everything else this command says travels
// through logger, which writes to stderr, so the pipe stays clean.
func printClusterFixes(w io.Writer, rendered []fixhandler.RenderedFix) error {
	for _, fix := range rendered {
		if _, err := fmt.Fprintf(w, "---\n# %s\n", clusterResourceLabel(fix.Resource)); err != nil {
			return err
		}
		// The patched manifest's trailing newline depends on the source object,
		// so normalize it: without exactly one, the next `---` would land on the
		// same line as the last field and break the stream.
		if _, err := fmt.Fprintf(w, "%s\n", strings.TrimRight(fix.Manifest, "\n")); err != nil {
			return err
		}
	}
	return nil
}

// writeClusterFixes writes one manifest per resource into dir, returning the
// paths written.
func writeClusterFixes(dir string, rendered []fixhandler.RenderedFix, noConfirm bool) ([]string, error) {
	if err := prepareOutputDir(dir, noConfirm); err != nil {
		return nil, err
	}

	cleanDir := filepath.Clean(dir)
	names := clusterFixFileNames(rendered)
	written := make([]string, 0, len(rendered))
	for i, fix := range rendered {
		path := filepath.Join(cleanDir, names[i])

		// Defence in depth behind sanitizeFileNameComponent: the resource name
		// comes from the report, and a manifest must never be written outside
		// the directory the user named.
		if filepath.Dir(path) != cleanDir {
			return written, fmt.Errorf("refusing to write outside %q", cleanDir)
		}

		content := strings.TrimRight(fix.Manifest, "\n") + "\n"
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			return written, fmt.Errorf("failed to write %q: %w", path, err)
		}
		written = append(written, path)
	}
	return written, nil
}

// foreignManifests returns the files of dir that kubectl apply -f dir would
// read and that are not among written, such as those of an earlier run.
func foreignManifests(dir string, written []string) ([]string, error) {
	ours := make([]os.FileInfo, 0, len(written))
	for _, path := range written {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		ours = append(ours, info)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var foreign []string
	for _, entry := range entries {
		switch filepath.Ext(entry.Name()) {
		case ".yaml", ".yml", ".json":
		default:
			continue
		}
		if entry.IsDir() {
			continue
		}
		// Compared as files, not names, for case-insensitive file systems.
		info, err := os.Stat(filepath.Join(dir, entry.Name()))
		if err != nil || !slices.ContainsFunc(ours, func(own os.FileInfo) bool { return os.SameFile(own, info) }) {
			foreign = append(foreign, entry.Name())
		}
	}
	return foreign, nil
}

// applyCommand returns the kubectl command that applies the files or
// directories of paths, quoted for the shells of goos. It reports false when a
// path cannot be quoted so that kubectl surely reads that path and no other.
func applyCommand(goos string, paths ...string) (string, bool) {
	var b strings.Builder
	b.WriteString("kubectl apply")
	for _, path := range paths {
		path = filepath.Clean(path)
		// kubectl splits the value of -f at commas and reads '"' as CSV
		// quoting, whatever the shell does.
		if strings.ContainsAny(path, `,"`) || strings.ContainsFunc(path, unicode.IsControl) {
			return "", false
		}
		if path == "-" {
			path = "./-" // -f - reads standard input
		}
		if goos == "windows" {
			// Only double quotes work in both cmd and PowerShell, and these
			// keep a meaning inside them. PowerShell also ends the string at
			// a typographic double quote.
			if strings.ContainsAny(path, "$`%!\u201c\u201d\u201e") {
				return "", false
			}
			if strings.HasSuffix(path, `\`) {
				path += "." // in "C:\" the backslash would escape the quote
			}
			b.WriteString(` -f "` + path + `"`)
			continue
		}
		b.WriteString(" -f '" + strings.ReplaceAll(path, "'", `'\''`) + "'")
	}
	return b.String(), true
}

// prepareOutputDir creates the --output-dir directory and, unless noConfirm is
// set, refuses one that already has entries. Both users of the flag share it:
// the manifests rendered for a cluster report and the fixed copies written for
// a file-based one.
func prepareOutputDir(dir string, noConfirm bool) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory %q: %w", dir, err)
	}

	if noConfirm {
		return nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("failed to read output directory %q: %w", dir, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf(outputDirNotEmpty, dir)
	}
	return nil
}

// emitClusterFixes renders the patched manifests for a cluster scan and either
// prints them or writes them to --output-dir.
//
// There is no confirmation prompt here, unlike the file path. That prompt
// guards editing the user's own manifests in place; this writes nothing in
// place and nothing to the cluster, so there is nothing to confirm away.
func (ks *Kubescape) emitClusterFixes(handler *fixhandler.FixHandler, resourcesToFix []fixhandler.ResourceFixInfo, fixInfo *metav1.FixInfo) error {
	rendered, renderErrs := handler.RenderFixes(ks.Context(), resourcesToFix)

	for _, err := range renderErrs {
		logger.L().Ctx(ks.Context()).Warning("failed to render fix", helpers.Error(err))
	}

	if len(rendered) == 0 {
		logger.L().Info(noClusterFixesRendered)
		handler.PrintUnfixedControls(fixhandler.PhasePlanned)
		if len(renderErrs) > 0 {
			return fmt.Errorf("failed to render any fixes, check the logs for more details")
		}
		return nil
	}

	if fixInfo.OutputDir == "" {
		w := fixInfo.Writer
		if w == nil {
			w = os.Stdout
		}
		if err := printClusterFixes(w, rendered); err != nil {
			return fmt.Errorf("failed to print fixes: %w", err)
		}
		logger.L().Info(fmt.Sprintf("Rendered fixes for %d resource(s). Review them, then apply with: %s fix <report> | kubectl apply -f -",
			len(rendered), cautils.ExecName()))
	} else {
		written, err := writeClusterFixes(fixInfo.OutputDir, rendered, fixInfo.NoConfirm)
		if err != nil {
			return err
		}
		foreign, err := foreignManifests(fixInfo.OutputDir, written)
		if err != nil {
			return fmt.Errorf("failed to read output directory %q: %w", fixInfo.OutputDir, err)
		}
		if len(foreign) == 0 {
			next := "then apply that directory with kubectl"
			if command, ok := applyCommand(runtime.GOOS, fixInfo.OutputDir); ok {
				next = "then apply with: " + command
			}
			logger.L().Info(fmt.Sprintf("Wrote %d patched manifest(s) to %s. Review them, %s",
				len(written), fixInfo.OutputDir, next))
		} else {
			// Applying the directory would apply these too, and one of them
			// can be the earlier manifest of a resource skipped this time.
			logger.L().Warning(fmt.Sprintf("%s holds files that are not from this run, do not apply the whole directory: %s",
				fixInfo.OutputDir, strings.Join(foreign, ", ")))
			next := fmt.Sprintf("then apply only those with kubectl: %q", written)
			if command, ok := applyCommand(runtime.GOOS, written...); ok {
				next = "then apply only those with: " + command
			}
			logger.L().Info(fmt.Sprintf("Wrote %d patched manifest(s) to %s. Review them, %s",
				len(written), fixInfo.OutputDir, next))
		}
	}

	// PhasePlanned, not PhaseApplied: the manifests are proposals. Nothing has
	// been applied to the cluster, and saying "auto-fixed" would claim it had.
	handler.PrintUnfixedControls(fixhandler.PhasePlanned)

	if len(renderErrs) > 0 {
		return fmt.Errorf("failed to render some fixes, check the logs for more details")
	}
	return nil
}
