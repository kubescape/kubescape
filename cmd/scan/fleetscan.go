package scan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/kubescape/kubescape/v4/core/pkg/fleet"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/spf13/cobra"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// validateKubeContextsSupported rejects --kube-contexts up front for any
// invocation that won't actually reach fleetScan, instead of silently
// accepting the flag and scanning only one (default) context - the same
// silently-wrong-cluster failure mode #3217/#3218 closed for sequential
// scans in one process, recurring here as "the flag had no effect."
//
// --kube-contexts is registered on scanCmd's persistent flags, so cobra
// inherits it onto every subcommand (control/framework/workload/image) and
// it's accepted by --view=resource|control too, but only the default
// security view's securityScan, plus the framework/control/workload
// subcommands, currently call fleetScan. cmd here is the actual leaf
// command being invoked (cobra passes the target command to an inherited
// PersistentPreRunE, not the command it's defined on), so cmd.Name()
// reliably reports which one that is.
func validateKubeContextsSupported(cmd *cobra.Command, scanInfo *cautils.ScanInfo) error {
	if err := validateFleetReportValue(scanInfo.FleetReport); err != nil {
		return err
	}
	if fleetReportRequested(scanInfo.FleetReport) {
		if err := validateFleetReportPrivacyModes(scanInfo); err != nil {
			return err
		}
		if len(scanInfo.KubeContexts) == 0 {
			return fmt.Errorf("--fleet-report requires --kube-contexts: it aggregates the reports of a multi-context scan, so with a single context there is nothing to combine")
		}
	}
	if err := validateReferenceCluster(scanInfo); err != nil {
		return err
	}
	if err := validateRetries(cmd, scanInfo); err != nil {
		return err
	}
	if err := validateParallel(cmd, scanInfo); err != nil {
		return err
	}
	if len(scanInfo.KubeContexts) == 0 {
		return nil
	}
	if scanInfo.DryRun {
		return fmt.Errorf("--dry-run cannot be combined with fleet scanning")
	}
	switch cmd.Name() {
	case "scan":
		if shared.NormalizeView(scanInfo.View) != string(cautils.SecurityViewType) {
			return fmt.Errorf("--kube-contexts is not yet supported with --view=%s; only the default security view (no --view, or --view=%s) supports scanning multiple contexts in one run", scanInfo.View, cautils.SecurityViewType)
		}
	case "framework", "control", "workload":
		// These subcommands wire --kube-contexts through to fleetScan
		// themselves; nothing more to reject here.
	default:
		return fmt.Errorf("--kube-contexts is not yet supported for 'scan %s'; only the default 'scan' command (security view), 'scan framework', 'scan control', and 'scan workload' support scanning multiple contexts in one run", cmd.Name())
	}
	return nil
}

// fleetRunner runs one cluster's scan to completion for a specific scan
// subcommand - Scan/ScanContext, HandleResults, and every threshold/drift
// enforcement that subcommand's non-fleet RunE performs - exactly as if
// scanInfo.KubeContexts had never been set. securityScan, the framework
// command, the control command, and the workload command each pass their
// own such function (runSecurityScan, runFrameworkScan, runControlScan,
// runWorkloadScan) to fleetScan so every --kube-contexts-aware subcommand
// runs the exact per-cluster behavior its single-context path always ran,
// instead of a parallel, divergent copy of that logic.
//
// The results come back alongside the error rather than being consumed inside
// the runner, because --fleet-report aggregates them after every context has
// run. The two return values are independent: a non-nil ResultsHandler means
// the scan ran to completion and produced a report, whether or not the error is
// nil. A threshold breach, a coverage gate, or baseline drift all return the
// results together with the error that describes the breach, since the cluster
// was measured and the measurement is what the fleet report exists to carry. A
// nil ResultsHandler means the scan never produced one, and the error says why.
type fleetRunner func(ctx context.Context, scanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error)

// fleetScan runs run once for every context in baseScanInfo.KubeContexts,
// writing one report per context. It's the --kube-contexts
// entry point shared by every scan subcommand that supports fleet mode.
//
// In one process contexts are scanned one at a time: k8sinterface keeps one current context and API list per process.
// With --parallel above 1, each context is scanned in its own process instead.
//
// One context failing (connection error, threshold breach, degraded policy
// inputs, etc.) does not stop the remaining contexts from being attempted:
// a fleet scan should surface as much of the fleet's posture as it can
// rather than aborting on the first bad cluster. The command's overall
// error - and therefore its exit code - reflects whether any context
// failed, matching the single-context command's existing all-or-nothing
// exit-code semantics from the caller's point of view.
// validateFleetScanInvocation checks the CLI requirements for --kube-contexts
// before a fleet scan starts: live-cluster only, non-empty --output, and no
// colliding per-context output paths. Call sites that set SilenceUsage after
// validation use this so invalid fleet invocations still print usage.
// fleetReportRequested is the single definition of whether a fleet report was
// asked for, so validation and execution can never disagree about it.
//
// They did once. Validation tested the trimmed value while fleetScan tested the
// raw one, and --fleet-report " " fell through the gap: validation read it as
// absent and skipped the privacy check, then fleetScan read it as present and
// wrote a file named " " carrying the raw identifiers --hide exists to remove.
// validateFleetReportValue rejects that value outright, and everything else
// asks this one function.
func fleetReportRequested(fleetReport string) bool {
	return fleetReport != ""
}

// validateFleetReportValue rejects a --fleet-report that was given but holds
// only whitespace. Trimming it to empty and carrying on would silently drop a
// report the operator asked for; writing to it would create a file whose name
// is a space. Neither is what they meant, so it is an error rather than a
// guess.
func validateFleetReportValue(fleetReport string) error {
	if fleetReport != "" && strings.TrimSpace(fleetReport) == "" {
		return fmt.Errorf("--fleet-report %q is blank: it needs a path to write the combined report to", fleetReport)
	}
	return nil
}

// validateFleetReportPrivacyModes refuses --fleet-report alongside --hide or
// --encrypt.
//
// Both modes are applied per scan: anonymizer.Apply builds a fresh Mapping for
// each call, and the encrypted path generates a new DEK per context. The
// pseudonym or ciphertext standing for one cluster therefore has no relation to
// the one standing for the same cluster in another context's report, so nothing
// in the envelope could be joined across clusters anyway.
//
// Worse, the envelope's own identifiers do not go through either transform at
// all. ClusterID, Context, Metadata.Contexts and every matrix key come from the
// raw kubeconfig label, which for a provider-generated context routinely
// carries the project, account and cluster name. Writing those beside reports
// whose cluster metadata was deliberately pseudonymised would put back exactly
// what the operator asked to have removed, and would do it in the one file that
// spans the whole fleet.
//
// Supporting this properly means one mapping, or one key, shared across every
// context in the run, so the matrix still joins. That is a feature in its own
// right rather than something to infer here, so for now the combination is
// refused rather than silently under-protected.
func validateFleetReportPrivacyModes(scanInfo *cautils.ScanInfo) error {
	switch {
	case scanInfo.EncryptionEnabled:
		return fmt.Errorf("--fleet-report is not supported with --encrypt: each context's scan encrypts with its own key, so the combined report could not join them, and the fleet envelope's own cluster identifiers are not encrypted at all")
	case scanInfo.Hide:
		return fmt.Errorf("--fleet-report is not supported with --hide: each context's scan builds its own pseudonyms, so the combined report could not join them, and the fleet envelope's own cluster identifiers are taken from the kube context name rather than being hidden")
	}
	return nil
}

// validateReferenceCluster rejects a --reference-cluster that cannot mean
// anything.
//
// It only has an effect inside the combined report, so asking for one without
// --fleet-report would silently do nothing. Naming a context that is not being
// scanned is almost always a typo, and left alone it would produce a report
// saying the reference was unavailable, which reads as an infrastructure
// problem rather than a misspelling. Both are worth catching before a scan
// starts rather than after every cluster has been visited.
func validateReferenceCluster(scanInfo *cautils.ScanInfo) error {
	reference := strings.TrimSpace(scanInfo.ReferenceCluster)
	if scanInfo.ReferenceCluster != "" && reference == "" {
		return fmt.Errorf("--reference-cluster %q is blank: it needs the name of a kube context", scanInfo.ReferenceCluster)
	}
	if reference == "" {
		return nil
	}
	if !fleetReportRequested(scanInfo.FleetReport) {
		return fmt.Errorf("--reference-cluster requires --fleet-report: it only changes the combined report, which is not being written")
	}
	if !slices.Contains(scanInfo.KubeContexts, reference) {
		return fmt.Errorf("--reference-cluster %q is not one of --kube-contexts (%s): the reference has to be a cluster the run is scanning", reference, strings.Join(scanInfo.KubeContexts, ", "))
	}
	return nil
}

// validateRetries rejects a negative --retries, and an explicit one without --kube-contexts where it would do nothing.
func validateRetries(cmd *cobra.Command, scanInfo *cautils.ScanInfo) error {
	if scanInfo.KubeContextRetries < 0 {
		return fmt.Errorf("--retries %d is negative: it is how many more times to try an unreachable cluster, so 0 disables retries", scanInfo.KubeContextRetries)
	}
	if commandFlagChanged(cmd, "retries") && len(scanInfo.KubeContexts) == 0 {
		return fmt.Errorf("--retries requires --kube-contexts: it retries clusters of a multi-context scan that could not be reached")
	}
	return nil
}

// printerDestinations returns every file the printers may write for one
// context's --output path, including the CSV companion when scanning images.
//
// This is not the same as the --output path itself. Each printer passes the
// path through printer.ResolveOutputFile, which appends the format's extension
// when it is missing, so "--format json --output report" writes "report.json".
// Comparing the unresolved path would let two contexts, or a context and the
// fleet report, agree on a real destination while looking distinct.
//
// Formats that print to stdout and the discard sink contribute no destination.
func printerDestinations(outputPath string, formats []string, scanImages bool) []string {
	if strings.TrimSpace(outputPath) == os.DevNull {
		return nil
	}
	if len(formats) == 0 {
		return []string{outputPath}
	}

	seen := make(map[string]struct{}, len(formats))
	destinations := make([]string, 0, len(formats))
	for _, format := range formats {
		resolved, explicit := printer.ResolveOutputFile(format, outputPath, "")
		if !explicit || resolved == "" {
			continue
		}
		if _, ok := seen[resolved]; ok {
			continue
		}
		seen[resolved] = struct{}{}
		destinations = append(destinations, resolved)
		if format == printer.CsvFormat && scanImages {
			destinations = append(destinations, printer.CsvImageCompanionPath(resolved))
		}
	}
	return destinations
}

func validateFleetScanInvocation(scanInfo *cautils.ScanInfo) (map[string]string, error) {
	if scanInfo.GetScanningContext() != cautils.ContextCluster {
		return nil, fmt.Errorf("--kube-contexts requires a live-cluster scan: it selects which cluster to connect to, so it can't be combined with scanning local files/directories")
	}
	if scanInfo.DryRun {
		return nil, fmt.Errorf("--dry-run cannot be combined with fleet scanning")
	}
	if strings.TrimSpace(scanInfo.Output) == "" {
		return nil, fmt.Errorf("--kube-contexts requires --output: each context's report is written to its own file, derived from --output, since only one context's results can be printed to stdout at a time")
	}
	if err := validateFleetReportValue(scanInfo.FleetReport); err != nil {
		return nil, err
	}
	// Re-checked here rather than trusted from PersistentPreRunE, so the
	// privacy boundary holds for every path that reaches fleetScan.
	if fleetReportRequested(scanInfo.FleetReport) {
		if err := validateFleetReportPrivacyModes(scanInfo); err != nil {
			return nil, err
		}
	}
	if err := validateReferenceCluster(scanInfo); err != nil {
		return nil, err
	}

	formats := scanInfo.Formats()
	outputPaths, err := perContextOutputPaths(scanInfo.Output, scanInfo.KubeContexts, formats, scanInfo.ScanImages)
	if err != nil {
		return nil, err
	}
	if err := validateFleetReportPath(scanInfo.FleetReport, outputPaths, formats, scanInfo.ScanImages); err != nil {
		return nil, err
	}
	return outputPaths, nil
}

// validateFleetReportPath rejects a --fleet-report path that would land on top
// of one of the per-context reports. The per-context file is written first,
// during that context's scan, and the fleet report is written last, so the
// collision would not fail: the fleet report would silently replace one
// cluster's own report and both writes would look successful.
//
// It compares against the destinations the printers resolve to, not the raw
// --output paths, since those differ whenever a format appends an extension.
func validateFleetReportPath(fleetReport string, outputPaths map[string]string, formats []string, scanImages bool) error {
	if !fleetReportRequested(fleetReport) {
		return nil
	}
	return fleetReportAliasesPerContextReport(fleetReport, outputPaths, formats, scanImages)
}

// fleetReportAliasesPerContextReport catches aliases that string comparison
// cannot. Atomic publication renames a temporary file over the final path
// component, replacing a symlink or hard link entry there instead of writing
// through it, so the fleet destination is resolved only through its parent
// directory. Per-context printers write through a final symlink and truncate
// an existing file, so their destinations are resolved in full. A collision
// still exists when either the requested per-context entry, any symlink it
// passes through, or the file it finally writes through is the entry the fleet
// report would replace.
//
// The comparison therefore rejects the same directory entry reached through
// aliased parent directories, case variants, or a per-context destination that
// resolves onto the fleet entry itself or through it.
func fleetReportAliasesPerContextReport(fleetReport string, outputPaths map[string]string, formats []string, scanImages bool) error {
	target, err := resolvePathReplacingFinal(fleetReport)
	if err != nil {
		return fmt.Errorf("--fleet-report %q: %w", fleetReport, err)
	}
	for kubeContext, path := range outputPaths {
		for _, destination := range printerDestinations(path, formats, scanImages) {
			destinationEntry, err := resolvePathReplacingFinal(destination)
			if err != nil {
				return fmt.Errorf("--output for %q: %w", kubeContext, err)
			}
			resolved, symlinkEntries, err := resolvePathWithSymlinkEntries(destination)
			if err != nil {
				return fmt.Errorf("--output for %q: %w", kubeContext, err)
			}
			candidates := append([]string{destinationEntry, resolved}, symlinkEntries...)
			for _, candidate := range candidates {
				collides, err := pathsNameSameEntry(candidate, target)
				if err != nil {
					return fmt.Errorf("--output for %q: %w", kubeContext, err)
				}
				if collides {
					return fmt.Errorf("--fleet-report %q resolves to the per-context report for %q; the fleet report would overwrite it", fleetReport, kubeContext)
				}
			}
		}
	}
	return nil
}

// pathsNameSameEntry reports whether a and b select the same directory entry.
// Besides comparing folded path spellings, it compares the parent directory
// identities so aliases the resolver cannot canonicalize - bind mounts,
// extended-length Windows paths, or 8.3 short names - still collide when the
// basename is the same. It deliberately does not compare final-file identity:
// distinct hard-link or symlink entries at the destination name are replaceable
// independently by atomic publication.
func pathsNameSameEntry(a, b string) (bool, error) {
	if outputCollisionKey(a) == outputCollisionKey(b) {
		return true, nil
	}
	if outputCollisionKey(filepath.Base(a)) != outputCollisionKey(filepath.Base(b)) {
		return false, nil
	}
	aParent, err := os.Stat(filepath.Dir(a))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect parent directory of %q: %w", a, err)
	}
	bParent, err := os.Stat(filepath.Dir(b))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect parent directory of %q: %w", b, err)
	}
	return os.SameFile(aParent, bParent), nil
}

var (
	lstatPath       = os.Lstat
	readlinkPath    = os.Readlink
	driveWorkingDir = func(volume string) (string, error) {
		return filepath.Abs(volume + ".")
	}
)

// resolvePath returns the file a create or truncate at path would actually land
// on, whether or not anything exists there yet.
//
// It walks the components left to right and resolves each one as the kernel
// does when it opens the path, because the order matters and no amount of
// string tidying reproduces it. On POSIX, filepath.Abs and filepath.Clean
// collapse "link/.." lexically, dropping the link before it is ever followed,
// while an open resolves "link" to its target first and only then applies "..".
// On Windows, Win32 normalizes ordinary (non-\\?\) paths lexically before
// opening them, so resolvePath collapses "." and ".." before walking symlinks
// to match os.OpenRoot in WriteFileAtomically.
//
// A component that does not exist is taken as itself. The fleet report's
// directory is created before the write, so a missing directory here is one
// that will exist by then, and a missing final component is the file about to
// be created.
func resolvePath(path string) (string, error) {
	resolved, _, err := resolvePathWithSymlinkEntries(path)
	return resolved, err
}

// resolvePathWithSymlinkEntries resolves path like resolvePath and also
// returns every symlink entry traversed on the way to the final target.
func resolvePathWithSymlinkEntries(path string) (string, []string, error) {
	var symlinkEntries []string
	resolved, err := resolvePathWalk(path, true, &symlinkEntries)
	return resolved, symlinkEntries, err
}

// resolvePathReplacingFinal returns the directory entry an atomic rename at
// path would replace. Parent components are resolved like resolvePath, but a
// symlink in the final component is left in place because the rename replaces
// that entry rather than following it.
func resolvePathReplacingFinal(path string) (string, error) {
	return resolvePathWalk(path, false, nil)
}

func resolvePathWalk(path string, followFinal bool, symlinkEntries *[]string) (string, error) {
	const maxHops = 64

	anchor := path
	remaining := splitPath(path)
	if !filepath.IsAbs(path) {
		var prefix []string
		var err error
		anchor, prefix, err = relativeBaseAndComponents(path)
		if err != nil {
			return "", err
		}
		remaining = append(prefix, remaining...)
	}

	resolved := rootOf(anchor)
	if runtime.GOOS == "windows" && !strings.HasPrefix(path, `\\?\`) && !strings.HasPrefix(path, `\\.\`) {
		// Win32 lexically normalizes "." and ".." in ordinary paths before opening
		// (matching os.OpenRoot in WriteFileAtomically), so a parent link followed
		// by ".." is collapsed before the link is followed.
		remaining = collapseDotDot(remaining)
	}
	hops := 0

	for len(remaining) > 0 {
		component := remaining[0]
		remaining = remaining[1:]

		switch component {
		case ".", "":
			continue
		case "..":
			// On POSIX, traversing ".." through a regular file fails with ENOTDIR.
			// On Windows, Win32 normalizes "a\.." lexically before opening so the
			// writer (os.OpenRoot) succeeds even when "a" is a regular file.
			if runtime.GOOS != "windows" {
				info, err := lstatPath(resolved)
				switch {
				case err == nil:
					if info.Mode().IsRegular() {
						return "", fmt.Errorf("%q is not a directory", resolved)
					}
				case !errors.Is(err, os.ErrNotExist):
					return "", fmt.Errorf("inspect %q while resolving %q: %w", resolved, path, err)
				}
			}
			resolved = filepath.Dir(resolved)
			continue
		}

		next := filepath.Join(resolved, component)
		if !followFinal && isTerminalPathComponent(remaining) {
			resolved = next
			continue
		}
		info, err := lstatPath(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				resolved = next
				continue
			}
			return "", fmt.Errorf("inspect %q while resolving %q: %w", next, path, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}

		hops++
		if hops > maxHops {
			return "", fmt.Errorf("too many levels of symbolic links resolving %q", path)
		}
		if symlinkEntries != nil {
			*symlinkEntries = append(*symlinkEntries, next)
		}
		target, err := readlinkPath(next)
		if err != nil {
			return "", err
		}
		switch {
		case filepath.IsAbs(target):
			resolved = rootOf(target)
		case rootedOnCurrentVolume(target):
			// On Windows, a rooted symlink target (\dir\file) starts at the
			// root of the link's own volume rather than its parent directory.
			resolved = rootOf(next)
		}
		// Splice the link's own components in front of what is left, so a ".."
		// that followed the link is applied to where the link actually led.
		remaining = append(splitPath(target), remaining...)
	}

	return resolved, nil
}

// isTerminalPathComponent reports whether only no-op "." or empty components
// follow, making the component just consumed the final path entry.
func isTerminalPathComponent(remaining []string) bool {
	for _, component := range remaining {
		if component != "." && component != "" {
			return false
		}
	}
	return true
}

// relativeBaseAndComponents resolves the base anchor and leading path
// components for a non-absolute path. On Windows, a path carrying a drive
// volume (e.g. D:report.json) anchors at that drive's current working
// directory rather than the process working directory's drive.
func relativeBaseAndComponents(path string) (anchor string, prefix []string, err error) {
	if volume := filepath.VolumeName(path); volume != "" {
		driveCwd, err := driveWorkingDir(volume)
		if err != nil {
			return "", nil, err
		}
		return driveCwd, splitPath(driveCwd), nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", nil, err
	}
	// On Windows, \reports\fleet.json starts at the root of the current
	// drive: only the volume comes from the working directory. Otherwise the
	// components are concatenated rather than the paths, because
	// filepath.Join would clean the result and undo the very distinction
	// this function exists to preserve.
	if rootedOnCurrentVolume(path) {
		return cwd, nil, nil
	}
	return cwd, splitPath(cwd), nil
}

// rootedOnCurrentVolume reports whether path names the root of the current
// volume without saying which volume, as \reports\fleet.json does on Windows.
// Elsewhere such a path is absolute and never reaches here.
func rootedOnCurrentVolume(path string) bool {
	return filepath.VolumeName(path) == "" && path != "" && os.IsPathSeparator(path[0])
}

// splitPath breaks path into its components, dropping the leading root and any
// empty segments left by repeated or trailing separators.
func splitPath(path string) []string {
	trimmed := strings.TrimPrefix(path, filepath.VolumeName(path))
	return strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '/' || r == filepath.Separator
	})
}

// collapseDotDot lexically resolves "." and ".." segments, discarding leading
// ".." segments so paths stay anchored at the volume root.
func collapseDotDot(components []string) []string {
	collapsed := make([]string, 0, len(components))
	for _, component := range components {
		switch component {
		case ".", "":
			continue
		case "..":
			if len(collapsed) > 0 {
				collapsed = collapsed[:len(collapsed)-1]
			}
		default:
			collapsed = append(collapsed, component)
		}
	}
	return collapsed
}

// rootOf returns the anchor a walk over path starts from: the volume name plus
// separator on Windows, and the separator elsewhere.
func rootOf(path string) string {
	if volume := filepath.VolumeName(path); volume != "" {
		return volume + string(os.PathSeparator)
	}
	return string(os.PathSeparator)
}

// fleetScan runs run once for every context in baseScanInfo.KubeContexts,
// sequentially, writing one report per context and, when --fleet-report is
// set, one combined fleet.FleetReport across all of them afterwards.
//
// The per-context behaviour is unchanged by the fleet report. Each context's
// own file is still written by its runner, a failing context still does not
// stop the ones after it, and the returned error still reflects whether any
// context failed, so the exit code a CI job sees is the same with or without
// --fleet-report. Failing to write the fleet report is reported through the
// same error, since a run that scanned everything but could not save the
// result it was asked for has not done what was asked.
// fleetReportWriter is the destination writer for the interactive terminal summary.
// When nil, the summary writes to os.Stdout at print time, preserving stdout redirection.
var fleetReportWriter io.Writer

// SetFleetReportWriter sets the destination writer for the interactive terminal
// summary. Pass nil to restore writing to os.Stdout at print time.
func SetFleetReportWriter(w io.Writer) {
	fleetReportWriter = w
}

func fleetScan(baseScanInfo cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier, run fleetRunner) error {
	outputPaths, err := validateFleetScanInvocation(&baseScanInfo)
	if err != nil {
		return err
	}

	// Per-cluster results are only retained when a fleet report was asked for.
	// A plain --kube-contexts run keeps its memory profile: each context's
	// results are released as soon as that context is done, exactly as before.
	wantFleetReport := fleetReportRequested(baseScanInfo.FleetReport)
	statusOnly := baseScanInfo.FleetChildStatusOnly
	if statusOnly && (baseScanInfo.FleetChildResult == "" || len(baseScanInfo.KubeContexts) != 1 || baseScanInfo.KubeContextParallel > 1 || wantFleetReport) {
		return errors.New("status-only child results require one in-process context and a child-result path")
	}
	keepClusters := wantFleetReport || (baseScanInfo.FleetChildResult != "" && !statusOnly)
	var childStatus fleetChildStatus

	var failed []string
	incomplete := false
	var clusters []fleet.ClusterResult
	if keepClusters {
		clusters = make([]fleet.ClusterResult, 0, len(baseScanInfo.KubeContexts))
	}
	var outcomes []fleetOutcome
	if baseScanInfo.KubeContextParallel > 1 {
		outcomes = scanFleetInProcesses(ks.Context(), &baseScanInfo, outputPaths)
	}
	for i, kubeContext := range baseScanInfo.KubeContexts {
		var outcome fleetOutcome
		if outcomes != nil {
			outcome = outcomes[i]
		} else {
			outputPath := outputPaths[kubeContext]
			logger.L().Info("fleet scan: scanning context", helpers.String("context", kubeContext), helpers.String("output", outputPath))
			results, elapsed, attempts, err := scanFleetContext(kubeContext, outputPath, &baseScanInfo, ks, policyIdentifiers, run)
			outcome = fleetOutcome{scanned: results != nil, attempts: attempts, err: err}
			if keepClusters {
				outcome.cluster = newClusterResult(kubeContext, results, err, elapsed)
				outcome.cluster.Attempts = attempts
			} else if statusOnly {
				childStatus = fleetChildStatus{kubeContext, clusterResultStatus(results, err), attempts}
			}
		}
		attempts, err := outcome.attempts, outcome.err

		if keepClusters {
			clusters = append(clusters, outcome.cluster)
		}

		if err != nil {
			if attempts > 1 {
				err = fmt.Errorf("%w (after %d attempts)", err, attempts)
			}
			if !outcome.scanned || !isGateFailure(err) {
				incomplete = true
			}
			failed = append(failed, fmt.Sprintf("%s: %s", kubeContext, err))
			logger.L().Error("fleet scan: context failed", helpers.String("context", kubeContext), helpers.Error(err))
			continue
		}
		logger.L().Success("fleet scan: context completed", helpers.String("context", kubeContext))
	}

	if statusOnly {
		if err := writeFleetJSON(baseScanInfo.FleetChildResult, childStatus); err != nil {
			logger.L().Error("fleet scan: result for the parent not written", helpers.Error(err))
		}
	} else if baseScanInfo.FleetChildResult != "" {
		writeFleetChildResult(baseScanInfo.FleetChildResult, clusters)
	}

	var fleetReportErr error
	if wantFleetReport {
		report := fleet.FleetReport{
			Metadata: fleet.FleetMetadata{
				GeneratedAt:      time.Now().UTC(),
				KubescapeVersion: versioncheck.BuildNumber,
				Contexts:         baseScanInfo.KubeContexts,
			},
			Clusters: clusters,
			// --fail-coverage-below is the operator's own statement of the
			// coverage they are prepared to stand behind, so the rollup reuses
			// it rather than introducing a second, separate threshold that
			// could contradict it. Unset means no floor.
			Compliance:    fleet.BuildComplianceRollup(clusters, baseScanInfo.FailCoverageThreshold),
			ControlMatrix: fleet.BuildControlMatrix(clusters),
		}
		report.Divergence = fleet.BuildDivergence(report.ControlMatrix, baseScanInfo.ReferenceCluster)
		// Re-check after the per-context files exist so aliases created or
		// exposed during the scans are caught before publishing the fleet report.
		fleetReportErr = fleetReportAliasesPerContextReport(baseScanInfo.FleetReport, outputPaths, baseScanInfo.Formats(), baseScanInfo.ScanImages)
		if fleetReportErr == nil {
			fleetReportErr = writeFleetReport(baseScanInfo.FleetReport, &report)
		}
		if fleetReportErr == nil {
			logger.L().Success("fleet scan: fleet report written", helpers.String("output", baseScanInfo.FleetReport))
		} else {
			logger.L().Error("fleet scan: fleet report not written", helpers.String("output", baseScanInfo.FleetReport), helpers.Error(fleetReportErr))
		}

		// Printed whether or not the file was written. A run that scanned every
		// cluster and then failed to save the result should still tell the
		// operator what it found, and the summary is the only place they would
		// otherwise see it.
		w := fleetReportWriter
		if w == nil {
			w = os.Stdout
		}
		printerv2.PrintFleetReport(w, &report)
	}

	// The fleet report is not a context, so its failure is reported beside the
	// context tally rather than inside it. Folding it into the count would
	// print "1 of 1 context(s) failed" for a run in which the only context
	// succeeded.
	var runErr error
	switch {
	case len(failed) > 0 && fleetReportErr != nil:
		runErr = fmt.Errorf("fleet scan: %d of %d context(s) failed:\n%s\nfleet report: %w", len(failed), len(baseScanInfo.KubeContexts), strings.Join(failed, "\n"), fleetReportErr)
	case len(failed) > 0:
		runErr = fmt.Errorf("fleet scan: %d of %d context(s) failed:\n%s", len(failed), len(baseScanInfo.KubeContexts), strings.Join(failed, "\n"))
	case fleetReportErr != nil:
		runErr = fmt.Errorf("fleet scan: every context was scanned but the fleet report was not written: %w", fleetReportErr)
	default:
		return nil
	}
	// 1 when every cluster was scanned and only gates failed, 2 when a cluster could not be scanned or a report was not written.
	code := exitGateFailed
	if incomplete || fleetReportErr != nil {
		code = exitIncomplete
	}
	return &shared.ExitError{Code: code, Err: runErr}
}

// Exit codes of a fleet run that did not fully pass.
const (
	exitGateFailed = 1
	exitIncomplete = 2
)

// scanFleetContext scans one context, retrying while its API server never answers, up to KubeContextRetries more times.
// Each attempt gets a fresh clone of the settings, since a scan updates its own settings as it runs.
func scanFleetContext(kubeContext, outputPath string, baseScanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier, run fleetRunner) (results *resultshandling.ResultsHandler, elapsed time.Duration, attempts int, err error) {
	started := time.Now()
	// A run already stopped never starts the scan, so no attempt is counted.
	if err := ks.Context().Err(); err != nil {
		return nil, time.Since(started), 0, interruptedError{err: err}
	}
	for {
		attempts++
		results, _, err = runFleetContext(kubeContext, baseScanInfo.CloneForContext(kubeContext, outputPath), ks, policyIdentifiers, run)
		if results != nil || err == nil || failureStatus(err) != fleet.ClusterUnreachable || attempts > baseScanInfo.KubeContextRetries {
			return results, time.Since(started), attempts, err
		}

		delay := fleetRetryDelay(attempts)
		logger.L().Warning("fleet scan: context unreachable, retrying",
			helpers.String("context", kubeContext), helpers.Int("attempt", attempts),
			helpers.String("wait", delay.String()), helpers.Error(err))
		if !waitForRetry(ks.Context(), delay) {
			return results, time.Since(started), attempts, err
		}
	}
}

// fleetRetryDelay is the wait before retrying an unreachable cluster.
var fleetRetryDelay = retryDelay

// retryDelay is the wait before the given retry: 2s, then doubling, up to 30s.
func retryDelay(retry int) time.Duration {
	const first, ceiling = 2 * time.Second, 30 * time.Second
	delay := first
	for i := 1; i < retry && delay < ceiling; i++ {
		delay *= 2
	}
	return min(delay, ceiling)
}

// waitForRetry waits for delay and reports whether to try again, which is false as soon as the run is stopped.
func waitForRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

// runFleetContext scopes the Kubernetes context and timeout to one fleet
// iteration. The deferred cleanup satisfies EnterClusterContext's contract on
// normal returns, errors and panics without deferring across the whole loop.
func runFleetContext(kubeContext string, scanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier, run fleetRunner) (results *resultshandling.ResultsHandler, elapsed time.Duration, err error) {
	leave := cautils.EnterClusterContext(kubeContext)
	defer leave()

	ctx, cancel := deriveTimeoutContext(scanInfo, ks)
	defer cancel()

	started := time.Now()
	results, err = run(ctx, scanInfo, ks, policyIdentifiers)
	if err != nil && ctx.Err() != nil {
		err = interruptedError{err: err}
	}
	return results, time.Since(started), err
}

// interruptedError marks a context's error as coming from its run being
// stopped, by a signal or by --scan-timeout. The error alone cannot say so: a
// dial or response timeout matches context.DeadlineExceeded as well.
type interruptedError struct {
	err error
}

func (e interruptedError) Error() string { return e.err.Error() }

func (e interruptedError) Unwrap() error { return e.err }

// newClusterResult turns one context's outcome into the row the fleet report
// carries for it.
//
// Whether the cluster counts as scanned is decided by the results, not by the
// error. Every runner returns its results together with an error for a
// threshold breach, a coverage gate or baseline drift, and in all of those the
// cluster was measured. Classifying on the error alone would drop exactly the
// clusters an operator most needs to see, the ones that failed their gate,
// from the matrix, and leave them with no report and no cells.
//
// Only a run that produced nothing is classified by its error. A run that was
// interrupted, by a signal or a per-cluster --scan-timeout, learned nothing
// about the cluster, since the deadline says how long the operator was prepared
// to wait rather than anything about the cluster. A cluster whose API server
// never answered is unreachable. Anything else is an error, including a
// kubeconfig that could not be loaded and a server that answered and refused.
//
// The embedded report is the full one. --min-severity and --max-severity are
// output-only by design: HandleResults applies them for the printers and then
// restores the report, so that thresholds, coverage and telemetry all see the
// complete result. The fleet report sits on the same side of that line as the
// thresholds do, since an aggregate built from a narrowed view would compare
// clusters on whatever each run happened to be asked to display.
//
// Raw resources are dropped from the embedded report. Each context's own
// output file already carries them, and keeping every cluster's manifests
// resident until the last context finishes would make the fleet report's
// memory cost scale with the size of the fleet rather than with the size of
// its largest cluster. The summary and the per-resource results stay, which is
// what the aggregation reads.
func newClusterResult(kubeContext string, results *resultshandling.ResultsHandler, err error, elapsed time.Duration) fleet.ClusterResult {
	cluster := fleet.ClusterResult{
		ClusterID: kubeContext,
		Context:   kubeContext,
		Duration:  elapsed.String(),
		Status:    clusterResultStatus(results, err),
	}

	if cluster.Status != fleet.ClusterScanned {
		if err != nil {
			cluster.Error = err.Error()
		}
		return cluster
	}

	report := results.GetResults()
	report.Resources = nil

	score := results.GetComplianceScore()
	coverage := results.GetData().ScanCoverage

	cluster.Report = report
	cluster.ComplianceScore = &score
	cluster.Coverage = &coverage
	return cluster
}

// failureStatus classifies a context whose scan produced no results.
func clusterResultStatus(results *resultshandling.ResultsHandler, err error) fleet.ClusterScanStatus {
	if results != nil && results.GetData() != nil && results.GetData().Report != nil {
		return fleet.ClusterScanned
	}
	return failureStatus(err)
}

func failureStatus(err error) fleet.ClusterScanStatus {
	var interrupted interruptedError
	switch {
	case errors.As(err, &interrupted):
		return fleet.ClusterCancelled
	case clusterUnreachable(err):
		return fleet.ClusterUnreachable
	default:
		return fleet.ClusterError
	}
}

// clusterUnreachable reports whether err shows the API server never answered:
// every resource query failed, and each one on the network. Network failures
// elsewhere in a scan, such as downloading policies, say nothing about the
// cluster. A single answer to any query, even an empty list, a NotFound or a
// refusal, means the cluster was reached.
func clusterUnreachable(err error) bool {
	if !errors.Is(err, resourcehandler.ErrNoResourcesCollected) {
		return false
	}
	var answers interface{ APIServerAnswered() bool }
	if errors.As(err, &answers) && answers.APIServerAnswered() {
		return false
	}
	failures := failureBranches(err)
	for _, failure := range failures {
		if !networkFailure(failure) {
			return false
		}
	}
	return len(failures) > 0
}

// failureBranches returns the separate failures inside err: the errors joined by
// the first node that carries several, or err itself when none does.
func failureBranches(err error) []error {
	for node := err; node != nil; node = errors.Unwrap(node) {
		joined, ok := node.(interface{ Unwrap() []error })
		if !ok {
			continue
		}
		var branches []error
		for _, branch := range joined.Unwrap() {
			branches = append(branches, failureBranches(branch)...)
		}
		return branches
	}
	if err == nil {
		return nil
	}
	return []error{err}
}

// networkFailure reports whether a single failure got no answer from the API
// server: the name did not resolve, the connection could not be opened, or the
// request timed out before a response arrived. A timeout while reading a
// response body does not count, since the server had already answered; the
// HTTP client wraps only failures that happen before a response in url.Error.
func networkFailure(err error) bool {
	for node := err; node != nil; node = errors.Unwrap(node) {
		if opErr, ok := node.(*net.OpError); ok && opErr.Op == "dial" {
			return true
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr) && urlErr.Timeout()
}

// writeFleetReport serialises the report to path as indented JSON. The
// destination is replaced atomically only after the complete report has been
// encoded and flushed, so a failed write cannot destroy a previous good
// report or leave a truncated report that still looks like the latest run.
func writeFleetReport(path string, report *fleet.FleetReport) error {
	return writeFleetJSON(path, report)
}

func writeFleetJSON(path string, report any) error {
	// A discard sink has no report to publish. In particular, do not pass
	// it to the atomic writer, which would try to replace the device.
	if strings.TrimSpace(path) == os.DevNull {
		return nil
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode fleet report %q: %w", path, err)
	}
	data = append(data, '\n')
	if err := cautils.WriteFileAtomically(path, data, 0o644); err != nil {
		return fmt.Errorf("write fleet report %q: %w", path, err)
	}
	return nil
}

// perContextOutputPaths derives every context's own report path from the
// --output the user gave for the fleet as a whole, and rejects the whole
// batch up front if any two contexts would derive the same path. Two
// distinct context names can sanitize to the same string (e.g.
// "prod/us-east-1" and "prod_us-east-1" both become "prod_us-east-1"), which
// would otherwise make the second scan's report silently overwrite the
// first's - both scans "succeed" from fleetScan's point of view, so nothing
// would ever surface the clobbered report as an error. Failing fast here
// with the colliding context names named explicitly is far more useful than
// discovering it later from a report that doesn't match its own context.
func perContextOutputPaths(output string, kubeContexts, formats []string, scanImages bool) (map[string]string, error) {
	output = fleetOutputFile(output, formats)
	paths := make(map[string]string, len(kubeContexts))
	collisions := make(map[string][]string)   // comparison key -> contexts that derived it
	collisionPaths := make(map[string]string) // comparison key -> first original spelling

	for _, kubeContext := range kubeContexts {
		path, err := perContextOutputPath(output, kubeContext)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kubeContext, err)
		}
		// The printers add a format extension or a CSV companion suffix to
		// this name, so the bound has to cover what they write.
		// Hashing an overlong name can drop an extension it had, which makes
		// the printers append more, so measure again until the bound holds.
		reserved := 0
		for suffix := printerSuffixBytes(path, formats, scanImages); suffix > reserved; suffix = printerSuffixBytes(path, formats, scanImages) {
			reserved = suffix
			path, err = perContextOutputPathWithSuffix(output, kubeContext, reserved)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", kubeContext, err)
			}
		}
		paths[kubeContext] = path
		if path == os.DevNull {
			// Every context discarding to the same sink is what was asked
			// for, not the silent overwrite this check exists to catch.
			continue
		}
		// Keyed on what the printers actually write, so two contexts whose
		// --output paths differ only by an extension a format then appends,
		// such as "report.prod" and "report.prod.json" under --format json,
		// are still caught.
		for _, destination := range printerDestinations(path, formats, scanImages) {
			key := outputCollisionKey(destination)
			collisions[key] = append(collisions[key], kubeContext)
			if _, ok := collisionPaths[key]; !ok {
				collisionPaths[key] = destination // keep the first spelling for the error message
			}
		}
	}

	// printerDestinations already de-duplicates within one context, so a
	// context appears at most once under any destination.
	var conflicts []string
	for path, contexts := range collisions {
		if len(contexts) > 1 {
			conflicts = append(conflicts, fmt.Sprintf("%s -> %s", strings.Join(contexts, ", "), collisionPaths[path]))
		}
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return nil, fmt.Errorf("--kube-contexts: %d context(s) derive a colliding --output path with another context, so their reports would silently overwrite each other:\n%s", len(conflicts), strings.Join(conflicts, "\n"))
	}

	return paths, nil
}

// printerSuffixBytes returns how many bytes the longest file name the printers
// write for path has beyond path's own name.
func printerSuffixBytes(path string, formats []string, scanImages bool) int {
	own := len(filepath.Base(path))
	suffix := 0
	for _, destination := range printerDestinations(path, formats, scanImages) {
		if extra := len(filepath.Base(destination)) - own; extra > suffix {
			suffix = extra
		}
	}
	return suffix
}

// outputCollisionKey is the form two report paths are compared in. Case and
// Unicode composition are folded, because the default filesystems on Windows
// and macOS open the same file for names that differ only in those, so
// "REPORT.prod.json" there replaces "report.prod.json".
func outputCollisionKey(path string) string {
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(path)))
}

// fleetOutputFile gives an --output that names a directory (a trailing
// separator, or a last element of "." or "..") the file name a scan of one
// context writes inside it, as printer.ResolveOutputFile does, so each
// context's report is named after that file: --output reports/ gives
// reports/report.<context>.json. Without it the context goes into an empty file
// name, and every report is a hidden file such as reports/.<context>.json.
func fleetOutputFile(output string, formats []string) string {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || trimmed == os.DevNull {
		return output
	}
	format := ""
	if len(formats) > 0 {
		format = formats[0]
	}
	base := printer.DefaultBaseNameForFormat(format)
	if os.IsPathSeparator(trimmed[len(trimmed)-1]) {
		return trimmed + base
	}
	if last := filepath.Base(trimmed); last == "." || last == ".." {
		return trimmed + string(filepath.Separator) + base
	}
	return output
}

// perContextOutputPath derives context's own report path from the
// --output the user gave for the fleet as a whole, by inserting a
// filesystem-safe form of context before the final extension: report.json +
// "kind-fleet-test-a" -> report.kind-fleet-test-a.json. Path separators
// retain their existing underscore mapping. Windows-invalid characters,
// control characters, percent signs, and trailing dots and spaces are
// escaped to preserve distinguishable report names. Callers scanning a batch of
// contexts should use perContextOutputPaths instead, which also rejects
// collisions between two different contexts' derived paths.
func perContextOutputPath(output, kubeContext string) (string, error) {
	return perContextOutputPathWithSuffix(output, kubeContext, 0)
}

// perContextOutputPathWithSuffix is perContextOutputPath for a report whose
// printer appends suffix more bytes to the file name, as a format extension
// or the CSV image companion does. They count toward the filename limit.
func perContextOutputPathWithSuffix(output, kubeContext string, suffix int) (string, error) {
	if strings.TrimSpace(kubeContext) == "" {
		return "", fmt.Errorf("empty kube context name")
	}

	// The discard sink carries no per-context identity to insert: it is not a
	// report the user will come back and read, it is a request to throw every
	// context's report away. printer.ResolveOutputFile hands os.DevNull back
	// untouched for exactly that reason, so deriving "/dev/null.<context>"
	// here turns a working single-context invocation into a write into /dev.
	if strings.TrimSpace(output) == os.DevNull {
		return os.DevNull, nil
	}

	// Preserve the existing path-separator mapping, but escape newly
	// sanitized characters instead of collapsing them into underscores.
	// Escape the percent marker itself so literal escape sequences cannot
	// collide with encoded characters in a separate fleet invocation.
	trailingStart := len(strings.TrimRight(kubeContext, ". "))
	var encoded strings.Builder
	for i, r := range kubeContext {
		switch {
		case r == '/' || r == '\\':
			encoded.WriteByte('_')
		case r < 32 || strings.ContainsRune(`<>:"|?*%`, r):
			fmt.Fprintf(&encoded, "%%%02x", r)
		case i >= trailingStart && (r == '.' || r == ' '):
			fmt.Fprintf(&encoded, "%%%02x", r)
		default:
			encoded.WriteRune(r)
		}
	}
	sanitized := encoded.String()

	dir, base := filepath.Split(output)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	// Bound the complete filename component, not just the encoded context.
	// A 255-byte budget also conservatively bounds Windows UTF-16 components.
	const maxFilenameBytes = 255

	if len(stem)+1+len(sanitized)+len(ext)+suffix > maxFilenameBytes {
		// Use the original context for a stable, collision-resistant identity.
		// "%h" cannot occur in a normally encoded context because literal
		// percent characters are escaped and encoded bytes use hexadecimal.
		digest := sha256.Sum256([]byte(kubeContext))
		sanitized = fmt.Sprintf("%%h%x", digest)

		if len(stem)+1+len(sanitized)+len(ext)+suffix > maxFilenameBytes {
			return "", fmt.Errorf(
				"output filename %q leaves insufficient space for a bounded per-context report filename (maximum %d bytes); use a shorter output basename",
				base, maxFilenameBytes,
			)
		}
	}

	return filepath.Join(dir, stem+"."+sanitized+ext), nil
}
