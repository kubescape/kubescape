package lsp

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

const diagnosticSource = "kubescape"

// severityOf maps a control's score factor to a diagnostic severity: critical and
// high controls are errors, medium ones warnings, and everything else
// information. The thresholds are the ones Kubescape's severities use
// (apis.ControlSeverityToInt), so an editor agrees with the CLI.
func severityOf(scoreFactor float32) protocol.DiagnosticSeverity {
	switch apis.ControlSeverityToInt(scoreFactor) {
	case apis.SeverityCritical, apis.SeverityHigh:
		return protocol.DiagnosticSeverityError
	case apis.SeverityMedium:
		return protocol.DiagnosticSeverityWarning
	default:
		return protocol.DiagnosticSeverityInformation
	}
}

// fileFinding pairs a published Diagnostic with the Kubescape control and
// resource metadata needed by hover and quick-fix code actions.
type fileFinding struct {
	Diagnostic        protocol.Diagnostic
	ControlID         string
	ControlName       string
	Severity          string
	ScoreFactor       float32
	Remediation       string
	DocsURL           string
	ResourceID        string
	localPath         string
	ResourceKind      string
	ResourceName      string
	ResourceNamespace string
	DocumentIndex     int
	HasDocumentIndex  bool
	// FailedPaths and FixPaths are for display: an RBAC subject's paths are
	// relative to the manifests they are in. The fix planner reads the original
	// evidence from the report instead.
	FailedPaths []string
	FixPaths    []string
	// RBACSubject is true for a subject the scan built from a binding, which has
	// one finding per binding.
	RBACSubject bool
}

type resourceControl struct{ resource, control, localPath string }

// LocalWorkload.GetID hashes the path. Keep it separate so dirty overlays
// can remap a staged Kustomize directory back to its workspace location.
func diagnosticIdentity(resource workloadinterface.IMetadata, id string) (string, string) {
	if local, ok := resource.(*localworkload.LocalWorkload); ok {
		path := local.GetPath()
		// Overlays map staged directories to canonical workspace paths.
		// Use the same spelling on disk, including Windows short names.
		if filepath.IsAbs(path) {
			path = canonical(path)
		}
		return local.BaseObject.GetID(), path
	}
	return id, ""
}

// scanFindings is what one scan says about the files it read.
type scanFindings struct {
	// byFile holds the diagnostics of each file with findings, by path.
	byFile map[string][]protocol.Diagnostic
	// findings holds rich metadata for each diagnostic, by path.
	findings map[string][]fileFinding
	// unreliable holds the files whose findings could not be placed or whose
	// manifest the scan could not load. What is known of them is kept as it is.
	unreliable map[string]struct{}
	// refused holds files whose scanned findings have unsafe snapshot locations.
	refused map[string]struct{}
	// complete is false when the scan could not evaluate everything it was asked
	// to, so the absence of a finding proves nothing.
	complete bool
	// Only a resource/control pair with an unknown verdict can retain a
	// diagnostic from the last successful scan of this document.
	namespaceUnknown map[resourceControl]bool
	// reportBytes holds the serialized PostureReport for on-demand quick-fix
	// planning without touching disk.
	reportBytes []byte
	// reportErr records why reportBytes could not be produced (for example,
	// when a custom Scanner returns a ScanResult without a finalizer).
	reportErr error
}

// findingsOf converts a scan's result into diagnostics by file.
func findingsOf(session *cautils.OPASessionObj, coverage cautils.ScanCoverage) scanFindings {
	out := scanFindings{
		byFile:     make(map[string][]protocol.Diagnostic),
		findings:   make(map[string][]fileFinding),
		unreliable: make(map[string]struct{}),
		complete:   !hasGlobalCoverageGap(coverage),
		refused:    make(map[string]struct{}),
	}
	for _, skipped := range coverage.SkippedManifests {
		out.unreliable[pathKey(skipped.Path)] = struct{}{}
	}
	if session == nil || session.Report == nil {
		return out
	}

	if len(coverage.MissingNamespaceControls) > 0 {
		out.namespaceUnknown = make(map[resourceControl]bool)
	}
	type manifestKey struct {
		path          string
		checkSnapshot bool
	}
	files := make(map[manifestKey]*manifest)
	for resourceID, result := range session.ResourcesResult {
		if out.namespaceUnknown != nil {
			for i := range result.AssociatedControls {
				ac := &result.AssociatedControls[i]
				if !slices.Contains(coverage.MissingNamespaceControls, ac.GetID()) {
					continue
				}
				status := cautils.ControlStatus(&session.Report.SummaryDetails, ac)
				if status.IsSkipped() && status.GetSubStatus() == apis.SubStatusUnknown {
					resource, _ := session.GetResource(resourceID)
					id, path := diagnosticIdentity(resource, resourceID)
					out.namespaceUnknown[resourceControl{id, ac.GetID(), path}] = true
				}
			}
		}
		if !cautils.ResourceStatus(&session.Report.SummaryDetails, &result).IsFailed() {
			continue
		}
		resource, _ := session.GetResource(resourceID)
		// An RBAC subject is built from its binding and has no source of its
		// own: it is reported in the binding's file, as the printers do.
		source, _ := cautils.ResolveResourceSource(resource, resourceID, session.ResourceSource)
		if source.RelativePath == "" {
			continue // not from a file: nothing to put a diagnostic on
		}
		root := source.Path
		if root == "" {
			continue
		}
		path := filepath.Join(root, source.RelativePath)
		key := manifestKey{path: path, checkSnapshot: cautils.IsPlainManifestSource(source) && session.ManifestDigests.Has(path)}
		file, ok := files[key]
		if !ok {
			var digests cautils.ManifestDigests
			if key.checkSnapshot {
				digests = session.ManifestDigests
			}
			file = loadManifest(path, digests)
			files[key] = file
		}
		if file.err != nil {
			if errors.Is(file.err, cautils.ErrManifestChanged) {
				if _, exists := out.refused[canonical(path)]; !exists {
					out.byFile[path] = append(out.byFile[path], protocol.Diagnostic{
						Severity: protocol.DiagnosticSeverityWarning,
						Source:   protocol.NewOptional(diagnosticSource),
						Message:  protocol.String("Manifest changed or its scan snapshot is unavailable; finding locations are unavailable. Scan again."),
					})
					out.refused[canonical(path)] = struct{}{}
				}
			} else {
				out.unreliable[pathKey(path)] = struct{}{}
			}
			continue
		}
		docIndex, hasDoc := documentIndex(resource)
		for _, toPin := range result.AssociatedControls {
			ac := toPin
			if !cautils.ControlStatus(&session.Report.SummaryDetails, &ac).IsFailed() {
				continue
			}
			ctl := session.Report.SummaryDetails.Controls.GetControl(reportsummary.EControlCriteriaID, ac.GetID())
			if ctl == nil {
				continue
			}
			evidence := cautils.EvidenceControl(&session.Report.SummaryDetails, ac)
			findingDoc, findingHasDoc := docIndex, hasDoc
			paths := printerv2.AssistedRemediationPathsToString(&evidence)
			if !hasDoc {
				// A subject's paths point into its binding's document.
				if subjectDoc, subjectPaths, ok := printerv2.RBACSubjectLocation(session, resourceID, paths); ok {
					findingDoc, findingHasDoc, paths = subjectDoc, true, subjectPaths
				}
			}
			pos := file.position(paths, findingDoc, findingHasDoc)
			diag := diagnosticFor(ctl, resource, pos)
			out.byFile[path] = append(out.byFile[path], diag)
			out.findings[path] = append(out.findings[path], buildFileFinding(diag, ctl, resource, &evidence, findingDoc, findingHasDoc))
		}
	}
	for path := range out.byFile {
		sortDiagnostics(out.byFile[path])
	}
	for path := range out.findings {
		sortFileFindings(out.findings[path])
	}
	if len(out.findings) > 0 {
		if raw, err := json.Marshal(session.Report); err == nil {
			out.reportBytes = raw
		}
	}
	return out
}

// Skipped files and controls with unknown namespaces are handled individually
// when publishing. Other gaps still make the entire scan unreliable.
func hasGlobalCoverageGap(coverage cautils.ScanCoverage) bool {
	coverage.MissingNamespaceControls = nil
	coverage.SkippedManifests = nil
	coverage.ComputeCoverageScore(coverage.TotalControls)
	return coverage.Degraded
}

func diagnosticFor(ctl reportsummary.IControlSummary, resource workloadinterface.IMetadata, pos protocol.Position) protocol.Diagnostic {
	message := ctl.GetName()
	if resource != nil {
		message += fmt.Sprintf(" (%s/%s)", resource.GetKind(), resource.GetName())
	}
	if remediation := strings.TrimSpace(ctl.GetRemediation()); remediation != "" {
		message += "\nRemediation: " + remediation
	}
	d := protocol.Diagnostic{
		// The resolver gives a start and no end, so the range is zero-width.
		Range:    protocol.Range{Start: pos, End: pos},
		Severity: severityOf(ctl.GetScoreFactor()),
		Code:     protocol.String(ctl.GetID()),
		Source:   protocol.NewOptional(diagnosticSource),
		Message:  protocol.String(message),
	}
	if link := cautils.GetControlLink(ctl.GetID()); link != "" {
		d.CodeDescription = protocol.CodeDescription{Href: uri.URI(link)}
	}
	return d
}

func severityName(scoreFactor float32) string {
	switch apis.ControlSeverityToInt(scoreFactor) {
	case apis.SeverityCritical:
		return "Critical"
	case apis.SeverityHigh:
		return "High"
	case apis.SeverityMedium:
		return "Medium"
	case apis.SeverityLow:
		return "Low"
	default:
		return "Unknown"
	}
}

func buildFileFinding(
	diag protocol.Diagnostic,
	ctl reportsummary.IControlSummary,
	resource workloadinterface.IMetadata,
	evidence *resourcesresults.ResourceAssociatedControl,
	docIndex int,
	hasDoc bool,
) fileFinding {
	f := fileFinding{
		Diagnostic:       diag,
		ControlID:        ctl.GetID(),
		ControlName:      ctl.GetName(),
		Severity:         severityName(ctl.GetScoreFactor()),
		ScoreFactor:      ctl.GetScoreFactor(),
		Remediation:      strings.TrimSpace(ctl.GetRemediation()),
		DocsURL:          cautils.GetControlLink(ctl.GetID()),
		DocumentIndex:    docIndex,
		HasDocumentIndex: hasDoc,
	}
	if resource != nil {
		f.ResourceID, f.localPath = diagnosticIdentity(resource, resource.GetID())
		f.ResourceKind = resource.GetKind()
		f.ResourceName = resource.GetName()
		f.ResourceNamespace = resource.GetNamespace()
		_, _, f.RBACSubject = cautils.RBACSubjectBinding(resource)
	}
	if evidence != nil {
		f.FailedPaths = printerv2.AssistedRemediationPathsToString(evidence)
		seenFix := make(map[string]struct{})
		for _, rule := range evidence.ResourceAssociatedRules {
			for _, p := range rule.Paths {
				if fp := strings.TrimSpace(p.FixPath.Path); fp != "" {
					if _, dup := seenFix[fp]; !dup {
						seenFix[fp] = struct{}{}
						f.FixPaths = append(f.FixPaths, fp)
					}
				}
			}
		}
		if f.RBACSubject {
			f.FailedPaths = subjectDisplayPaths(resource, f.FailedPaths)
			f.FixPaths = subjectDisplayPaths(resource, f.FixPaths)
		}
	}
	return f
}

// subjectDisplayPaths rewrites an RBAC subject's paths, relatedObjects[i].<path>,
// to paths that exist in a manifest. The finding is shown in the binding, so a
// path in the binding is written as it is there and comes first. A path in
// another object, the role, follows its kind and name, as the role can be in
// another document or file. Any other path is kept as it is.
func subjectDisplayPaths(subject workloadinterface.IMetadata, paths []string) []string {
	vector, ok := subject.(*objectsenvelopes.RegoResponseVectorObject)
	if !ok {
		return paths
	}
	_, bindingIndex, ok := cautils.RBACSubjectBinding(subject)
	if !ok {
		return paths
	}
	related := vector.GetRelatedObjects()
	var inBinding, elsewhere []string
	for _, path := range paths {
		inner, found := strings.CutPrefix(path, "relatedObjects[")
		number, rest, cut := strings.Cut(inner, "].")
		index, err := strconv.Atoi(number)
		switch {
		case !found || !cut || err != nil || index < 0 || index >= len(related):
			elsewhere = append(elsewhere, path)
		case index == bindingIndex:
			inBinding = append(inBinding, rest)
		default:
			elsewhere = append(elsewhere, fmt.Sprintf("%s/%s: %s", related[index].GetKind(), related[index].GetName(), rest))
		}
	}
	return append(inBinding, elsewhere...)
}

// sortFileFindings mirrors sortDiagnostics so finding metadata stays aligned
// with published diagnostics.
func sortFileFindings(fs []fileFinding) {
	slices.SortStableFunc(fs, func(a, b fileFinding) int {
		return compareDiagnostics(a.Diagnostic, b.Diagnostic)
	})
}

// sortDiagnostics orders diagnostics by position, then code, then message, so
// that the same findings are always published in the same order.
func sortDiagnostics(ds []protocol.Diagnostic) {
	slices.SortStableFunc(ds, compareDiagnostics)
}

func compareDiagnostics(a, b protocol.Diagnostic) int {
	return cmp.Or(
		cmp.Compare(a.Range.Start.Line, b.Range.Start.Line),
		cmp.Compare(a.Range.Start.Character, b.Range.Start.Character),
		cmp.Compare(codeString(a), codeString(b)),
		cmp.Compare(messageString(a), messageString(b)),
	)
}

func codeString(d protocol.Diagnostic) string {
	if s, ok := d.Code.(protocol.String); ok {
		return string(s)
	}
	return ""
}

func messageString(d protocol.Diagnostic) string {
	if s, ok := d.Message.(protocol.String); ok {
		return string(s)
	}
	return ""
}

// manifest is a manifest file as it is on disk: its lines, to convert the
// resolver's positions, and the resolver.
type manifest struct {
	lines    []string
	resolver *locationresolver.PathLocationResolver
	err      error
}

// loadManifest reads path, which must be a regular file within the size limit
// the scanner uses for manifests.
func loadManifest(path string, digests cautils.ManifestDigests) *manifest {
	data, err := readBounded(path)
	if err != nil {
		return &manifest{err: err}
	}
	if err := digests.Check(path, data); err != nil {
		return &manifest{err: err}
	}
	raw := data
	// The resolver reads a UTF-16 file as UTF-8, so the lines and the columns
	// must be taken from the same text.
	if data, err = textencoding.DecodeUTF16(data); err != nil {
		return &manifest{err: err}
	}
	m := &manifest{lines: splitLines(string(data))}
	// A resolver that cannot be made leaves the diagnostics at the fallback
	// position: the findings are still real.
	m.resolver, _ = locationresolver.NewPathLocationResolverFromBytes(path, raw, locationresolver.IndexedByWorkload(cautils.WorkloadDocuments))
	return m
}

func readBounded(path string) ([]byte, error) {
	// Open nonblocking so a FIFO reaches the regular-file check below.
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	limit := filesizelimit.GetMaxFileSize()
	if info.Size() > limit {
		return nil, fmt.Errorf("%q exceeds the manifest size limit", path)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// splitLines splits on \n, \r\n and a lone \r, as YAML does.
func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

// position finds where a finding starts: the first failed path the control gives
// if the resolver can place it, else the resource's kind, else the start of the
// file. The fallbacks are real places in the right resource; the last is the
// documented position for a finding that cannot be placed at all.
func (m *manifest) position(paths []string, docIndex int, hasDoc bool) protocol.Position {
	if m.resolver == nil || !hasDoc {
		return protocol.Position{}
	}
	if len(paths) > 0 && paths[0] != "" {
		if loc, _ := m.resolver.ResolveLocation(paths[0], docIndex); loc.Line > 0 {
			return m.toPosition(loc)
		}
	}
	if loc, _ := m.resolver.ResolveLocation("kind", docIndex); loc.Line > 0 {
		return m.toPosition(loc)
	}
	return protocol.Position{}
}

// toPosition converts the resolver's location, whose line and column start at 1
// and whose column counts characters (runes) of the line, to an LSP position:
// zero-based, with the character counted in UTF-16 code units, the encoding LSP
// uses unless another is negotiated (none is). A location past the end of the
// file or line is clamped to it.
func (m *manifest) toPosition(loc locationresolver.Location) protocol.Position {
	if len(m.lines) == 0 {
		return protocol.Position{}
	}
	line := max(loc.Line-1, 0)
	if line >= len(m.lines) {
		line = len(m.lines) - 1
		return protocol.Position{Line: uint32(line), Character: utf16Len(m.lines[line])} //nolint:gosec // bounded by the file
	}
	return protocol.Position{Line: uint32(line), Character: utf16Offset(m.lines[line], loc.Column-1)} //nolint:gosec // bounded by the file
}

// utf16Offset is the length in UTF-16 code units of the first runes runes of
// line, or of all of it if it has fewer.
func utf16Offset(line string, runes int) uint32 {
	var units uint32
	for i := 0; i < len(line) && runes > 0; runes-- {
		r, size := utf8.DecodeRuneInString(line[i:])
		units += uint32(utf16.RuneLen(r)) //nolint:gosec // 1 or 2
		i += size
	}
	return units
}

func utf16Len(line string) uint32 { return utf16Offset(line, utf8.RuneCountInString(line)) }

// documentIndex is the position of the resource's document within its file. A
// local workload's path is "<file>:<index>"; the index follows the last colon,
// after any Windows drive letter's.
func documentIndex(resource any) (int, bool) {
	lw, ok := resource.(interface{ GetPath() string })
	if !ok {
		return 0, false
	}
	path := lw.GetPath()
	volume := filepath.VolumeName(path)
	rest := path[len(volume):]
	colon := strings.LastIndex(rest, ":")
	if colon < 0 {
		return 0, false
	}
	index, err := strconv.Atoi(rest[colon+1:])
	if err != nil || index < 0 {
		return 0, false
	}
	return index, true
}
