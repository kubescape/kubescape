package lsp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// defaultDebounce is how long after the last save a scan starts.
const defaultDebounce = 500 * time.Millisecond

// docTarget tracks the version and open lifecycle generation of a document at the
// time a scan is scheduled.
type docTarget struct {
	version int32
	openID  uint64
}

// coordinator turns saves into scans, and scans into published diagnostics.
//
// One goroutine owns all of it: it waits for a save, waits for the saves to stop
// (the debounce), scans, and publishes. So scans never overlap, results are never
// published out of order, and the only goroutine this starts ends with stop.
//
// A save makes the scan in progress, if any, obsolete: it is cancelled, and a
// result is published only if no save has been made since the scan started (its
// generation is still current), the scan completed, and, for each document, the
// document is still open at the version it had when the scan was scheduled. A
// scan that was cancelled, failed or could not evaluate everything publishes
// nothing, and so clears nothing: an absent finding proves nothing then.
type coordinator struct {
	debounce time.Duration
	scan     func(ctx context.Context, paths []string) (scanFindings, error)
	docs     *documentStore
	publish  func(ctx context.Context, params *protocol.PublishDiagnosticsParams) error
	// notify shows the user a message; nil shows nothing. A failed scan is
	// reported through it, so that an editor showing no findings is not taken
	// for a clean scan.
	notify func(ctx context.Context, params *protocol.ShowMessageParams) error
	// lastFailure is the error last reported, so the same failure is shown once,
	// not on every save, until a scan succeeds. Only the run goroutine uses it.
	lastFailure string
	// lastReportErr is the report-serialization error last reported when a
	// scanner retained diagnostics without a finalized report.
	lastReportErr string
	// registeredRoots are all workspace folders currently registered by the
	// client (including nested children); roots is derived from registeredRoots
	// via dedupeRoots so overlapping folders are never scanned twice while a
	// nested child survives removal of its parent.
	registeredRoots []string
	roots           []string

	mu          sync.Mutex
	generation  uint64
	cancelScan  context.CancelFunc   // of the scan in progress, if any
	saves       map[string]docTarget // version and lifecycle at each document's latest save, by pathKey
	activeSaves map[string]docTarget // saves consumed by the scan currently in flight
	wake        chan struct{}        // capacity one: a save signals without blocking

	// pubMu orders publishing with a document's close: nothing is published for a
	// document after the empty list that closed it. It also guards cached
	// per-document findings used by hover and codeAction.
	pubMu          sync.Mutex
	published      map[string]struct{}           // documents that have a non-empty list published
	cachedFindings map[string]cachedFileFindings // latest findings by pathKey

	scanOnChange            bool
	exceptionsPath          string
	beforeExpectedHook      func() // test hook invoked before building expected targets
	beforeWatcherAttachHook func() // test hook invoked before initial exceptions watch attaches

	wg sync.WaitGroup
}

type cachedFileFindings struct {
	target   docTarget
	findings []fileFinding
	// Retain unresolved diagnostics for display only. They do not belong to
	// the current report and must not be used for hover or automatic fixes.
	unresolved  []fileFinding
	reportBytes []byte
}

func newCoordinator(docs *documentStore, roots []string, scan func(context.Context, []string) (scanFindings, error), publish func(context.Context, *protocol.PublishDiagnosticsParams) error) *coordinator {
	registered := dedupeExactRoots(roots)
	return &coordinator{
		debounce:        defaultDebounce,
		scan:            scan,
		docs:            docs,
		publish:         publish,
		registeredRoots: registered,
		roots:           dedupeRoots(registered),
		saves:           make(map[string]docTarget),
		wake:            make(chan struct{}, 1),
		published:       make(map[string]struct{}),
		cachedFindings:  make(map[string]cachedFileFindings),
	}
}

// start runs the coordinator until ctx ends.
func (c *coordinator) start(ctx context.Context) {
	var watcherReady chan struct{}
	if c.exceptionsPath != "" {
		path := c.exceptionsPath
		beforeAttach := c.beforeWatcherAttachHook
		watcherReady = make(chan struct{})
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			watchExceptionsFileWithHooks(ctx, path, beforeAttach, func() {
				close(watcherReady)
			}, c.exceptionsChanged, nil)
		}()
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		// Gate scans on initial exceptions-watcher attachment so an external
		// policy write during startup cannot slip between a first scan and
		// watcher.Add and leave stale diagnostics published indefinitely.
		if watcherReady != nil {
			select {
			case <-watcherReady:
			case <-ctx.Done():
				return
			}
		}
		c.run(ctx)
	}()
}

// stop waits for the coordinator to end, after the context given to start has.
func (c *coordinator) stop() { c.wg.Wait() }

// saved records the document as it was at save time and schedules a scan.
func (c *coordinator) saved(d document) {
	c.scheduleDoc(d)
}

// changed schedules a scan for an unsaved buffer when scan-on-change is enabled.
func (c *coordinator) changed(d document) {
	if !c.scanOnChange {
		return
	}
	c.scheduleDoc(d)
}

// exceptionsChanged schedules a workspace rescan after the configured
// exceptions file is created, modified, or deleted so open documents reflect
// the updated exceptions immediately.
func (c *coordinator) exceptionsChanged() {
	if len(c.docs.snapshot()) == 0 {
		return
	}
	c.mu.Lock()
	c.generation++
	if c.cancelScan != nil {
		c.cancelScan()
		for k, target := range c.activeSaves {
			if _, exists := c.saves[k]; !exists {
				c.saves[k] = target
			}
		}
	}
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// diskMismatch invalidates cached findings and pending disk saves when a
// didSave without text finds different content on disk than in the editor
// buffer, requeues any unrelated in-flight saves that were cancelled, and
// triggers an overlay scan when scanOnChange is enabled.
func (c *coordinator) diskMismatch(d document) {
	key := pathKey(d.path)
	c.pubMu.Lock()
	delete(c.cachedFindings, key)

	c.mu.Lock()
	c.generation++
	delete(c.saves, key)
	delete(c.activeSaves, key)
	requeued := false
	if c.cancelScan != nil {
		c.cancelScan()
		for k, target := range c.activeSaves {
			if k == key {
				continue
			}
			if _, exists := c.saves[k]; !exists {
				c.saves[k] = target
				requeued = true
			}
		}
	}
	c.mu.Unlock()
	c.pubMu.Unlock()

	if requeued {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
	if c.scanOnChange {
		c.scheduleDoc(d)
	}
}

func (c *coordinator) scheduleDoc(d document) {
	c.mu.Lock()
	c.generation++
	c.saves[pathKey(d.path)] = docTarget{version: d.version, openID: d.openID}
	if c.cancelScan != nil {
		c.cancelScan() // obsolete: its result will not be published
	}
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default: // a scan is already due
	}
}

// closed clears the diagnostics of a document that was closed. It does not
// touch scans in progress: the other documents' results are still wanted, and
// the closed document is no longer published to.
func (c *coordinator) closed(d document) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	delete(c.published, pathKey(d.path))
	delete(c.cachedFindings, pathKey(d.path))
	c.send(context.Background(), &protocol.PublishDiagnosticsParams{URI: uri.URI(d.uri), Diagnostics: []protocol.Diagnostic{}})
}

func (c *coordinator) findingsFor(path string, openID uint64, version int32) ([]fileFinding, bool) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	entry, ok := c.cachedFindings[pathKey(path)]
	if !ok || entry.target.openID != openID || entry.target.version != version {
		return nil, false
	}
	return slices.Clone(entry.findings), true
}

func (c *coordinator) codeActionContext(path string, openID uint64, version int32) ([]fileFinding, []byte, bool) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	entry, ok := c.cachedFindings[pathKey(path)]
	if !ok || entry.target.openID != openID || entry.target.version != version {
		return nil, nil, false
	}
	return slices.Clone(entry.findings), entry.reportBytes, true
}

func (c *coordinator) currentRoots() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.roots)
}

func (c *coordinator) updateRoots(added, removed []string) {
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	removedKeys := make(map[string]struct{}, len(removed))
	for _, r := range removed {
		removedKeys[canonicalKey(r)] = struct{}{}
	}
	c.mu.Lock()
	var nextRegistered []string
	seen := make(map[string]struct{}, len(c.registeredRoots)+len(added))
	for _, existingRoot := range c.registeredRoots {
		k := canonicalKey(existingRoot)
		if _, drop := removedKeys[k]; drop {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		nextRegistered = append(nextRegistered, existingRoot)
	}
	for _, add := range added {
		cleaned := filepath.Clean(add)
		k := canonicalKey(cleaned)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		nextRegistered = append(nextRegistered, cleaned)
	}
	c.registeredRoots = nextRegistered
	deduped := dedupeRoots(nextRegistered)
	rootsChanged := !slices.Equal(c.roots, deduped)
	if rootsChanged {
		c.roots = deduped
		c.generation++
		if c.cancelScan != nil {
			c.cancelScan()
		}
	}
	c.mu.Unlock()
	if !rootsChanged {
		return
	}
	c.clearOutOfScope(context.Background())
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// clearOutOfScope clears cached findings and publishes empty diagnostics for
// open documents that are no longer covered by any registered workspace root.
func (c *coordinator) clearOutOfScope(ctx context.Context) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	roots := c.currentRoots()
	if len(roots) == 0 {
		return
	}
	for _, d := range c.docs.snapshot() {
		if inRoots(roots, d.path) {
			continue
		}
		key := pathKey(d.path)
		_, had := c.published[key]
		delete(c.published, key)
		delete(c.cachedFindings, key)
		if had {
			c.send(ctx, &protocol.PublishDiagnosticsParams{
				URI:         uri.URI(d.uri),
				Diagnostics: []protocol.Diagnostic{},
			})
		}
	}
}

func (c *coordinator) rootFor(path string) string {
	for _, root := range c.currentRoots() {
		if within(root, path) {
			return root
		}
	}
	return filepath.Dir(path)
}

func (c *coordinator) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		}
		if !c.settle(ctx) {
			return
		}
		c.scanOnce(ctx)
	}
}

// settle waits until no save has been made for the debounce period. It reports
// false if ctx ended first.
func (c *coordinator) settle(ctx context.Context) bool {
	timer := time.NewTimer(c.debounce)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-c.wake:
			timer.Reset(c.debounce)
		case <-timer.C:
			return true
		}
	}
}

// scanOnce scans for the saves made so far, and publishes the result if it is
// still wanted.
func (c *coordinator) scanOnce(ctx context.Context) {
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	c.mu.Lock()
	generation := c.generation
	roots := slices.Clone(c.roots)
	c.cancelScan = cancel
	saves := c.saves
	c.activeSaves = make(map[string]docTarget, len(saves))
	for k, v := range saves {
		c.activeSaves[k] = v
	}
	c.saves = make(map[string]docTarget)
	c.mu.Unlock()

	if c.beforeExpectedHook != nil {
		c.beforeExpectedHook()
	}

	// The versions the result will be for: a clean document's, as of the scan's
	// scheduling. A document with unsaved changes is not what is on disk, so it
	// is left as it is. Keyed by pathKey so multiple open documents pointing to
	// the same file (such as symlinks) do not collide.
	docs := c.docs.snapshot()
	expected := make(map[string]docTarget)
	var paths []string
	for _, d := range docs {
		paths = append(paths, d.path)
		if saved, ok := saves[pathKey(d.path)]; ok && saved.openID == d.openID {
			expected[pathKey(d.path)] = saved
		} else if len(roots) > 0 {
			if !d.dirty || c.scanOnChange {
				expected[pathKey(d.path)] = docTarget{version: d.version, openID: d.openID}
			}
		} else if c.scanOnChange {
			if d.dirty || fileExists(d.path) {
				expected[pathKey(d.path)] = docTarget{version: d.version, openID: d.openID}
			}
		} else if !d.dirty && fileExists(d.path) {
			expected[pathKey(d.path)] = docTarget{version: d.version, openID: d.openID}
		}
	}
	scanPaths := roots
	if len(scanPaths) == 0 {
		scanPaths = existing(paths)
	}
	if len(scanPaths) == 0 && (!c.scanOnChange || len(docs) == 0) {
		c.mu.Lock()
		c.cancelScan = nil
		c.activeSaves = nil
		c.mu.Unlock()
		return
	}

	var (
		findings scanFindings
		err      error
	)
	if c.scanOnChange {
		findings, err = scanWithDirtyOverlay(scanCtx, c.scan, roots, docs)
	} else {
		findings, err = c.scan(scanCtx, scanPaths)
	}

	c.mu.Lock()
	c.cancelScan = nil
	c.activeSaves = nil
	current := c.generation == generation && scanCtx.Err() == nil
	c.mu.Unlock()
	if err != nil {
		if scanCtx.Err() == nil { // not a cancellation, which is routine
			logger.L().Ctx(ctx).Warning("the scan failed; the diagnostics are left as they were", helpers.Error(err))
			c.reportFailure(ctx, err)
		}
		return
	}
	c.lastFailure = ""
	if !current || !findings.complete {
		return
	}
	c.apply(ctx, generation, findings, expected)
	if len(findings.findings) > 0 && findings.reportErr != nil {
		c.reportSerializationFailure(ctx, findings.reportErr)
	} else if len(findings.reportBytes) > 0 {
		c.lastReportErr = ""
	}
}

// A missing namespace leaves prior findings for that control unresolved.
// A fresh result for the same resource and control always takes precedence.
func (previous cachedFileFindings) unresolvedFor(target docTarget, scan scanFindings, current []fileFinding) []fileFinding {
	if len(scan.missingNamespaceControls) == 0 || previous.target != target {
		return nil
	}
	confirmed := make(map[resourceControl]bool, len(current))
	for _, f := range current {
		confirmed[resourceControl{f.ResourceID, f.ControlID}] = true
	}
	var keep []fileFinding
	for _, list := range [][]fileFinding{previous.findings, previous.unresolved} {
		for _, f := range list {
			key := resourceControl{f.ResourceID, f.ControlID}
			if slices.Contains(scan.missingNamespaceControls, f.ControlID) && !confirmed[key] && !scan.namespacePasses[key] {
				keep = append(keep, f)
			}
		}
	}
	return keep
}

// sameManifestFile avoids applying a case-folded refusal to a distinct file.
func sameManifestFile(a, b string) bool {
	if canonical(a) == canonical(b) {
		return true
	}
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

// apply publishes the findings for the open documents in scope.
func (c *coordinator) apply(ctx context.Context, generation uint64, findings scanFindings, expected map[string]docTarget) {
	type diagnosticEntry struct {
		path        string
		diagnostics []protocol.Diagnostic
	}
	type findingEntry struct {
		path     string
		findings []fileFinding
	}
	byFile := make(map[string][]diagnosticEntry, len(findings.byFile))
	for path, ds := range findings.byFile {
		key := canonicalKey(path)
		byFile[key] = append(byFile[key], diagnosticEntry{path, ds})
	}
	richByFile := make(map[string][]findingEntry, len(findings.findings))
	for path, fs := range findings.findings {
		key := canonicalKey(path)
		richByFile[key] = append(richByFile[key], findingEntry{path, fs})
	}
	unreliable := make(map[string]struct{}, len(findings.unreliable))
	for path := range findings.unreliable {
		unreliable[canonicalKey(path)] = struct{}{}
	}
	refused := make(map[string][]string, len(findings.refused))
	for path := range findings.refused {
		key := canonicalKey(path)
		refused[key] = append(refused[key], path)
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	for _, d := range c.docs.snapshot() {
		exp, scanned := expected[pathKey(d.path)]
		if !scanned || !c.inScope(d.path) {
			continue
		}
		canonical := canonicalKey(d.path)
		snapshotRefused := false
		for _, path := range refused[canonical] {
			if sameManifestFile(path, d.path) {
				snapshotRefused = true
				break
			}
		}
		if _, skip := unreliable[canonical]; !snapshotRefused && (skip || insideAny(findings.unreliable, d.path)) {
			continue
		}
		// Re-checked for each document, under the publishing lock: a save, or the
		// document's change or close, since the scan was scheduled ends it.
		c.mu.Lock()
		current := c.generation == generation
		c.mu.Unlock()
		if !current {
			return
		}
		if now, open := c.docs.get(d.path); !open || now.openID != exp.openID || now.version != exp.version {
			continue
		}
		var diagnostics []protocol.Diagnostic
		var richFindings []fileFinding
		for _, entry := range byFile[canonical] {
			if sameManifestFile(entry.path, d.path) {
				diagnostics = append(diagnostics, entry.diagnostics...)
			}
		}
		for _, entry := range richByFile[canonical] {
			if sameManifestFile(entry.path, d.path) {
				richFindings = append(richFindings, entry.findings...)
			}
		}

		var unresolved []fileFinding
		// A refused snapshot invalidates the old locations, even if a
		// control also lacks namespace context.
		if !snapshotRefused {
			unresolved = c.cachedFindings[pathKey(d.path)].unresolvedFor(exp, findings, richFindings)
		}
		if len(unresolved) > 0 {
			for _, f := range unresolved {
				diagnostics = append(diagnostics, f.Diagnostic)
			}
			sortDiagnostics(diagnostics)
		}
		_, had := c.published[pathKey(d.path)]
		if len(diagnostics) == 0 && !had {
			continue
		}
		if diagnostics == nil {
			diagnostics = []protocol.Diagnostic{}
		}
		if len(diagnostics) == 0 {
			delete(c.published, pathKey(d.path))
			delete(c.cachedFindings, pathKey(d.path))
		} else {
			c.published[pathKey(d.path)] = struct{}{}
			c.cachedFindings[pathKey(d.path)] = cachedFileFindings{
				target:      exp,
				findings:    richFindings,
				unresolved:  unresolved,
				reportBytes: findings.reportBytes,
			}
		}
		c.send(ctx, &protocol.PublishDiagnosticsParams{
			URI:         uri.URI(d.uri),
			Version:     protocol.NewOptional(exp.version),
			Diagnostics: diagnostics,
		})
	}
}

func (c *coordinator) send(ctx context.Context, params *protocol.PublishDiagnosticsParams) {
	if err := c.publish(ctx, params); err != nil && ctx.Err() == nil {
		logger.L().Ctx(ctx).Warning("could not publish diagnostics", helpers.String("uri", string(params.URI)), helpers.Error(err))
	}
}

// inScope reports whether a scan covered the document: it is below a workspace
// folder, or, with no folders, one of the documents scanned.
func (c *coordinator) inScope(path string) bool {
	roots := c.currentRoots()
	if len(roots) == 0 {
		return true
	}
	return inRoots(roots, path)
}

func inRoots(roots []string, path string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return within(root, path) })
}

func dedupeExactRoots(roots []string) []string {
	seen := make(map[string]struct{}, len(roots))
	var out []string
	for _, r := range roots {
		cleaned := filepath.Clean(r)
		k := canonicalKey(cleaned)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, cleaned)
	}
	return out
}

// insideAny reports whether path is inside one of paths. A scan can skip a
// whole input, such as a workspace folder whose Kustomize build fails, and then
// nothing is known of any file in it. paths are keys (pathKey), lowercased on
// a case-insensitive file system, so both sides are compared as keys: made
// canonical first, so that symlinks resolve on the real spelling, then keyed.
func insideAny(paths map[string]struct{}, path string) bool {
	key := pathKey(canonical(path))
	for p := range paths {
		if below(pathKey(canonical(p)), key) {
			return true
		}
	}
	return false
}

// within reports whether path is root or below it.
func within(root, path string) bool {
	return below(canonical(root), canonical(path))
}

// below reports whether path is root or below it, as they are spelled.
func below(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

// dedupeRoots removes the workspace folders contained in another, and repeats,
// so that no part of the workspace is scanned twice.
func dedupeRoots(roots []string) []string {
	var out []string
	for i, root := range roots {
		keep := true
		for j, other := range roots {
			if i == j {
				continue
			}
			if within(other, root) && (!within(root, other) || j < i) {
				keep = false // inside another root, or a repeat of an earlier one
				break
			}
		}
		if keep {
			out = append(out, filepath.Clean(root))
		}
	}
	return out
}

// canonical resolves symlinks, so that a document's path and the one a scan
// reports compare equal. A file that is gone is resolved through its directory.
func canonical(path string) string {
	path = filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	dir, base := filepath.Split(path)
	if dir == "" || filepath.Clean(dir) == path {
		return path
	}
	return filepath.Join(canonical(dir), base)
}

func canonicalKey(path string) string { return pathKey(canonical(path)) }

// reportFailure tells the user that a scan failed, unless that failure was the
// last one reported.
func (c *coordinator) reportFailure(ctx context.Context, err error) {
	c.notifyOnce(ctx, &c.lastFailure, err, "Kubescape could not scan the workspace, so the findings shown may be out of date: ", "could not show the scan failure")
}

// reportSerializationFailure tells the user that diagnostics were published
// without quick fixes because the scanner could not supply a finalized report.
func (c *coordinator) reportSerializationFailure(ctx context.Context, err error) {
	c.notifyOnce(ctx, &c.lastReportErr, err, "Kubescape diagnostics are available, but quick fixes are unavailable because the scanner could not serialize the report: ", "could not show the quick-fix unavailability warning")
}

func (c *coordinator) notifyOnce(ctx context.Context, last *string, err error, prefix, logMsg string) {
	msg := err.Error()
	if c.notify == nil || msg == *last {
		return
	}
	params := &protocol.ShowMessageParams{
		Type:    protocol.MessageTypeWarning,
		Message: prefix + msg,
	}
	if nerr := c.notify(ctx, params); nerr != nil {
		// Not recorded as shown, so the next scan tries again.
		if ctx.Err() == nil {
			logger.L().Ctx(ctx).Warning(logMsg, helpers.Error(nerr))
		}
		return
	}
	*last = msg
}
