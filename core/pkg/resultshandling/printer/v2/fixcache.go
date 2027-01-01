package printer

import (
	"context"
	"slices"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/sergi/go-diff/diffmatchpatch"
)

// fixRegion is one replacement a fix produces: a region of the manifest and the
// text that replaces it.
type fixRegion struct {
	startLine   int
	startColumn int
	endLine     int
	endColumn   int
	text        string
}

// fixCacheKey identifies one yq expression applied to one manifest. Both halves
// matter: regions differ per file and per expression.
type fixCacheKey struct {
	path       string
	expression string
}

// readResult keeps a read with its error, so a failed read is answered from the
// cache rather than retried per finding.
type readResult struct {
	content string
	err     error
}

// fixReportCache memoizes the per-file work that report generation would
// otherwise repeat for every finding: the read, the location resolver, the
// decoded manifest that fix expressions are applied to, and the regions a fix
// expression produces. None of it depends on which finding asked,
// and every pass covers the whole file, so uncached the cost grew with resources
// times controls times file size. Report generation only reads, so a repeat
// lookup has the same answer. One cache per report.
type manifestResolverKey struct {
	path          string
	checkSnapshot bool
}

type fixReportCache struct {
	digests       cautils.ManifestDigests
	checkSnapshot bool
	reads         map[string]readResult
	resolvers     map[manifestResolverKey]*locationresolver.PathLocationResolver
	regions       map[fixCacheKey][]fixRegion
	prepared      map[string]*fixhandler.PreparedYAML
}

// scannedResource is one failed resource paired with the manifest it came from.
type scannedResource struct {
	resourceID string
	// relPath is the repository-relative path written to reports. The SARIF,
	// GitHub Actions and GitLab SAST printers store it with "/" separators,
	// which those formats expect on every OS.
	relPath string
	// absPath is the native filesystem path used to read the manifest.
	absPath string
	// isVirtual marks resources synthesized without a local manifest file (e.g. cluster scans).
	isVirtual bool
	// A private checkout is not bound to the checkout consuming the report.
	privateCheckout bool
}

// groupByManifest orders failed resources so every resource of one manifest is
// visited consecutively, which is what lets a cache serve a whole file and then
// be dropped. Held across the report instead, the caches would retain a decoded
// document tree per file, making memory proportional to everything scanned
// rather than to the largest file. Sorting also makes the report order
// deterministic, which map iteration was not.
func groupByManifest(resources []scannedResource) []scannedResource {
	ordered := slices.Clone(resources)
	slices.SortFunc(ordered, func(a, b scannedResource) int {
		if a.absPath != b.absPath {
			return strings.Compare(a.absPath, b.absPath)
		}
		return strings.Compare(a.resourceID, b.resourceID)
	})
	return ordered
}

// manifestCache keeps only the current file's work. Plain and rendered resources
// can share a path but require different snapshot checks.
type manifestCache struct {
	digests         cautils.ManifestDigests
	path            string
	plain, rendered *fixReportCache
}

func (m *manifestCache) forSource(path string, source reporthandling.Source) *fixReportCache {
	return m.get(path, cautils.IsPlainManifestSource(source) && m.digests.Has(path))
}

func (m *manifestCache) get(path string, checkSnapshot bool) *fixReportCache {
	if m.path != path {
		m.path, m.plain, m.rendered = path, nil, nil
	}
	cache := &m.rendered
	if checkSnapshot {
		cache = &m.plain
	}
	if *cache == nil {
		*cache = newFixReportCache()
		(*cache).digests = m.digests
		(*cache).checkSnapshot = checkSnapshot
	}
	return *cache
}

func newFixReportCache() *fixReportCache {
	return &fixReportCache{
		checkSnapshot: true,
		reads:         make(map[string]readResult),
		resolvers:     make(map[manifestResolverKey]*locationresolver.PathLocationResolver),
		regions:       make(map[fixCacheKey][]fixRegion),
		prepared:      make(map[string]*fixhandler.PreparedYAML),
	}
}

// fileString returns a manifest's content, reading it from disk on first use.
func (c *fixReportCache) fileString(path string) (string, error) {
	if cached, ok := c.reads[path]; ok {
		return cached.content, cached.err
	}

	content, err := fixhandler.GetFileString(path)
	if err == nil && c.checkSnapshot {
		if err = c.digests.Check(path, []byte(content)); err != nil {
			content = ""
		}
	}
	if err != nil {
		logger.L().Debug("failed to access "+path, helpers.Error(err))
	}
	c.reads[path] = readResult{content: content, err: err}
	return content, err
}

// locationResolver returns a manifest's location resolver, building it on first
// use. One per file is enough: it decodes every document up front and selects
// between them by index, so it is the file's resolver, not a resource's. format
// only names the output format in the warning. A failure caches a nil resolver,
// which resolveFixLocation already reads as "fall back to line 1".
func (c *fixReportCache) locationResolver(path, format string) *locationresolver.PathLocationResolver {
	return c.resolverFor(path, format, c.checkSnapshot)
}

func (c *fixReportCache) resolverFor(path, format string, checkSnapshot bool) *locationresolver.PathLocationResolver {
	if cautils.IsTerraformFile(path) {
		return nil
	}
	key := manifestResolverKey{path: path, checkSnapshot: checkSnapshot}
	if resolver, ok := c.resolvers[key]; ok {
		return resolver
	}

	var resolver *locationresolver.PathLocationResolver
	data, err := locationresolver.ReadManifest(path)
	if err == nil && checkSnapshot {
		err = c.digests.Check(path, data)
	}
	if err == nil {
		resolver, err = locationresolver.NewPathLocationResolverFromBytes(path, data, locationresolver.IndexedByWorkload(cautils.WorkloadDocuments))
	}
	if err != nil {
		logger.L().Warning("failed to create location resolver, "+format+" locations will default to line 1", helpers.Error(err))
		resolver = nil
	}
	c.resolvers[key] = resolver
	return resolver
}

// fixRegions returns the regions applying one fix expression to one manifest
// produces, computing them on first use. An expression that cannot be applied
// caches an empty set, so it is diagnosed once rather than per control.
func (c *fixReportCache) fixRegions(ctx context.Context, path, expression string) []fixRegion {
	key := fixCacheKey{path: path, expression: expression}
	if regions, ok := c.regions[key]; ok {
		return regions
	}

	regions := c.computeFixRegions(ctx, path, expression)
	c.regions[key] = regions
	return regions
}

func (c *fixReportCache) computeFixRegions(ctx context.Context, path, expression string) []fixRegion {
	fileAsString, err := c.fileString(path)
	if err != nil {
		return nil
	}

	prepared, ok := c.prepared[path]
	if !ok {
		prepared = fixhandler.PrepareYAML(fileAsString)
		c.prepared[path] = prepared
	}
	fixedYamlString, err := prepared.Apply(ctx, expression)
	if err != nil {
		logger.L().Debug("failed to fix "+path+" with "+expression, helpers.Error(err))
		return nil
	}

	return changedRegions(fileAsString, fixedYamlString)
}

// changedRegions returns the regions of before that differ in after. It only
// compares the lines around the change, as a fix changes one document of a file
// that can hold hundreds.
//
// The regions are those of a comparison of the whole text. The comparison sets
// aside the text that both sides start and end with, and then moves an edit only
// over a neighboring equal text that is not longer than the edit. So on each side
// there has to be more equal text than was changed, or all there is.
func changedRegions(before, after string) []fixRegion {
	prefix := commonPrefix(before, after)
	suffix := commonSuffix(before[prefix:], after[prefix:])
	margin := max(len(before), len(after)) - prefix - suffix + 1

	// Whole lines, so that columns stay the same and no character is split.
	start := strings.LastIndexByte(before[:max(prefix-margin, 0)], '\n') + 1
	end := len(before)
	if from := len(before) - suffix + margin; from < end {
		if next := strings.IndexByte(before[from:], '\n'); next >= 0 {
			end = from + next + 1
		}
	}

	part := before[start:end]
	dmp := diffmatchpatch.New()
	regions := diffRegions(dmp, dmp.DiffMain(part, after[start:len(after)-(len(before)-end)], false), part)
	line := strings.Count(before[:start], "\n")
	for i := range regions {
		regions[i].startLine += line
		regions[i].endLine += line
	}
	return regions
}

// compareBlock is how much text is compared at once, which is much faster than
// by byte.
const compareBlock = 1024

func commonPrefix(a, b string) int {
	n, i := min(len(a), len(b)), 0
	for i+compareBlock <= n && a[i:i+compareBlock] == b[i:i+compareBlock] {
		i += compareBlock
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffix(a, b string) int {
	n, i := min(len(a), len(b)), 0
	for i+compareBlock <= n && a[len(a)-i-compareBlock:len(a)-i] == b[len(b)-i-compareBlock:len(b)-i] {
		i += compareBlock
	}
	for i < n && a[len(a)-i-1] == b[len(b)-i-1] {
		i++
	}
	return i
}
