package printer

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/findinglocations"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
)

// findingLocations resolves the line of each finding of the report, for
// kubescape diff: the line of each evidence path, and of each resource's own
// document. A line is resolved only in a plain YAML or JSON manifest whose
// bytes still match the digest the scan took of them (#7338), so it is a line
// of what was scanned. A resource whose file changed, was rendered or has no
// digest gets no line, and the diff gives its findings the location it gave
// before the field existed.
//
// It returns nil once source paths are anonymized (--hide, --encrypt): the
// pseudonymous paths can't be opened, and the field would key lines by the
// resources it should not name.
func findingLocations(session *cautils.OPASessionObj) map[string]findinglocations.Resource {
	if session == nil || session.SourcePathsAnonymized || len(session.ManifestDigests) == 0 {
		return nil
	}
	basePath := getBasePathFromMetadata(session)
	type document struct {
		file  string
		index int
	}
	documentOf := func(id string) (document, bool) {
		source := reportedSource(session, id)
		if !cautils.IsPlainManifestSource(source) || source.RelativePath == "" {
			return document{}, false
		}
		index, ok := getDocIndex(session, id)
		if !ok {
			return document{}, false
		}
		file := filepath.Join(manifestRoot(session, id, source, basePath), source.RelativePath)
		if !session.ManifestDigests.Has(file) {
			return document{}, false
		}
		return document{file: file, index: index}, true
	}

	ids := make([]string, 0, len(session.ResourcesResult))
	documents := make(map[string]document, len(session.ResourcesResult))
	for id := range session.ResourcesResult {
		if doc, ok := documentOf(id); ok {
			ids = append(ids, id)
			documents[id] = doc
		}
	}
	// One file at a time, so only one parsed manifest is held.
	sort.Slice(ids, func(i, j int) bool {
		if documents[ids[i]].file != documents[ids[j]].file {
			return documents[ids[i]].file < documents[ids[j]].file
		}
		return ids[i] < ids[j]
	})

	var table findinglocations.Table
	var file string
	var resolver *locationresolver.PathLocationResolver
	// Controls of one resource often name the same path, and a lookup walks
	// the document, so each path of a document is resolved once. The lines
	// are kept for the current file only.
	type lookup struct {
		path  string
		index int
	}
	var lines map[lookup]int
	lineOf := func(path string, index int) int {
		key := lookup{path: path, index: index}
		line, ok := lines[key]
		if !ok {
			line = documentLine(resolver, path, index)
			lines[key] = line
		}
		return line
	}
	for _, id := range ids {
		doc := documents[id]
		if doc.file != file {
			file, resolver = doc.file, verifiedResolver(session.ManifestDigests, doc.file)
			lines = map[lookup]int{}
		}
		if resolver == nil {
			continue
		}
		table.SetLine(id, lineOf("", doc.index))
		for _, control := range session.ResourcesResult[id].AssociatedControls {
			for _, rule := range control.ResourceAssociatedRules {
				for _, entry := range rule.Paths {
					evidenceID := strings.TrimSpace(entry.ResourceID)
					index := doc.index
					if evidenceID != "" && evidenceID != id {
						// The path belongs to another resource. Its line is
						// known only when it is in the same file.
						other, ok := documentOf(evidenceID)
						if !ok || other.file != doc.file {
							continue
						}
						index = other.index
					}
					for _, path := range []string{entry.FailedPath, entry.ReviewPath, entry.DeletePath, entry.FixPath.Path} {
						if path = findinglocations.NormalizePath(path); path != "" {
							table.AddEvidence(id, findinglocations.Evidence{ControlID: control.ControlID, Path: path, EvidenceResourceID: evidenceID, Line: lineOf(path, index)})
						}
					}
				}
			}
		}
	}
	return table.Field()
}

// verifiedResolver returns a resolver for the manifest at path, or nil if the
// bytes there are not the bytes the scan read.
func verifiedResolver(digests cautils.ManifestDigests, path string) *locationresolver.PathLocationResolver {
	data, err := locationresolver.ReadManifest(path)
	if err == nil {
		err = digests.Check(path, data)
	}
	var resolver *locationresolver.PathLocationResolver
	if err == nil {
		resolver, err = locationresolver.NewPathLocationResolverFromBytes(path, data, locationresolver.IndexedByWorkload(cautils.WorkloadDocuments))
	}
	if err != nil {
		logger.L().Debug("no finding locations for "+path, helpers.Error(err))
		return nil
	}
	return resolver
}

// documentLine is the line of path in the document, as the scan's printers
// locate a finding: the line of the field, else of the document's kind key.
func documentLine(resolver *locationresolver.PathLocationResolver, path string, index int) int {
	if path != "" {
		if location, err := resolver.ResolveLocation(path, index); err == nil && location.Line > 0 {
			return location.Line
		}
	}
	if location, err := resolver.ResolveLocation("kind", index); err == nil && location.Line > 0 {
		return location.Line
	}
	return 0
}
