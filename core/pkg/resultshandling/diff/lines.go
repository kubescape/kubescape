package diff

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
)

// headLines finds the line of a finding in the head manifest, as the scan's
// printers do: the line of the evidence path, else of the resource's kind.
//
// The diff runs after the scans, so the file on disk may have changed since.
// A line is used only when the file still holds the resource: its workloads
// are read as the scan reads them, and one of them must have the resource's
// ID, which hashes the file and the workload's index in it and names the
// object. Otherwise line reports 0, "no line".
type headLines struct {
	sources map[string]*resourceSourceInfo
	files   map[string]*headFile
}

// headFile is a head manifest as read now, with the index of each of its
// workloads by resource ID, or sharedWorkloadID for an ID that two of them
// have.
type headFile struct {
	resolver  *locationresolver.PathLocationResolver
	workloads map[string]int
}

const sharedWorkloadID = -1

func (f *headFile) add(id string, index int) {
	if other, ok := f.workloads[id]; ok && other != index {
		index = sharedWorkloadID
	}
	f.workloads[id] = index
}

func newHeadLines(cs *ChangeSet) *headLines {
	h := &headLines{files: map[string]*headFile{}}
	if cs != nil {
		h.sources = cs.headSources
	}
	return h
}

// line returns the line of change in its head manifest, or 0.
func (h *headLines) line(change ControlChange) int {
	file, index, ok := h.workload(change.ResourceID)
	if !ok {
		return 0
	}
	if isFieldPath(change.EvidenceType) && change.Path != "" && (change.EvidenceResourceID == "" || change.EvidenceResourceID == change.ResourceID) {
		if location, err := file.resolver.ResolveLocation(change.Path, index); err == nil && location.Line > 0 {
			return location.Line
		}
	}
	if location, err := file.resolver.ResolveLocation("kind", index); err == nil && location.Line > 0 {
		return location.Line
	}
	return 0
}

// lineOrFirst is line, with line 1 for a finding without one, as the SARIF
// and GitLab formats need a line.
func (h *headLines) lineOrFirst(change ControlChange) int {
	if line := h.line(change); line > 0 {
		return line
	}
	return 1
}

func isFieldPath(evidenceType string) bool {
	switch evidenceType {
	case evidenceTypeFailedPath, evidenceTypeReviewPath, evidenceTypeDeletePath, evidenceTypeFixPath:
		return true
	}
	return false
}

func (h *headLines) workload(resourceID string) (*headFile, int, bool) {
	source := h.sources[resourceID]
	if source == nil {
		return nil, 0, false
	}
	relative, _ := normalizeRepoRelativePath(source.RelativePath)
	name := filepath.Join(source.Path, filepath.FromSlash(relative))
	file, read := h.files[name]
	if !read {
		file = readHeadFile(name, filepath.FromSlash(relative), source)
		h.files[name] = file
	}
	if file == nil {
		return nil, 0, false
	}
	index, ok := file.workloads[resourceID]
	if !ok || index == sharedWorkloadID {
		return nil, 0, false
	}
	return file, index, ok
}

// readHeadFile reads the head manifest name, relative in the scan root, or
// returns nil if it can't be read or parsed in full: a partial parse would
// shift the workloads' indices. It reads no file out of the scan root, even
// through a symbolic link, as the scan doesn't.
func readHeadFile(name, relative string, source *resourceSourceInfo) *headFile {
	data, err := locationresolver.ReadManifestInRoot(source.Path, relative)
	if err != nil {
		return nil
	}
	format := cautils.YAML_FILE_FORMAT
	if source.FileType == reporthandling.SourceTypeJson {
		format = cautils.JSON_FILE_FORMAT
	}
	workloads, err := cautils.ReadFile(data, format)
	if err != nil || len(workloads) == 0 {
		return nil
	}
	resolver, err := locationresolver.NewPathLocationResolverFromBytes(name, data, locationresolver.IndexedByWorkload(cautils.WorkloadDocuments))
	if err != nil {
		return nil
	}
	file := &headFile{resolver: resolver, workloads: make(map[string]int, len(workloads))}
	// As the scan names them, in cautils.loadFiles. That hashes the native
	// relative path, which a scan on Windows spells with `\`, into the ID,
	// but the report gives the path with "/" on every OS. Either spelling
	// can be the one in the ID, so both are.
	spellings := []string{source.RelativePath}
	if windows := strings.ReplaceAll(source.RelativePath, "/", `\`); windows != source.RelativePath {
		spellings = append(spellings, windows)
	}
	for i, w := range workloads {
		for _, spelling := range spellings {
			lw := localworkload.NewLocalWorkload(w.GetObject())
			lw.SetPath(fmt.Sprintf("%s:%d", spelling, i))
			file.add(lw.GetID(), i)
		}
	}
	return file
}

// headManifestSources returns the source of each resource of the head report
// read from a plain YAML or JSON manifest, by resource ID. Resources rendered
// from Helm charts, Kustomize or Terraform have no line of their own there.
// The file must be inside the scan root: a report can come from another job,
// and the diff opens no file the scan could not have read there.
func headManifestSources(head *scanReport) map[string]*resourceSourceInfo {
	if head == nil {
		return nil
	}
	var sources map[string]*resourceSourceInfo
	for _, res := range head.Resources {
		source := res.Source
		if res.ResourceID == "" || source == nil || source.Path == "" || source.RelativePath == "" {
			continue
		}
		if source.FileType != reporthandling.SourceTypeYaml && source.FileType != reporthandling.SourceTypeJson {
			continue
		}
		if _, ok := normalizeRepoRelativePath(source.RelativePath); !ok || !filepath.IsAbs(source.Path) {
			continue
		}
		if sources == nil {
			sources = map[string]*resourceSourceInfo{}
		}
		sources[res.ResourceID] = source
	}
	return sources
}
