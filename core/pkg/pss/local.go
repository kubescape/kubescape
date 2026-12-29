package pss

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	strictjson "sigs.k8s.io/json"
)

// supportedKinds maps each Kubernetes resource kind whose PodSpec can be
// extracted and evaluated by the PSS library to its API group. Besides the
// cluster workload targets, local manifests may hold the other pod-template
// kinds that Pod Security Admission evaluates: ReplicationController and
// PodTemplate.
var supportedKinds = localSupportedKinds()

func localSupportedKinds() map[string]string {
	kinds := make(map[string]string, len(DefaultWorkloadTargets)+2)
	for _, t := range DefaultWorkloadTargets {
		kinds[t.Kind] = t.GVR.Group
	}
	kinds["ReplicationController"] = ""
	kinds["PodTemplate"] = ""
	return kinds
}

// isSupportedWorkload reports whether u is one of the supported workload
// kinds. Like Pod Security Admission, it matches the API group as well as the
// kind: a custom resource that reuses a built-in kind name, such as a Volcano
// batch.volcano.sh Job, is not that workload and keeps its pod templates
// elsewhere. A manifest whose apiVersion is missing or does not parse names no
// group, so it is matched by its kind alone.
func isSupportedWorkload(u *unstructured.Unstructured) bool {
	group, ok := supportedKinds[u.GetKind()]
	if !ok {
		return false
	}
	apiVersion := u.GetAPIVersion()
	if apiVersion == "" {
		return true
	}
	gv, err := schema.ParseGroupVersion(apiVersion)
	return err != nil || gv.Group == group
}

// embeddedPodSpecPaths are the places where an unsupported kind commonly keeps
// a PodSpec: like a Deployment (an Argo Rollout), like a CronJob, and as a KEDA
// ScaledJob does. "kubescape scan" looks at the same places before it reports a
// manifest as skipped.
var embeddedPodSpecPaths = [][]string{
	{"spec", "template", "spec"},
	{"spec", "jobTemplate", "spec", "template", "spec"},
	{"spec", "jobTargetRef", "template", "spec"},
}

// embedsPodSpec reports whether u holds a PodSpec with at least one container
// at one of embeddedPodSpecPaths.
func embedsPodSpec(u *unstructured.Unstructured) bool {
	for _, path := range embeddedPodSpecPaths {
		podSpec, ok := navigatePath(u.Object, path).(map[string]any)
		if !ok {
			continue
		}
		for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
			if containers, ok := podSpec[field].([]any); ok && len(containers) > 0 {
				return true
			}
		}
	}
	return false
}

// splitSkipped separates the workloads to evaluate from the objects the parser
// kept only because they embed a PodSpec.
func splitSkipped(objs []LocalWorkload) (workloads, skipped []LocalWorkload) {
	for _, obj := range objs {
		if isSupportedWorkload(&obj.Unstructured) {
			workloads = append(workloads, obj)
		} else {
			skipped = append(skipped, obj)
		}
	}
	return workloads, skipped
}

// ParseLocalWorkloads reads YAML/JSON files from the given paths and
// returns unstructured objects suitable for PSS evaluation. Each path
// may be a file or a directory (non-recursive). Multi-document YAML
// files (separated by "---") are supported.
// Consecutive JSON object records in a single document are supported too.
//
// Only objects whose Kind is in the supported workload set
// (Pod, PodTemplate, Deployment, DaemonSet, StatefulSet, ReplicaSet,
// ReplicationController, Job, CronJob) in its built-in API group are
// returned (an object whose apiVersion is missing or does not parse is matched
// by its kind alone); other kinds, and custom resources reusing one of those
// kind names, are skipped. ParseLocalManifests also returns the skipped objects
// that embed a PodSpec.
func ParseLocalWorkloads(paths []string) ([]unstructured.Unstructured, error) {
	workloads, err := ParseLocalWorkloadSources(paths)
	if err != nil {
		return nil, err
	}
	return localWorkloadObjects(workloads), nil
}

// LocalWorkload is a workload read from a local manifest, together with
// where in that manifest it was found.
type LocalWorkload struct {
	unstructured.Unstructured

	// Source is where the workload was read from, or nil when it did not
	// come from a file (such as manifests read from stdin).
	Source *Source
}

// Source locates a workload in a local manifest file.
type Source struct {
	// File is the manifest's path: the path that was given, or the path of
	// a file found in a given directory.
	File string

	// Line and Column are 1-based and point at the start of the YAML
	// document or JSON value holding the workload. Column counts UTF-8 bytes.
	// A workload taken from a List is located at the List.
	Line   int
	Column int

	// UTF16Column is the 1-based column in UTF-16 code units, or zero if unknown.
	UTF16Column int `json:"-"`
}

// ParseLocalWorkloadSources is ParseLocalWorkloads, but records the file and
// position each workload was read from.
func ParseLocalWorkloadSources(paths []string) ([]LocalWorkload, error) {
	workloads, _, err := ParseLocalManifests(paths)
	return workloads, err
}

// ParseLocalManifests is ParseLocalWorkloadSources, but also returns the
// objects that are not evaluated although they embed a PodSpec, such as an Argo
// Rollout. Their pods are subject to Pod Security Admission too, so a caller
// that reports a verdict can name what the verdict does not cover.
func ParseLocalManifests(paths []string) (workloads, skipped []LocalWorkload, err error) {
	var results []LocalWorkload
	for _, p := range paths {
		objs, err := parseLocalPath(p)
		if err != nil {
			return nil, nil, err
		}
		results = append(results, objs...)
	}
	workloads, skipped = splitSkipped(results)
	return workloads, skipped, nil
}

func localWorkloadObjects(workloads []LocalWorkload) []unstructured.Unstructured {
	if workloads == nil {
		return nil
	}
	objs := make([]unstructured.Unstructured, len(workloads))
	for i := range workloads {
		objs[i] = workloads[i].Unstructured
	}
	return objs
}

// parseLocalPath handles a single path: if it's a directory, list YAML/JSON
// files in it (non-recursive); if it's a file, parse it directly.
func parseLocalPath(p string) ([]LocalWorkload, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("cannot access %q: %w", p, err)
	}

	if info.IsDir() {
		return parseDirectory(p)
	}
	return parseFile(p, false)
}

// parseDirectory lists YAML and JSON files in a directory (non-recursive)
// and parses each one.
func parseDirectory(dir string) ([]LocalWorkload, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read directory %q: %w", dir, err)
	}

	var results []LocalWorkload
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			continue
		}
		objs, err := parseFile(filepath.Join(dir, entry.Name()), true)
		if err != nil {
			return nil, err
		}
		results = append(results, objs...)
	}
	return results, nil
}

// maxWorkloadBytes bounds manifest bytes read from a reader or file (32 MiB),
// preventing uncontrolled memory allocation from oversized inputs or infinite streams (CWE-400).
const maxWorkloadBytes = 32 << 20 // 32 MiB

var (
	ErrWorkloadNotRegular = errors.New("workload manifest is not a regular file")
	ErrWorkloadTooLarge   = errors.New("workload manifest exceeds maximum size limit")
)

// openWorkloadFile opens path for reading and rejects anything but a regular file.
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and the check is
// made on the opened descriptor so a path swapped afterwards cannot slip past.
func openWorkloadFile(path string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file", path)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", ErrWorkloadNotRegular, path)
	}
	return file, nil
}

// readWorkloadFile returns the contents of the file at path, reading at most
// maxWorkloadBytes bytes so that reading remains bounded.
func readWorkloadFile(path string) ([]byte, error) {
	file, err := openWorkloadFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err == nil && info.Size() > maxWorkloadBytes {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrWorkloadTooLarge, path, int64(maxWorkloadBytes))
	}

	data, err := io.ReadAll(io.LimitReader(file, maxWorkloadBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxWorkloadBytes {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrWorkloadTooLarge, path, int64(maxWorkloadBytes))
	}
	return data, nil
}

// GitLabReportEngine and GitLabReportCheckPrefix are the engine_name and the
// start of the check_name of every issue in a gitlab-codequality report. They
// tell a saved report apart from a manifest in a scanned directory.
const (
	GitLabReportEngine      = "kubescape"
	GitLabReportCheckPrefix = "pss/"
)

// IsJSONReportFile reports whether a file contains only a report that predict
// pss wrote as JSON: its json, sarif or gitlab-codequality format.
func IsJSONReportFile(path string) bool {
	data, err := readWorkloadFile(path)
	return err == nil && isJSONReport(data)
}

// isJSONReport reports whether data is a saved report of predict pss. Like a
// manifest, the report may start with a byte order mark or be UTF-16, which is
// how Windows PowerShell saves redirected output.
func isJSONReport(data []byte) bool {
	data, err := textencoding.DecodeBOM(data)
	if err != nil {
		return false
	}
	data = bytes.TrimSpace(data)
	if bytes.HasPrefix(data, []byte("[")) {
		return isGitLabReport(data)
	}
	if !bytes.HasPrefix(data, []byte("{")) {
		return false
	}
	if bytes.Contains(data, []byte(`"runs"`)) && bytes.Contains(data, []byte(`"$schema"`)) {
		return isPSSSARIFReport(data)
	}
	if !bytes.Contains(data, []byte(`"failing_workloads"`)) {
		return false
	}
	var report struct {
		Kind       json.RawMessage `json:"kind"`
		APIVersion json.RawMessage `json:"apiVersion"`
		Namespace  *string         `json:"namespace"`
		Level      string          `json:"target_level"`
		Summary    *struct {
			TotalWorkloads *int `json:"total_workloads"`
			Passing        *int `json:"passing"`
			Failing        *int `json:"failing"`
		} `json:"summary"`
		FailingWorkloads []json.RawMessage `json:"failing_workloads"`
	}
	// Decode the entire file so a report followed by another document is still
	// handled by the manifest parser.
	if err := json.Unmarshal(data, &report); err != nil {
		return false
	}
	_, validLevel := ParseLevel(report.Level)
	return report.Kind == nil && report.APIVersion == nil && report.Namespace != nil &&
		validLevel && report.Summary != nil && report.Summary.TotalWorkloads != nil &&
		report.Summary.Passing != nil && report.Summary.Failing != nil && report.FailingWorkloads != nil
}

// The overwrite decision must not depend on case folding or the order of
// duplicate keys. Apply the same strict checks at each RawMessage boundary.
func decodeSARIF(data []byte, dst any) bool {
	strictErrors, err := strictjson.UnmarshalStrict(data, dst)
	return err == nil && len(strictErrors) == 0
}

// isPSSSARIFReport also authorizes replacing the file. Match writeSARIF's
// schema and driver even for a passing scan, where both arrays are empty.
func isPSSSARIFReport(data []byte) bool {
	const schemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
	var report struct {
		Schema  string          `json:"$schema"`
		Version string          `json:"version"`
		Runs    json.RawMessage `json:"runs"`
	}
	if !decodeSARIF(data, &report) || report.Schema != schemaURL || report.Version != "2.1.0" {
		return false
	}
	var run struct {
		Tool *struct {
			Driver *struct {
				Name           string          `json:"name"`
				Version        string          `json:"version"`
				InformationURI string          `json:"informationUri"`
				Rules          json.RawMessage `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results    json.RawMessage `json:"results"`
		ColumnKind json.RawMessage `json:"columnKind"`
	}
	dec := json.NewDecoder(bytes.NewReader(report.Runs))
	var raw json.RawMessage
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') || dec.Decode(&raw) != nil || dec.More() ||
		!decodeSARIF(raw, &run) || run.Tool == nil || run.Tool.Driver == nil {
		return false
	}
	driver := run.Tool.Driver
	return (run.ColumnKind == nil || string(run.ColumnKind) == `"utf16CodeUnits"`) &&
		driver.Name == "kubescape" && driver.InformationURI == "https://kubescape.io" &&
		pssSARIFEntries(driver.Rules, "id") && pssSARIFEntries(run.Results, "ruleId")
}

// Check one entry at a time, as for GitLab reports. The enclosing document
// has already been decoded in full, including the closing array delimiter.
func pssSARIFEntries(data []byte, field string) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return false
	}
	for dec.More() {
		var raw json.RawMessage
		var entry map[string]any
		if dec.Decode(&raw) != nil || !decodeSARIF(raw, &entry) {
			return false
		}
		for key := range entry {
			if key != field && strings.EqualFold(key, field) {
				return false
			}
		}
		id, _ := entry[field].(string)
		if !strings.HasPrefix(id, "PSS/") {
			return false
		}
	}
	return true
}

// isGitLabReport reports whether data is a gitlab-codequality report of predict
// pss: a JSON array in which every entry is a PSS issue that kubescape
// reported. A scan without violations writes an empty array. Reports of other
// tools, and arrays holding anything that looks like a manifest, are not one.
//
// Entries are decoded one at a time up to the first that does not match: the
// input is not known to be a report yet, and decoding all of a large array of
// short entries takes many times its size in memory.
func isGitLabReport(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return false
	}
	for decoder.More() {
		var issue struct {
			Kind       json.RawMessage `json:"kind"`
			APIVersion json.RawMessage `json:"apiVersion"`
			CheckName  string          `json:"check_name"`
			EngineName string          `json:"engine_name"`
		}
		if err := decoder.Decode(&issue); err != nil {
			return false
		}
		if issue.Kind != nil || issue.APIVersion != nil ||
			issue.EngineName != GitLabReportEngine || !strings.HasPrefix(issue.CheckName, GitLabReportCheckPrefix) {
			return false
		}
	}
	// The array must be closed and be all the file holds.
	if _, err := decoder.Token(); err != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

// parseFile reads a single file and extracts all YAML/JSON documents from it,
// filtering to supported workload kinds. Directory scans skip saved reports.
func parseFile(path string, skipJSONReport bool) ([]LocalWorkload, error) {
	data, err := readWorkloadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read file %q: %w", path, err)
	}
	if skipJSONReport && isJSONReport(data) {
		return nil, nil
	}
	return parseDocuments(data, path, path)
}

// parseMultiDoc splits data into YAML documents and decodes each one.
// The source parameter is used only for error messages.
func parseMultiDoc(data []byte, source string) ([]unstructured.Unstructured, error) {
	objs, err := parseDocuments(data, source, "")
	if err != nil {
		return nil, err
	}
	workloads, _ := splitSkipped(objs)
	return localWorkloadObjects(workloads), nil
}

// parseDocuments is parseMultiDoc, but records where each workload was found
// and keeps unsupported objects that embed a PodSpec (see splitSkipped).
// file is the path the data was read from, recorded as each workload's
// Source, or empty when the data did not come from a file.
func parseDocuments(data []byte, source, file string) ([]LocalWorkload, error) {
	var results []LocalWorkload

	// Decode UTF-8/UTF-16 BOMs before splitting documents on "---" lines; otherwise
	// UTF-16 multi-document streams silently truncate after the first document.
	var err error
	data, err = textencoding.DecodeBOM(data)
	if err != nil {
		return nil, fmt.Errorf("decoding %s: %w", source, err)
	}

	input := bytes.NewReader(data)
	buffered := bufio.NewReader(input)
	reader := k8syaml.NewYAMLReader(buffered)
	docIndex := 0
	// line is the 1-based line of data the next document starts on, and
	// consumed the number of bytes of data the reader has read. The reader
	// hands back every line it consumes, apart from a "---" that ends a
	// document, so each document starts where the previous read stopped.
	line, consumed := 1, 0
	for {
		docLine := line
		doc, err := reader.Read()
		read := len(data) - input.Len() - buffered.Buffered()
		line += bytes.Count(data[consumed:read], []byte("\n"))
		consumed = read
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading YAML document %d in %s: %w", docIndex, source, err)
		}

		// Skip empty documents (e.g., trailing "---")
		trimmed := bytes.TrimSpace(doc)
		if len(trimmed) == 0 {
			docIndex++
			continue
		}

		decoder := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(doc), len(doc))
		// A YAML reader segment can contain a stream of JSON values. Decode
		// through EOF so neither later workloads nor trailing errors disappear.
		searchFrom := 0
		var comments commentIndex
		start := Source{File: file, Line: docLine, Column: 1, UTF16Column: 1}
		location, previousOffset := start, 0
		for recordIndex := 0; ; recordIndex++ {
			var raw json.RawMessage
			if err := decoder.Decode(&raw); err == io.EOF {
				break
			} else if err != nil {
				return nil, fmt.Errorf("decoding document %d record %d in %s: %w", docIndex, recordIndex, source, err)
			}
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			var src *Source
			if file != "" {
				var offset int
				offset, searchFrom = recordOffset(doc, raw, searchFrom, &comments)
				// A fallback to the document's first content may move backwards.
				if offset < previousOffset {
					location, previousOffset = start, 0
				}
				location.advance(doc[previousOffset:offset])
				previousOffset = offset
				current := location
				src = &current
			}
			var object map[string]any
			if err := k8sjson.Unmarshal(raw, &object); err != nil {
				return nil, fmt.Errorf("decoding document %d record %d in %s: %w", docIndex, recordIndex, source, err)
			}
			// Only genuinely empty objects and null records may be skipped.
			// A populated manifest without a kind must not become a clean scan.
			if len(object) == 0 {
				continue
			}
			if kind, present := object["kind"]; present && kind != nil {
				if _, ok := kind.(string); !ok {
					return nil, fmt.Errorf("document %d record %d in %s: kind must be a string", docIndex, recordIndex, source)
				}
			}
			u := unstructured.Unstructured{Object: object}

			if u.GetKind() == "" {
				return nil, fmt.Errorf("document %d record %d in %s: kind is required", docIndex, recordIndex, source)
			}

			if listKind, isList := listEnvelopeKind(u.Object); isList {
				workloads, err := expandListEnvelope(&u, listKind)
				if err != nil {
					return nil, fmt.Errorf("document %d record %d in %s: %w", docIndex, recordIndex, source, err)
				}
				for _, w := range workloads {
					results = append(results, LocalWorkload{Unstructured: w, Source: src})
				}
			} else if isSupportedWorkload(&u) || embedsPodSpec(&u) {
				results = append(results, LocalWorkload{Unstructured: u, Source: src})
			}
		}
		docIndex++
	}
	return results, nil
}

// recordOffset returns the offset in doc of a record the decoder returned as
// raw, and the offset to search for the next record from. A JSON record is
// decoded verbatim, so it is found where it starts. A YAML document is
// converted to JSON first and decodes to a single record, which is placed at
// the document's first line of content. A match inside a YAML comment is not
// the record: a comment can hold a copy of the document's own JSON, and the
// position must not point into the comment. The search cursor is absolute and
// advances past every rejected match, so repeated comment copies cannot make
// the search alternate between the same offsets.
func recordOffset(doc, raw []byte, searchFrom int, comments *commentIndex) (offset, next int) {
	cursor := searchFrom
	for i := bytes.Index(doc[cursor:], raw); i >= 0; i = bytes.Index(doc[cursor:], raw) {
		offset = cursor + i
		if !comments.contains(doc, offset) {
			return offset, offset + len(raw)
		}
		cursor = offset + len(raw)
	}
	return contentOffset(doc), searchFrom
}

// commentIndex holds the spans of the YAML comments of one document, built in
// a single lexical pass the first time it is asked, so locating records in a
// long stream answers each candidate from the index instead of rescanning the
// document per record.
type commentIndex struct {
	spans []commentSpan
	built bool
}

type commentSpan struct{ start, end int }

func (ix *commentIndex) build(doc []byte) {
	ix.spans = ix.spans[:0]
	for offset := 0; offset < len(doc); {
		lineEnd := len(doc)
		if i := bytes.IndexByte(doc[offset:], '\n'); i >= 0 {
			lineEnd = offset + i
		}
		if c := commentOffset(doc[offset:lineEnd]); c >= 0 {
			ix.spans = append(ix.spans, commentSpan{offset + c, lineEnd})
		}
		offset = lineEnd + 1
	}
	ix.built = true
}

// contains reports whether offset falls inside a comment of doc.
func (ix *commentIndex) contains(doc []byte, offset int) bool {
	if !ix.built {
		ix.build(doc)
	}
	// The spans ascend with the lines, so the candidate is inside a comment
	// when the last span starting at or before it has not ended yet.
	i := sort.Search(len(ix.spans), func(i int) bool { return ix.spans[i].start > offset }) - 1
	return i >= 0 && offset < ix.spans[i].end
}

// commentOffset returns the offset within line where its comment starts, or -1
// when the line holds none. A '#' begins a comment where YAML does: at the
// start of the line or after whitespace, and not inside a quoted scalar. A
// quote only opens a scalar where one may start — after whitespace, a YAML
// separator, or at the start of the line — so an apostrophe inside a plain
// scalar ("it's") does not hide the comment after it, and a line closing a
// multiline quoted scalar is not read as opening a new one.
func commentOffset(line []byte) int {
	inSingle, inDouble := false, false
	opensScalar := func(i int) bool {
		if i == 0 {
			return true
		}
		switch line[i-1] {
		case ' ', '\t', ':', ',', '[', '{':
			return true
		}
		return false
	}
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
		case inDouble:
			switch c {
			case '\\':
				i++
			case '"':
				inDouble = false
			}
		case (c == '\'' || c == '"') && opensScalar(i):
			if c == '\'' {
				inSingle = true
			} else {
				inDouble = true
			}
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return i
		}
	}
	return -1
}

// contentOffset returns the offset of the first character of doc that is not
// whitespace and not part of a comment or a "---" document marker line.
func contentOffset(doc []byte) int {
	for offset := 0; offset < len(doc); {
		end := bytes.IndexByte(doc[offset:], '\n')
		if end < 0 {
			end = len(doc)
		} else {
			end += offset
		}
		line := doc[offset:end]
		content := bytes.TrimLeft(line, " \t\r")
		if len(content) > 0 && content[0] != '#' && !isDocumentMarker(line) {
			return end - len(content)
		}
		offset = end + 1
	}
	return 0
}

// isDocumentMarker reports whether line is a "---" document marker, as the
// YAML reader recognizes one: followed by nothing but spaces or a comment.
func isDocumentMarker(line []byte) bool {
	rest, found := bytes.CutPrefix(line, []byte("---"))
	if !found {
		return false
	}
	rest = bytes.TrimSpace(rest)
	return len(rest) == 0 || rest[0] == '#'
}

// advance counts only the bytes between record starts so records on a long
// JSON line do not repeatedly scan the same prefix.
func (src *Source) advance(between []byte) {
	if lastNewline := bytes.LastIndexByte(between, '\n'); lastNewline >= 0 {
		src.Line += bytes.Count(between[:lastNewline+1], []byte("\n"))
		between = between[lastNewline+1:]
		src.Column, src.UTF16Column = 1, 1
	}
	src.Column += len(between)
	for _, r := range string(between) {
		src.UTF16Column += utf16.RuneLen(r)
	}
}

// listEnvelopeKind recognizes the canonical List kind and typed list
// envelopes such as PodList. A typed list has no resource identity of its own;
// requiring that property prevents a normal named CR such as AllowList from
// being classified as a list merely because its kind ends in "List".
func listEnvelopeKind(obj map[string]any) (string, bool) {
	kindValue, hasKind := obj["kind"]
	if !hasKind {
		return "", false
	}
	kind, ok := kindValue.(string)
	if !ok {
		return "", false
	}
	if kind == "List" {
		return kind, true
	}
	if strings.HasSuffix(kind, "List") && !manifestHasIdentity(obj) {
		return kind, true
	}
	return kind, false
}

func manifestHasIdentity(obj map[string]any) bool {
	metadata, ok := obj["metadata"].(map[string]any)
	if !ok {
		return false
	}
	for _, field := range []string{"name", "generateName"} {
		if value, ok := metadata[field].(string); ok && value != "" {
			return true
		}
	}
	return false
}

// restoreTypedListItemTypeMeta fills each missing field independently. The
// Kubernetes unstructured decoder only inherits the parent type metadata when
// both fields are absent, so an item that supplies just one of kind or
// apiVersion would otherwise remain only partially identified. Explicit item
// values remain authoritative.
func restoreTypedListItemTypeMeta(list *unstructured.UnstructuredList, listKind string) {
	if listKind == "List" {
		return
	}

	itemKind := strings.TrimSuffix(listKind, "List")
	listAPIVersion := list.GetAPIVersion()
	for i := range list.Items {
		if list.Items[i].GetKind() == "" {
			list.Items[i].SetKind(itemKind)
		}
		if list.Items[i].GetAPIVersion() == "" {
			list.Items[i].SetAPIVersion(listAPIVersion)
		}
	}
}

// expandListEnvelope unpacks a Kubernetes List or typed-list envelope (e.g. PodList),
// restoring item type metadata if omitted, and recursively unwrapping any nested lists.
func expandListEnvelope(u *unstructured.Unstructured, listKind string) ([]unstructured.Unstructured, error) {
	itemsRaw, ok := u.Object["items"]
	if !ok || itemsRaw == nil {
		return nil, fmt.Errorf("%s.items must be an array", listKind)
	}
	items, ok := itemsRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s.items must be an array", listKind)
	}
	// Validate before ToList and typed-list defaulting can replace an
	// unreadable kind. Generic Lists cannot supply a missing item kind.
	for i, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok || item == nil {
			return nil, fmt.Errorf("%s.items[%d] is not a Kubernetes object", listKind, i)
		}
		kind, present := item["kind"]
		if present && kind != nil {
			if _, ok := kind.(string); !ok {
				return nil, fmt.Errorf("%s.items[%d]: kind must be a string", listKind, i)
			}
		}
		if listKind == "List" && (kind == nil || kind == "") {
			return nil, fmt.Errorf("%s.items[%d]: kind is required", listKind, i)
		}
	}

	ulist, err := u.ToList()
	if err != nil {
		return nil, fmt.Errorf("decoding %s: %w", listKind, err)
	}

	restoreTypedListItemTypeMeta(ulist, listKind)

	var results []unstructured.Unstructured
	for i := range ulist.Items {
		item := ulist.Items[i]
		if item.Object == nil {
			return nil, fmt.Errorf("%s.items[%d] is not a Kubernetes object", listKind, i)
		}
		if nestedKind, isList := listEnvelopeKind(item.Object); isList {
			nestedWorkloads, err := expandListEnvelope(&item, nestedKind)
			if err != nil {
				return nil, fmt.Errorf("%s.items[%d]: %w", listKind, i, err)
			}
			results = append(results, nestedWorkloads...)
		} else if isSupportedWorkload(&item) || embedsPodSpec(&item) {
			results = append(results, item)
		}
	}
	return results, nil
}

// ParseLocalWorkloadsFromReader reads YAML/JSON from a reader (e.g., stdin)
// and returns unstructured objects suitable for PSS evaluation.
func ParseLocalWorkloadsFromReader(r io.Reader, source string) ([]unstructured.Unstructured, error) {
	workloads, err := ParseLocalWorkloadSourcesFromReader(r, source)
	if err != nil {
		return nil, err
	}
	return localWorkloadObjects(workloads), nil
}

// ParseLocalWorkloadSourcesFromReader is ParseLocalWorkloadsFromReader for
// callers that also handle file sources. A reader is not a file, so the
// workloads it returns have no Source.
func ParseLocalWorkloadSourcesFromReader(r io.Reader, source string) ([]LocalWorkload, error) {
	workloads, _, err := ParseLocalManifestsFromReader(r, source)
	return workloads, err
}

// ParseLocalManifestsFromReader is ParseLocalManifests for a reader. The
// objects it returns have no Source.
func ParseLocalManifestsFromReader(r io.Reader, source string) (workloads, skipped []LocalWorkload, err error) {
	data, err := io.ReadAll(io.LimitReader(r, maxWorkloadBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("reading from %s: %w", source, err)
	}
	if int64(len(data)) > maxWorkloadBytes {
		return nil, nil, fmt.Errorf("%w: reading from %s exceeded the %d byte limit", ErrWorkloadTooLarge, source, int64(maxWorkloadBytes))
	}
	objs, err := parseDocuments(data, source, "")
	if err != nil {
		return nil, nil, err
	}
	workloads, skipped = splitSkipped(objs)
	return workloads, skipped, nil
}
