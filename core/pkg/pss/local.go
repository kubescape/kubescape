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
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/kubescape/kubescape/v4/core/pkg/openshifttemplate"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	strictjson "sigs.k8s.io/json"

	"gopkg.in/yaml.v3"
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
	// A workload taken from a List is located at its item, or at the List when
	// the item cannot be told apart from another object (see listItemNodes).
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
	if run.ColumnKind != nil {
		var columnKind string
		if json.Unmarshal(run.ColumnKind, &columnKind) != nil || columnKind != "utf16CodeUnits" {
			return false
		}
	}
	driver := run.Tool.Driver
	return driver.Name == "kubescape" && driver.InformationURI == "https://kubescape.io" &&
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
		start := Source{File: file, Line: docLine, Column: 1, UTF16Column: 1}
		location, previousOffset := start, 0
		text := &documentText{doc: doc, start: start}
		recordCount := 0
		for recordIndex := 0; ; recordIndex++ {
			recordCount = recordIndex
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
			// verbatim is whether raw was found as written in doc, at offset.
			var offset int
			var verbatim bool
			if file != "" {
				offset, searchFrom, verbatim = recordOffset(doc, raw, searchFrom)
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

			if listKind, isList := listEnvelopeKind(u.Object); isList || olmbundle.Is(u.Object) {
				// Each item is located at its own node in the record, where
				// one can be found; otherwise at the List.
				var listText *recordText
				if src != nil {
					listText = parseRecordText(text, raw, offset, verbatim)
				}
				var listNode *yaml.Node
				if listText != nil {
					listNode = listText.root
				}
				members, err := expandListEnvelope(&u, listKind, listNode)
				if err != nil {
					return nil, fmt.Errorf("document %d record %d in %s: %w", docIndex, recordIndex, source, err)
				}
				for _, m := range members {
					itemSrc := src
					if m.node != nil {
						if itemLocation, ok := listText.locationOf(m.node); ok {
							itemSrc = &itemLocation
						}
					}
					results = append(results, LocalWorkload{Unstructured: m.object, Source: itemSrc})
				}
			} else if isSupportedWorkload(&u) || embedsPodSpec(&u) {
				results = append(results, LocalWorkload{Unstructured: u, Source: src})
			}
		}
		if err := validateDocumentTail(doc, recordCount); err != nil {
			errRecord, wrapped := err.(*documentRecordError)
			if wrapped {
				return nil, fmt.Errorf("decoding document %d record %d in %s: %w", docIndex, errRecord.record, source, errRecord.err)
			}
			return nil, fmt.Errorf("decoding document %d record %d in %s: %w", docIndex, recordCount, source, err)
		}
		docIndex++
	}
	return results, nil
}

type documentRecordError struct {
	record int
	err    error
}

func (e *documentRecordError) Error() string { return e.err.Error() }
func (e *documentRecordError) Unwrap() error { return e.err }

// trimYAMLWhitespace skips leading ASCII spaces, tabs, and any YAML line break
// recognized by lineBreakLen (CR LF, CR, LF, NEL, U+2028, U+2029).
func trimYAMLWhitespace(data []byte) []byte {
	for len(data) > 0 {
		if data[0] == ' ' || data[0] == '\t' {
			data = data[1:]
			continue
		}
		if n := lineBreakLen(data); n > 0 {
			data = data[n:]
			continue
		}
		break
	}
	return data
}

// skipToLineBreak returns the slice immediately after the first YAML line
// break (see lineBreakLen), or nil if no line break is present.
func skipToLineBreak(data []byte) []byte {
	for i := 0; i < len(data); i++ {
		if n := lineBreakLen(data[i:]); n > 0 {
			return data[i+n:]
		}
	}
	return nil
}

// skipYAMLBlanksAndComments skips leading whitespace (including YAML line
// breaks) and '#' comment lines.
func skipYAMLBlanksAndComments(data []byte) []byte {
	for len(data) > 0 {
		trimmed := trimYAMLWhitespace(data)
		if len(trimmed) == 0 || trimmed[0] != '#' {
			return trimmed
		}
		data = skipToLineBreak(trimmed)
	}
	return nil
}

// isTrailingYAMLCommentOrDocEnd reports whether data (immediately after a
// decoded JSON value) contains only whitespace (including YAML line breaks),
// '#' comments, and one or more optional YAML document-end markers ("...")
// starting at column 1.
func isTrailingYAMLCommentOrDocEnd(data []byte) bool {
	pos := data
	atLineStart := false
	for len(pos) > 0 {
		if n := lineBreakLen(pos); n > 0 {
			atLineStart = true
			pos = pos[n:]
			continue
		}
		switch pos[0] {
		case ' ', '\t':
			atLineStart = false
			pos = pos[1:]
		case '#':
			pos = skipToLineBreak(pos)
			atLineStart = true
		default:
			if atLineStart && bytes.HasPrefix(pos, []byte("...")) {
				after := pos[3:]
				if len(after) == 0 || after[0] == ' ' || after[0] == '\t' || lineBreakLen(after) > 0 {
					pos = after
					atLineStart = false
					continue
				}
			}
			return false
		}
	}
	return true
}

// validateDocumentTail guards against k8syaml.NewYAMLOrJSONDecoder switching
// from JSON stream mode to YAML after 0 or 1 JSON records when it hits a '#'
// comment and silently dropping subsequent root values. Pure JSON streams and
// single JSON objects (even with valid JSON escapes such as "\/" or surrogate
// pairs) followed only by whitespace, comments, or explicit YAML "..."
// document-end markers are accepted without passing JSON syntax through yaml.v3.
// A single JSON record followed by a '#' comment and one trailing document is
// also accepted because the decoder returns both records without dropping any.
func validateDocumentTail(doc []byte, fallbackRecord int) error {
	return validateDocumentTailWithOffset(doc, fallbackRecord, 0, true)
}

func validateDocumentTailWithOffset(doc []byte, fallbackRecord, recordOffset int, allowCommentSwitch bool) error {
	leading := skipYAMLBlanksAndComments(doc)
	if len(leading) == 0 {
		return nil
	}
	hasLeadingComment := len(trimYAMLWhitespace(doc)) != len(leading)
	if leading[0] == '{' || leading[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(leading))
		var afterFirst int64
		for rec := 0; ; rec++ {
			var raw json.RawMessage
			err := dec.Decode(&raw)
			if err == io.EOF {
				if hasLeadingComment && rec > 1 {
					return &documentRecordError{
						record: recordOffset + 1,
						err:    fmt.Errorf("multiple JSON records after leading comment without '---' separator"),
					}
				}
				return nil
			}
			if err != nil {
				if rec == 0 {
					// Not a JSON value (for example a YAML flow mapping with
					// unquoted keys); fall back to single-document YAML check.
					break
				}
				// If a single JSON value was followed only by whitespace,
				// '#' comments, or explicit YAML document-end markers, keep
				// the document valid (preserving JSON escapes like "\/" and
				// surrogate pairs that yaml.v3 rejects).
				rem := leading[afterFirst:]
				if rec == 1 && isTrailingYAMLCommentOrDocEnd(rem) {
					return nil
				}
				// When the first JSON record is followed by a '#' comment and
				// exactly one trailing document, k8syaml.NewYAMLOrJSONDecoder
				// switches to YAML and returns both records without dropping
				// anything. Validate the post-comment tail as a single document
				// so any further record that would be dropped still fails.
				if rec == 1 && allowCommentSwitch && !hasLeadingComment {
					if trimmedRem := trimYAMLWhitespace(rem); len(trimmedRem) > 0 && trimmedRem[0] == '#' {
						return validateDocumentTailWithOffset(rem, fallbackRecord, 1, false)
					}
				}
				return &documentRecordError{record: recordOffset + rec, err: err}
			}
			if rec == 0 {
				afterFirst = dec.InputOffset()
			}
		}
	}
	if err := validateSingleYAMLDocument(doc); err != nil {
		return &documentRecordError{record: fallbackRecord, err: err}
	}
	return nil
}

// validateSingleYAMLDocument ensures a non-JSON segment contains at most one
// YAML document.
func validateSingleYAMLDocument(doc []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var first yaml.Node
	if err := dec.Decode(&first); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return err
		}
		return fmt.Errorf("multiple YAML documents without '---' separator")
	}
	return nil
}

// recordOffset returns the offset in doc of a record the decoder returned as
// raw, the offset to search for the next record from, and whether raw was
// found as written. A JSON record is decoded verbatim, and the decoder reads
// the records of a stream one after another with only whitespace between
// them, so a record starts at the first other byte after the previous one.
// A YAML document is converted to JSON first and decodes to a single record,
// which is placed at the first line of content after the previous record:
// the decoder can also switch to YAML after a JSON record. The record is
// found as written there when it is JSON too.
//
// raw is not searched for elsewhere in doc: the same text in a comment, or
// after other YAML, is not where the record is.
func recordOffset(doc, raw []byte, searchFrom int) (offset, next int, verbatim bool) {
	from := searchFrom
	if from == 0 {
		// A later document of a file can start with a byte order mark.
		from = len(doc) - len(bytes.TrimPrefix(doc, []byte("\uFEFF")))
	}
	offset = from
	for offset < len(doc) && isJSONWhitespace(doc[offset]) {
		offset++
	}
	if bytes.HasPrefix(doc[offset:], raw) {
		return offset, offset + len(raw), true
	}
	offset = from + contentOffset(doc[from:])
	if bytes.HasPrefix(doc[offset:], raw) {
		return offset, offset + len(raw), true
	}
	return offset, searchFrom, false
}

// isJSONWhitespace reports whether b is whitespace between JSON values.
func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// documentText is the text of a document, and finds the location in the file
// of an offset in it. The records of a document share one, so that locating
// the items of every List in a JSON stream reads the document once.
type documentText struct {
	// doc is the document, which starts at start in the file.
	doc   []byte
	start Source

	// newlines is the offset in doc of each "\n", built on first use.
	newlines []int
	indexed  bool
	// last is the most recently located offset, and lastSource its location,
	// from which a later offset on the same line is found.
	last       int
	lastSource Source
	located    bool
}

// locationOf returns the location in the file of offset in the document. Lines
// are counted by "\n" only, as in the rest of the file. Source.advance then
// counts the columns from the start of the line, or from the last offset
// located, when that is earlier on the same line.
func (d *documentText) locationOf(offset int) Source {
	if !d.indexed {
		d.indexed = true
		for i, b := range d.doc {
			if b == '\n' {
				d.newlines = append(d.newlines, i)
			}
		}
	}
	before := sort.SearchInts(d.newlines, offset)
	from := 0
	if before > 0 {
		from = d.newlines[before-1] + 1
	}
	location := d.start
	location.Line += before
	if d.located && from <= d.last && d.last <= offset {
		location, from = d.lastSource, d.last
	}
	location.advance(d.doc[from:offset])
	d.last, d.lastSource, d.located = offset, location, true
	return location
}

// recordText is the text of one record of a document, parsed into YAML nodes
// so that the objects inside it can be located.
type recordText struct {
	doc *documentText
	// text is the record's text, and start its offset in doc.
	text  []byte
	start int
	// root is the record's top-level node.
	root *yaml.Node

	// lineStarts[i] is the offset in text of column 1 of the parser's line
	// i+1. It is built on first use, so that locating every item of a List
	// reads the text once.
	lineStarts []int
	// last is the most recently located node's line, column and offset in
	// text, from which the next node on the same line is found.
	lastLine, lastColumn, lastOffset int
}

// parseRecordText parses the text of a record found at offset in doc. A record
// found verbatim is a JSON value, which is also YAML, and is parsed on its own;
// any other record is the whole YAML document. It returns nil when the text
// does not parse, and the record's objects are then not located.
func parseRecordText(doc *documentText, raw []byte, offset int, verbatim bool) *recordText {
	r := &recordText{doc: doc, text: doc.doc}
	if verbatim {
		r.text, r.start = doc.doc[offset:offset+len(raw)], offset
	}
	var root yaml.Node
	if err := yaml.Unmarshal(r.text, &root); err != nil {
		return nil
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil
	}
	r.root = root.Content[0]
	return r
}

// locationOf returns the location in the file of node, which is in r.root, and
// whether node was found. The parser counts lines and columns from 1, and
// columns in characters, so they are converted to a byte offset first.
//
// The parser ends a line at every YAML line break (see lineBreakLen), also
// one inside a quoted string, and not only at "\n". Counting only "\n" here
// would put an object that follows such a break on a later line, which can
// be another object's.
func (r *recordText) locationOf(node *yaml.Node) (Source, bool) {
	if r.lineStarts == nil {
		// The parser takes a byte order mark at the start of the text, which
		// a later document of a file can have, as no column of its own.
		first := 0
		if bytes.HasPrefix(r.text, []byte("\uFEFF")) {
			first = len("\uFEFF")
		}
		r.lineStarts = []int{first}
		for i := first; i < len(r.text); {
			if n := lineBreakLen(r.text[i:]); n > 0 {
				i += n
				r.lineStarts = append(r.lineStarts, i)
			} else {
				i++
			}
		}
	}
	if node.Line < 1 || node.Line > len(r.lineStarts) || node.Column < 1 {
		return Source{}, false
	}

	// Walk to the node's column from the start of its line, or from the
	// last node located, when that is earlier on the same line, as the
	// items of a List on one line are.
	at, offset := 1, r.lineStarts[node.Line-1]
	if r.lastLine == node.Line && r.lastColumn <= node.Column {
		at, offset = r.lastColumn, r.lastOffset
	}
	for ; at < node.Column; at++ {
		if offset >= len(r.text) || lineBreakLen(r.text[offset:]) > 0 {
			return Source{}, false
		}
		_, size := utf8.DecodeRune(r.text[offset:])
		offset += size
	}

	r.lastLine, r.lastColumn, r.lastOffset = node.Line, node.Column, offset
	return r.doc.locationOf(r.start + offset), true
}

// lineBreakLen returns the length of the line break text starts with, or 0.
// These are the breaks the YAML parser counts lines by: CR LF, CR, LF, NEL,
// and the Unicode line and paragraph separators.
func lineBreakLen(text []byte) int {
	switch {
	case bytes.HasPrefix(text, []byte("\r\n")):
		return 2
	case len(text) > 0 && (text[0] == '\r' || text[0] == '\n'):
		return 1
	case bytes.HasPrefix(text, []byte("\u0085")):
		return 2
	case bytes.HasPrefix(text, []byte("\u2028")), bytes.HasPrefix(text, []byte("\u2029")):
		return 3
	}
	return 0
}

// listItemNodes returns the node of each item of a List whose mapping node is
// list, as sequenceNodes does.
func listItemNodes(list *yaml.Node, count int) []*yaml.Node {
	return sequenceNodes(list, "items", count)
}

// sequenceNodes returns the node of each item in the sequence field, such as
// "items", of the List whose mapping node is list, when the nodes are certain
// to be those items: the List writes the field once, as a sequence of count
// objects that are not aliases, and has no alias key, "<<" merge key or
// "!!binary" key. An alias's position is that of the anchored object, which is
// another item or not an item at all. Otherwise it returns nil, or a nil entry
// for an item that cannot be located.
func sequenceNodes(list *yaml.Node, field string, count int) []*yaml.Node {
	items := fieldNode(list, field)
	if items == nil || items.Kind != yaml.SequenceNode || len(items.Content) != count {
		return nil
	}
	nodes := make([]*yaml.Node, count)
	for i, item := range items.Content {
		if item.Kind == yaml.MappingNode {
			nodes[i] = item
		}
	}
	return nodes
}

// fieldNode returns the node of a field in the mapping node list, when it is
// certain to be the value the decoder read, or nil.
func fieldNode(list *yaml.Node, field string) *yaml.Node {
	if list == nil || list.Kind != yaml.MappingNode {
		return nil
	}
	var items *yaml.Node
	for i := 0; i+1 < len(list.Content); i += 2 {
		key := list.Content[i]
		if key.Kind == yaml.AliasNode || (key.Kind == yaml.ScalarNode && (key.Value == "<<" || key.ShortTag() == "!!binary")) {
			// An alias key can stand for the field, as can the Base64 of a
			// "!!binary" key, and a merge key can bring in items of its own.
			// Each can replace the written field in the decoded object, so no
			// node is certain.
			return nil
		}
		if key.Kind != yaml.ScalarNode || key.Value != field {
			continue
		}
		if items != nil {
			// Which of two equal fields the decoder kept is not known here.
			return nil
		}
		items = list.Content[i+1]
	}
	return items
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
	if kind == "List" || openshifttemplate.Is(obj) {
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

// listMember is an object taken from a List, and its node in the List's
// YAML nodes, or nil when it was not located.
type listMember struct {
	object unstructured.Unstructured
	node   *yaml.Node
}

// expandListEnvelope unpacks a Kubernetes List or typed-list envelope (e.g. PodList),
// restoring item type metadata if omitted, and recursively unwrapping any nested lists.
// node is the List's mapping node, or nil when the List is not to be located.
func expandListEnvelope(u *unstructured.Unstructured, listKind string, node *yaml.Node) ([]listMember, error) {
	if openshifttemplate.Is(u.Object) {
		return expandOpenShiftTemplate(u, node)
	}
	if olmbundle.Is(u.Object) {
		return expandClusterServiceVersion(u, node)
	}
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

	// ToList keeps every item, in order, so item i is the i-th entry of items.
	itemNodes := listItemNodes(node, len(items))
	if len(ulist.Items) != len(items) {
		itemNodes = nil
	}

	var results []listMember
	for i := range ulist.Items {
		item := ulist.Items[i]
		if item.Object == nil {
			return nil, fmt.Errorf("%s.items[%d] is not a Kubernetes object", listKind, i)
		}
		var itemNode *yaml.Node
		if itemNodes != nil {
			itemNode = itemNodes[i]
		}
		if nestedKind, isList := listEnvelopeKind(item.Object); isList || olmbundle.Is(item.Object) {
			nestedMembers, err := expandListEnvelope(&item, nestedKind, itemNode)
			if err != nil {
				return nil, fmt.Errorf("%s.items[%d]: %w", listKind, i, err)
			}
			// An item of a nested List that was not located is located at
			// the nested List, as near as is known.
			for j := range nestedMembers {
				if nestedMembers[j].node == nil {
					nestedMembers[j].node = itemNode
				}
			}
			results = append(results, nestedMembers...)
		} else if isSupportedWorkload(&item) || embedsPodSpec(&item) {
			results = append(results, listMember{object: item, node: itemNode})
		}
	}
	return results, nil
}

// expandOpenShiftTemplate is expandListEnvelope for an OpenShift Template, whose
// objects are read with the default values of its parameters.
func expandOpenShiftTemplate(u *unstructured.Unstructured, node *yaml.Node) ([]listMember, error) {
	objects, err := openshifttemplate.Objects(u.Object)
	if err != nil {
		return nil, err
	}
	nodes := sequenceNodes(node, openshifttemplate.ObjectsField, len(objects))
	var results []listMember
	for i, object := range objects {
		if object.Err != nil {
			return nil, object.Err
		}
		item := unstructured.Unstructured{Object: object.Object}
		if item.GetKind() == "" {
			return nil, fmt.Errorf("%s.%s[%d]: kind is required", openshifttemplate.Kind, openshifttemplate.ObjectsField, i)
		}
		var itemNode *yaml.Node
		if nodes != nil {
			itemNode = nodes[i]
		}
		if nestedKind, isList := listEnvelopeKind(item.Object); isList || olmbundle.Is(item.Object) {
			nested, err := expandListEnvelope(&item, nestedKind, itemNode)
			if err != nil {
				return nil, fmt.Errorf("%s.%s[%d]: %w", openshifttemplate.Kind, openshifttemplate.ObjectsField, i, err)
			}
			for j := range nested {
				if nested[j].node == nil {
					nested[j].node = itemNode
				}
			}
			results = append(results, nested...)
		} else if isSupportedWorkload(&item) || embedsPodSpec(&item) {
			results = append(results, listMember{object: item, node: itemNode})
		}
	}
	return results, nil
}

// expandClusterServiceVersion returns the Deployments that OLM creates for an
// operator. node is the mapping node of the ClusterServiceVersion, or nil when
// they are not to be located.
func expandClusterServiceVersion(u *unstructured.Unstructured, node *yaml.Node) ([]listMember, error) {
	objects, err := olmbundle.Deployments(u.Object)
	if err != nil {
		return nil, err
	}
	var results []listMember
	for _, object := range objects {
		item := unstructured.Unstructured{Object: object.Object}
		if !isSupportedWorkload(&item) {
			continue
		}
		path, index := olmbundle.SectionPath(object.Position[0]), object.Position[1]
		list := node
		for _, key := range path[:len(path)-1] {
			list = fieldNode(list, key)
		}
		member := listMember{object: item}
		if entries := fieldNode(list, path[len(path)-1]); entries != nil && entries.Kind == yaml.SequenceNode && index < len(entries.Content) && entries.Content[index].Kind == yaml.MappingNode {
			member.node = entries.Content[index]
		}
		results = append(results, member)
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
