package webhook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"
	"syscall"
	"unicode"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"go.yaml.in/yaml/v2"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

type localParsedInputs struct {
	validating    map[string]admissionregistrationv1.ValidatingWebhookConfiguration
	mutating      map[string]admissionregistrationv1.MutatingWebhookConfiguration
	valDecodeErrs []error
	mutDecodeErrs []error
	nsLabels      map[string]map[string]string
	subjects      []webhookcoverage.Subject
	sources       []workloadSource // indexed by Subject.Ref
	inputFiles    []string
	hasManifest   bool
}

func newLocalParsedInputs() *localParsedInputs {
	return &localParsedInputs{
		validating: make(map[string]admissionregistrationv1.ValidatingWebhookConfiguration),
		mutating:   make(map[string]admissionregistrationv1.MutatingWebhookConfiguration),
		nsLabels:   make(map[string]map[string]string),
	}
}

func analyzeLocalInputs(stdin io.Reader, paths []string, webhookPaths []string) (*analysisReport, []string, error) {
	parsed := newLocalParsedInputs()

	if len(paths) == 1 && paths[0] == "-" {
		if stdin == nil {
			return nil, nil, errors.New("stdin reader is nil")
		}
		limit := filesizelimit.GetMaxFileSize()
		data, err := io.ReadAll(io.LimitReader(stdin, limit+1))
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read stdin: %w", err)
		}
		if int64(len(data)) > limit {
			return nil, nil, fmt.Errorf("stdin exceeds maximum allowed size (%d bytes)", limit)
		}
		if err := parsed.parseBytes("<stdin>", data, true); err != nil {
			return nil, nil, err
		}
	} else {
		files, err := collectManifestFiles(paths)
		if err != nil {
			return nil, nil, err
		}
		parsed.inputFiles = append(parsed.inputFiles, files...)
		for _, f := range files {
			data, err := readBoundedFile(f)
			if err != nil {
				return nil, nil, err
			}
			if err := parsed.parseBytes(f, data, true); err != nil {
				return nil, nil, err
			}
		}
	}

	if len(webhookPaths) > 0 {
		whFiles, err := collectManifestFiles(webhookPaths)
		if err != nil {
			return nil, nil, err
		}
		parsed.inputFiles = append(parsed.inputFiles, whFiles...)
		for _, f := range whFiles {
			data, err := readBoundedFile(f)
			if err != nil {
				return nil, nil, err
			}
			// From --webhooks paths, collect webhook configurations and Namespace
			// labels without adding workloads from those files.
			if err := parsed.parseBytes(f, data, false); err != nil {
				return nil, nil, err
			}
		}
	}

	if !parsed.hasManifest {
		return nil, parsed.inputFiles, errors.New("no Kubernetes manifests found in the provided inputs")
	}

	col := parsed.toCollection()
	analysis := webhookcoverage.Analyze(webhookcoverage.Input{
		Collection:       col,
		Subjects:         parsed.subjects,
		NamespaceLabels:  parsed.nsLabels,
		SubjectsComplete: true,
	})
	return &analysisReport{
		Analysis: analysis,
		Sources:  parsed.sources,
	}, parsed.inputFiles, nil
}

func (p *localParsedInputs) toCollection() *webhookcoverage.Collection {
	col := &webhookcoverage.Collection{
		ValidatingSource: webhookcoverage.Source{Available: true, DecodeErrs: p.valDecodeErrs},
		MutatingSource:   webhookcoverage.Source{Available: true, DecodeErrs: p.mutDecodeErrs},
	}
	valNames := make([]string, 0, len(p.validating))
	for name := range p.validating {
		valNames = append(valNames, name)
	}
	sort.Strings(valNames)
	for _, name := range valNames {
		col.Validating = append(col.Validating, p.validating[name])
	}

	mutNames := make([]string, 0, len(p.mutating))
	for name := range p.mutating {
		mutNames = append(mutNames, name)
	}
	sort.Strings(mutNames)
	for _, name := range mutNames {
		col.Mutating = append(col.Mutating, p.mutating[name])
	}
	return col
}

func (p *localParsedInputs) parseBytes(sourcePath string, data []byte, includeSubjects bool) error {
	// The decoder splits documents on "---" lines, which UTF-16 text doesn't
	// contain, so everything after the first document would be dropped.
	trimmed, err := textencoding.DecodeBOM(data)
	if err != nil {
		return fmt.Errorf("failed to parse %q: %w", sourcePath, err)
	}
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return nil
	}

	// Track line numbers for YAML document starts ("---") as a clean fallback.
	docStartLines := yamlDocumentStartLines(string(trimmed))
	decoder := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(trimmed), manifestDecoderBufferSize)
	docIdx := 0
	for {
		var raw map[string]any
		err := decoder.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to parse %q (document %d): %w", sourcePath, docIdx+1, err)
		}
		if len(raw) == 0 {
			docIdx++
			continue
		}
		line := 1
		if docIdx < len(docStartLines) {
			line = docStartLines[docIdx]
		}
		if err := p.ingestObject(sourcePath, line, raw, includeSubjects); err != nil {
			return err
		}
		docIdx++
	}
	if err := checkDocumentsReadInFull(string(trimmed)); err != nil {
		return fmt.Errorf("failed to parse %q %w", sourcePath, err)
	}
	return nil
}

// checkDocumentsReadInFull returns an error if parseBytes' decoder leaves out a
// part of s. It returns only the first value of a YAML document, without an
// error for what follows, such as the later objects of a JSON stream that has a
// comment in it. Workloads left out that way would pass every --fail-on-* gate.
// It uses the decoder's YAML library: another one can fail where that reads the
// first value, and then can't tell whether anything follows it.
func checkDocumentsReadInFull(s string) error {
	_, rest, line := leadingJSONObjects(s)
	return eachYAMLDocument(rest, line, func(document string, start int) error {
		decoder := yaml.NewDecoder(strings.NewReader(document))
		for first := true; ; first = false {
			var value any
			err := decoder.Decode(&value)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if !first {
				return fmt.Errorf("(document on line %d): content after its first object was not read: separate the objects with \"---\" lines", start)
			}
			if err != nil {
				return fmt.Errorf("(document on line %d): %w", start, err)
			}
		}
	})
}

func (p *localParsedInputs) ingestObject(sourcePath string, line int, raw map[string]any, includeSubjects bool) error {
	u := &unstructured.Unstructured{Object: raw}
	gvk := u.GroupVersionKind()
	if gvk.Kind == "" {
		return nil
	}
	p.hasManifest = true

	// Expand generic List objects and typed *List objects (e.g. v1/PodList). A kind
	// ending in "List" is expanded as a typed list only when it has no
	// metadata.name or metadata.generateName.
	isTypedList := strings.HasSuffix(gvk.Kind, "List") && u.GetName() == "" && u.GetGenerateName() == ""
	if gvk.Kind == "List" || isTypedList {
		if raw["items"] == nil {
			return nil
		}
		items, found, err := unstructured.NestedSlice(raw, "items")
		if err != nil {
			return fmt.Errorf("invalid %s items in %q: %w", gvk.Kind, sourcePath, err)
		}
		if found {
			inferredKind := ""
			inferredAPIVersion := ""
			if gvk.Kind != "List" {
				inferredKind = strings.TrimSuffix(gvk.Kind, "List")
				inferredAPIVersion = gvk.GroupVersion().String()
			}
			for _, item := range items {
				itemMap, ok := item.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid %s item in %q: expected object", gvk.Kind, sourcePath)
				}
				if inferredKind != "" {
					if _, hasKind := itemMap["kind"]; !hasKind {
						itemMap["kind"] = inferredKind
					}
					if _, hasAPIVer := itemMap["apiVersion"]; !hasAPIVer && inferredAPIVersion != "" {
						itemMap["apiVersion"] = inferredAPIVersion
					}
				}
				if err := p.ingestObject(sourcePath, line, itemMap, includeSubjects); err != nil {
					return err
				}
			}
		}
		return nil
	}

	switch {
	case gvk.Group == "admissionregistration.k8s.io" && gvk.Kind == "ValidatingWebhookConfiguration":
		var cfg admissionregistrationv1.ValidatingWebhookConfiguration
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &cfg); err != nil {
			p.valDecodeErrs = append(p.valDecodeErrs, fmt.Errorf("%s (%s): %w", u.GetName(), sourcePath, err))
			return nil
		}
		p.validating[cfg.Name] = cfg
		return nil
	case gvk.Group == "admissionregistration.k8s.io" && gvk.Kind == "MutatingWebhookConfiguration":
		var cfg admissionregistrationv1.MutatingWebhookConfiguration
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &cfg); err != nil {
			p.mutDecodeErrs = append(p.mutDecodeErrs, fmt.Errorf("%s (%s): %w", u.GetName(), sourcePath, err))
			return nil
		}
		p.mutating[cfg.Name] = cfg
		return nil
	case gvk.Group == "" && gvk.Kind == "Namespace":
		var ns corev1.Namespace
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &ns); err == nil && ns.Name != "" {
			labels := make(map[string]string, len(ns.Labels))
			for k, v := range ns.Labels {
				labels[k] = v
			}
			p.nsLabels[ns.Name] = labels
		}
		if !includeSubjects {
			return nil
		}
	}

	if !includeSubjects {
		return nil
	}

	labels := u.GetLabels()
	copiedLabels := make(map[string]string, len(labels))
	for k, v := range labels {
		copiedLabels[k] = v
	}
	subj := webhookcoverage.Subject{
		APIVersion:  u.GetAPIVersion(),
		Kind:        u.GetKind(),
		Namespace:   u.GetNamespace(),
		Name:        u.GetName(),
		Labels:      copiedLabels,
		LabelsKnown: true,
		Ref:         len(p.sources),
	}
	p.subjects = append(p.subjects, subj)
	var src workloadSource
	if sourcePath != "<stdin>" {
		src = workloadSource{File: sourcePath, Line: line}
	}
	p.sources = append(p.sources, src)
	return nil
}

// manifestDecoderBufferSize is the buffer parseBytes' decoder peeks into to
// tell a JSON stream from YAML.
const manifestDecoderBufferSize = 4096

// yamlDocumentStartLines returns a line for each document that parseBytes'
// decoder, k8syaml.NewYAMLOrJSONDecoder, yields for s, so the Nth entry
// belongs to the Nth Decode.
func yamlDocumentStartLines(s string) []int {
	starts, rest, line := leadingJSONObjects(s)
	// The error is a separator the decoder rejects as well.
	_ = eachYAMLDocument(rest, line, func(_ string, start int) error {
		starts = append(starts, start)
		return nil
	})
	return starts
}

// leadingJSONObjects returns the line of each object parseBytes' decoder reads
// from s as JSON, and the rest of s, which it reads as YAML, with the line it
// starts on. It follows that decoder: input whose first non-space byte is '{'
// is read as JSON objects with encoding/json, and if one fails after at most one
// object, the decoder switches to YAML where that object ended, past whitespace
// up to and including the first newline.
func leadingJSONObjects(s string) (starts []int, rest string, line int) {
	if !k8syaml.IsJSONBuffer([]byte(s[:min(len(s), manifestDecoderBufferSize)])) {
		return nil, s, 1
	}
	decoder := json.NewDecoder(strings.NewReader(s))
	lines := lineCounter{s: s, line: 1}
	offset := 0
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if err != nil {
			if errors.Is(err, io.EOF) || len(starts) > 1 {
				// The end of a JSON stream, or an error the decoder returns too.
				return starts, "", 0
			}
			break
		}
		start := offset + len(s[offset:]) - len(strings.TrimLeftFunc(s[offset:], unicode.IsSpace))
		starts = append(starts, lines.lineAt(start))
		offset = int(decoder.InputOffset())
	}
	for i, r := range s[offset:] {
		if !unicode.IsSpace(r) {
			offset += i
			break
		}
		if r == '\n' {
			offset += i + 1
			break
		}
	}
	return starts, s[offset:], lines.lineAt(offset)
}

// eachYAMLDocument calls fn with each document that k8syaml's YAMLReader yields
// for s, whose first line is line first, and the line it starts on, until fn
// returns an error. Every line the reader reads goes into a document or is the
// separator that ends one, so a document starts on the line after the previous
// one and its separator. The line passed is the document's first line that isn't
// blank, a comment or a separator, or its first line when it has none (it then
// decodes to an empty document).
func eachYAMLDocument(s string, first int, fn func(document string, start int) error) error {
	reader := k8syaml.NewYAMLReader(bufio.NewReader(strings.NewReader(s)))
	line := first
	for {
		document, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		lines := strings.SplitAfter(string(document), "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		start := line
		for i, l := range lines {
			trimmed := strings.TrimSpace(l)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !isYAMLDocumentSeparator(l) {
				start = line + i
				break
			}
		}
		if err := fn(string(document), start); err != nil {
			return err
		}
		line += len(lines) + 1
	}
}

// lineCounter returns the 1-based line of byte offsets in s that never
// decrease, counting only the newlines since the previous offset, so a stream
// of JSON objects is counted in one pass.
type lineCounter struct {
	s       string
	counted int // offset up to which newlines are counted
	line    int // line of counted
}

func (c *lineCounter) lineAt(offset int) int {
	c.line += strings.Count(c.s[c.counted:offset], "\n")
	c.counted = offset
	return c.line
}

// isYAMLDocumentSeparator matches the separators k8syaml's YAMLReader splits
// on: "---" at the start of the line, followed by nothing but spaces or a
// comment.
func isYAMLDocumentSeparator(line string) bool {
	rest, ok := strings.CutPrefix(line, "---")
	if !ok {
		return false
	}
	rest = strings.TrimSpace(rest)
	return rest == "" || strings.HasPrefix(rest, "#")
}

type fileMetaKey struct {
	size    int64
	modTime int64
}

func collectManifestFiles(inputs []string) ([]string, error) {
	var files []string
	seenPaths := make(map[string]struct{})
	seenByMeta := make(map[fileMetaKey][]os.FileInfo)

	isDuplicate := func(path string, info os.FileInfo) bool {
		key := canonicalFileKey(path)
		if _, dup := seenPaths[key]; dup {
			return true
		}
		if info == nil {
			if st, err := os.Stat(path); err == nil {
				info = st
			}
		}
		if info != nil {
			mk := fileMetaKey{size: info.Size(), modTime: info.ModTime().UnixNano()}
			for _, prev := range seenByMeta[mk] {
				if os.SameFile(prev, info) {
					seenPaths[key] = struct{}{}
					return true
				}
			}
			seenByMeta[mk] = append(seenByMeta[mk], info)
		}
		seenPaths[key] = struct{}{}
		return false
	}

	for _, in := range inputs {
		info, err := os.Stat(in)
		if err != nil {
			return nil, fmt.Errorf("cannot access %q: %w", in, err)
		}
		if !info.IsDir() {
			if isSupportedManifestExt(in) {
				resolvedIn := resolveActualPathForOS(in)
				if !isDuplicate(resolvedIn, info) {
					files = append(files, resolvedIn)
				}
			} else {
				return nil, fmt.Errorf("unsupported file extension %q (expected .yaml, .yml, or .json)", in)
			}
			continue
		}
		walkRoot := normalizePathForOS(in)
		lstatPath := stripTrailingSeparators(walkRoot)
		linfo, lerr := os.Lstat(lstatPath)
		if lerr != nil {
			return nil, fmt.Errorf("cannot access %q: %w", in, lerr)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(lstatPath)
			if err != nil {
				return nil, fmt.Errorf("cannot resolve symlink directory %q: %w", in, err)
			}
			walkRoot = resolved
		} else if resolved, err := filepath.EvalSymlinks(walkRoot); err == nil {
			// Resolve symlinked parent + ".." segments so WalkDir does not
			// walk a path that later helpers might clean lexically.
			walkRoot = resolved
		}
		err = filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if isSupportedManifestExt(path) {
				resolvedPath := resolveActualPathForOS(path)
				if !isDuplicate(resolvedPath, nil) {
					files = append(files, resolvedPath)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed walking directory %q: %w", in, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

func stripTrailingSeparators(path string) string {
	vol := filepath.VolumeName(path)
	rest := strings.TrimRightFunc(path[len(vol):], isPathSeparatorRune)
	if rest == "" && len(path) > len(vol) {
		return path[:len(vol)+1]
	}
	return vol + rest
}

// normalizePathForOS aligns paths with OS kernel normalization order before
// symlink resolution. On Windows, Win32 collapses "." and ".." lexically
// before following reparse points; on POSIX, symlinks are resolved per
// component before parent traversal.
func normalizePathForOS(path string) string {
	if goruntime.GOOS == "windows" {
		if abs, err := filepath.Abs(path); err == nil {
			return abs
		}
		return filepath.Clean(path)
	}
	return path
}

// resolveActualPathForOS resolves path to the filesystem target actually
// accessed by the OS, falling back to the OS-normalized path if symlink
// evaluation fails.
func resolveActualPathForOS(path string) string {
	normalized := normalizePathForOS(path)
	if resolved, err := filepath.EvalSymlinks(normalized); err == nil {
		return resolved
	}
	return normalized
}

func canonicalFileKey(path string) string {
	// Normalize lexically on Windows (matching Win32 open/stat) and follow
	// symlinks first on POSIX before calling Abs/Clean. Preserve on-disk
	// casing so Windows case-sensitive directories keep distinct keys; on
	// case-insensitive directories EvalSymlinks (toNorm) normalizes casing
	// and isDuplicate falls back to os.SameFile.
	normalized := normalizePathForOS(path)
	if resolved, err := filepath.EvalSymlinks(normalized); err == nil {
		if abs, err := filepath.Abs(resolved); err == nil {
			return canonicalPath(abs)
		}
		return resolved
	}
	cleaned := filepath.Clean(normalized)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	return canonicalPath(cleaned)
}

func isSupportedManifestExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml", ".json":
		return true
	default:
		return false
	}
}

func readBoundedFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	limit := filesizelimit.GetMaxFileSize()
	if info.Size() > limit {
		return nil, fmt.Errorf("%q exceeds maximum manifest size (%d bytes)", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading %q: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%q exceeds maximum manifest size (%d bytes)", path, limit)
	}
	return data, nil
}

// clusterAnalyzeFn is overridable in tests so cluster-mode CLI flows can be
// verified without a live Kubernetes cluster.
var clusterAnalyzeFn = analyzeClusterInputs

func analyzeClusterInputs(ctx context.Context, namespace string) (*analysisReport, error) {
	k8s := k8sinterface.NewKubernetesApi()
	if k8s == nil || k8s.DynamicClient == nil {
		return nil, errors.New("failed to initialize Kubernetes client; check kubeconfig or context")
	}

	col, err := webhookcoverage.Collect(ctx, k8s)
	if err != nil {
		return nil, fmt.Errorf("failed to collect webhook configurations: %w", err)
	}

	nsLabels := make(map[string]map[string]string)
	nsClient := k8s.DynamicClient.Resource(schema.GroupVersionResource{Version: "v1", Resource: "namespaces"})
	if namespace != "" {
		if item, err := nsClient.Get(ctx, namespace, metav1.GetOptions{}); err == nil && item != nil {
			labels := make(map[string]string, len(item.GetLabels()))
			for k, v := range item.GetLabels() {
				labels[k] = v
			}
			nsLabels[item.GetName()] = labels
		}
	} else if nsList, err := nsClient.List(ctx, metav1.ListOptions{}); err == nil {
		for _, item := range nsList.Items {
			labels := make(map[string]string, len(item.GetLabels()))
			for k, v := range item.GetLabels() {
				labels[k] = v
			}
			nsLabels[item.GetName()] = labels
		}
	}

	var subjects []webhookcoverage.Subject
	subjectsComplete := true
	for _, key := range webhookcoverage.WorkloadResourceKeys() {
		parts := strings.Split(key, "/")
		if len(parts) != 3 {
			continue
		}
		gvr := schema.GroupVersionResource{Group: parts[0], Version: parts[1], Resource: parts[2]}
		var list *unstructured.UnstructuredList
		if namespace != "" {
			list, err = k8s.DynamicClient.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
		} else {
			list, err = k8s.DynamicClient.Resource(gvr).List(ctx, metav1.ListOptions{})
		}
		if err != nil {
			if !apierrors.IsNotFound(err) {
				subjectsComplete = false
			}
			continue
		}
		for _, item := range list.Items {
			labels := make(map[string]string, len(item.GetLabels()))
			for k, v := range item.GetLabels() {
				labels[k] = v
			}
			subjects = append(subjects, webhookcoverage.Subject{
				APIVersion:  item.GetAPIVersion(),
				Kind:        item.GetKind(),
				Namespace:   item.GetNamespace(),
				Name:        item.GetName(),
				Labels:      labels,
				LabelsKnown: true,
			})
		}
	}

	analysis := webhookcoverage.Analyze(webhookcoverage.Input{
		Collection:       col,
		Subjects:         subjects,
		NamespaceLabels:  nsLabels,
		SubjectsComplete: subjectsComplete,
	})
	return &analysisReport{Analysis: analysis}, nil
}
