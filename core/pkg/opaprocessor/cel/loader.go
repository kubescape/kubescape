package cel

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	sigyaml "sigs.k8s.io/yaml"
)

// vapdataFS bakes the vendored cel-admission-library bundle (see vapdata/README.md)
// into the binary. Embedding keeps the VAP YAML as the source of truth (per issue
// #2001) and pinned to the vendored release, with no runtime file-path lookups or
// network fetch at scan time.
//
//go:embed vapdata
var vapdataFS embed.FS

const (
	// vapdataDir is the embedded directory and, for the sanity tests, the on-disk
	// directory name (they run from the package dir).
	vapdataDir = "vapdata"
	// vapBundleFile holds the ValidatingAdmissionPolicy documents, one per `---`.
	vapBundleFile = "kubescape-validating-admission-policies.yaml"
	// controlConfigFile holds the ControlConfiguration a policy's paramKind
	// resolves against (issue #2001: params come from this file in the bundle).
	controlConfigFile = "basic-control-configuration.yaml"

	// controlIDLabel is the metadata label the bundle tags each control's policy
	// with (e.g. C-0017). Cluster-scoped helper policies carry no such label.
	controlIDLabel = "controlId"

	vapKind       = "ValidatingAdmissionPolicy"
	vapAPIVersion = "admissionregistration.k8s.io/v1"
)

// VAP is one ValidatingAdmissionPolicy from the bundle, reduced to what the
// evaluator consumes: the variables and validations already flattened into the
// evaluator's structs, plus the paramKind so resolveParams knows whether to bind
// params. The full YAML is parsed as a real ValidatingAdmissionPolicy first, so
// we keep the structure rather than a flattened string.
type VAP struct {
	ControlID   string
	PolicyName  string
	Variables   []Variable
	Validations []Validation

	// matchConditions gates whether a policy runs at all: at admission a policy
	// whose matchConditions evaluate to false is skipped and none of its
	// validations run. The evaluator honors the gate offline the same way (see
	// matchConditionsHold), so a gated policy is scanned rather than refused.
	matchConditions []MatchCondition

	// paramKind mirrors spec.paramKind; nil when the policy declares no params.
	paramKind *admissionregistrationv1.ParamKind

	// matchConstraints mirrors spec.matchConstraints: the GVKs the policy
	// applies to. Offline we use it to scope evaluation (see appliesTo), because
	// the validations self-guard by object.kind and evaluate to true for a
	// non-matching kind, which the scan would otherwise record as a pass live
	// admission never made (the object would not be matched at all).
	matchConstraints *admissionregistrationv1.MatchResources

	// failurePolicy mirrors spec.failurePolicy: how an evaluation error is
	// treated. The apiserver defaults an omitted policy to Fail, so newVAP
	// stores the resolved value (Fail when nil) rather than the raw pointer.
	failurePolicy admissionregistrationv1.FailurePolicyType

	manifest string
}

// failOnError reports whether an evaluation error denies the request. Only an
// explicit failurePolicy: Ignore changes that; every policy in the embedded
// bundle defaults to Fail.
func (v *VAP) failOnError() bool {
	return v.failurePolicy != admissionregistrationv1.Ignore
}

// TakesParams reports whether the policy declares a spec.paramKind, i.e. whether
// a binding's paramRef is something the apiserver resolves rather than ignores.
func (v *VAP) TakesParams() bool {
	return v.paramKind != nil
}

// Manifest returns the serialized YAML manifest of the ValidatingAdmissionPolicy.
func (v *VAP) Manifest() string {
	return v.manifest
}

// requireSupported reports whether the offline engine can honor this policy with
// scan/admission parity. A refusal maps to the same errored/skipped status a
// Rego eval error takes, never a silent pass or a false violation. Removing a
// guard here is the seam for when the evaluator learns to honor that input —
// matchConditions came off this list once the evaluator could evaluate the gate
// (see matchConditionsHold).
//
// A namespaceSelector is refused for a subtler reason. Its input is the
// NAMESPACE's labels, and the scan only has those when some control's match
// happened to collect Namespaces (the same best-effort behind the
// namespaceObject binding, see the scanner's celNamespaceObjectFor). Evaluating
// it against an absent namespace would silently exempt objects admission
// matches, or match objects admission exempts, depending on the selector's
// direction — both are silent parity breaks, where refusal is a loud skip. So
// it stays refused not because the input never exists, but because it is not
// GUARANTEED to exist; the seam for honoring it is guaranteeing Namespace
// collection whenever a loaded policy needs it.
//
// A paramKind is refused for the same reason. Live, a binding's ParamRef points
// the policy at real objects of that kind, so a policy taking anything other
// than the ControlConfiguration the bundle ships has no offline params at all.
// Evaluating it anyway reads params.* off the wrong object, and every such read
// is a verdict admission never made. The seam for honoring one is resolving a
// ParamRef against objects the scan collected.
//
// The other matchConstraints narrowings do not need refusing, because their
// inputs are on the scanned object itself and appliesTo evaluates them:
// objectSelector (the object's own labels) and a resource rule's operations
// and resourceNames (the object's own name).
func (v *VAP) requireSupported() error {
	if err := v.requireNamespaceSelectorSupported(); err != nil {
		return err
	}
	if err := v.requireParamKindSupported(); err != nil {
		return err
	}
	return nil
}

func (v *VAP) requireNamespaceSelectorSupported() error {
	if v.matchConstraints != nil && selectorNarrows(v.matchConstraints.NamespaceSelector) {
		return fmt.Errorf("control %q scopes matchConstraints with a namespaceSelector, whose input (namespace labels) the scan cannot guarantee to have; refusing it to preserve scan/admission parity", v.ControlID)
	}
	return nil
}

func (v *VAP) requireParamKindSupported() error {
	if v.paramKind == nil {
		return nil
	}
	shipped, err := controlConfigParamKind()
	if err != nil {
		return err
	}
	if *v.paramKind != *shipped {
		return fmt.Errorf("control %q takes params of kind %s %s, which the scan has no binding to resolve (only the bundled %s %s is available); refusing it to preserve scan/admission parity", v.ControlID, v.paramKind.APIVersion, v.paramKind.Kind, shipped.APIVersion, shipped.Kind)
	}
	return nil
}

// selectorNarrows reports whether a label selector actually narrows anything.
// Both nil and the empty selector match every object (the empty selector is
// what the apiserver defaults an omitted one to), so only a selector carrying
// requirements makes the policy one the offline engine cannot honor.
func selectorNarrows(s *metav1.LabelSelector) bool {
	return s != nil && (len(s.MatchLabels) > 0 || len(s.MatchExpressions) > 0)
}

// vapCatalog is everything indexed out of the embedded bundle. It is built once
// and reused: parsing every document on each lookup would be wasteful, and the
// bundle never changes at runtime.
type vapCatalog struct {
	// byControl maps the controlId label -> policy, for the scan path.
	byControl map[string]*VAP
	// dupControls poisons controls claimed by more than one policy: neither
	// copy silently wins, and only that control is refused (the rest of the
	// bundle keeps working).
	dupControls map[string]struct{}
	// byName maps metadata.name -> policy. Unlike byControl it covers every
	// policy in the bundle, including the cluster-scoped helpers that carry no
	// controlId, so name-keyed callers (cmd/vap --policy) can look them up.
	byName map[string]*VAP
	// dupNames poisons names used by more than one policy, same scheme as
	// dupControls.
	dupNames map[string]struct{}
}

// vapCatalogErr is reserved for whole-bundle failures (the embed cannot be read
// or decoded) — the engine genuinely cannot function then. A per-policy problem
// like a duplicate never lands here: it poisons only its own key (see the dup
// sets on vapCatalog) so one bad policy cannot take the whole engine offline.
var (
	vapCatalogOnce sync.Once
	vapCatalogVal  *vapCatalog
	vapCatalogErr  error
)

// getVAPCatalog reads the embedded bundle once and hands the bytes to
// parseVAPBundle. Splitting the two keeps the parsing logic testable with
// in-memory bundles.
func getVAPCatalog() (*vapCatalog, error) {
	vapCatalogOnce.Do(func() {
		data, err := vapdataFS.ReadFile(vapdataDir + "/" + vapBundleFile)
		if err != nil {
			vapCatalogErr = fmt.Errorf("read embedded VAP bundle: %w", err)
			return
		}
		vapCatalogVal, vapCatalogErr = parseVAPBundle(data)
	})
	return vapCatalogVal, vapCatalogErr
}

// lookupVAP resolves a control ID to its policy without the requireSupported
// gate. It fails when the control is absent from the embedded bundle rather
// than silently returning nothing, so a caller cannot quietly skip a control it
// thinks it covers. Callers that evaluate the policy offline go through loadVAP
// instead; this seam exists for metadata lookups (see catalog.go) where a
// gated policy is still a valid answer.
func lookupVAP(controlID string) (*VAP, error) {
	catalog, err := getVAPCatalog()
	if err != nil {
		return nil, err
	}
	if _, dup := catalog.dupControls[controlID]; dup {
		return nil, fmt.Errorf("control %q is defined by more than one policy in the VAP bundle; refusing it rather than pick one", controlID)
	}
	vap, ok := catalog.byControl[controlID]
	if !ok {
		return nil, fmt.Errorf("no %s for control %q in embedded bundle", vapKind, controlID)
	}
	return vap, nil
}

// loadVAP returns the policy for a control ID (threaded in from processControl,
// never read off a rule), refusing policies the offline engine cannot evaluate
// with scan/admission parity (see requireSupported).
func loadVAP(controlID string) (*VAP, error) {
	vap, err := lookupVAP(controlID)
	if err != nil {
		return nil, err
	}
	if err := vap.requireSupported(); err != nil {
		return nil, err
	}
	return vap, nil
}

// LoadVAP is the exported entry point for callers that need the VAP to resolve
// a per-binding paramRef. It does not refuse a VAP merely because its paramKind
// is not the bundled one: a binding's paramRef may point to that kind in the
// scanned input. It still refuses namespaceSelector-narrowed policies.
func LoadVAP(controlID string) (*VAP, error) {
	vap, err := lookupVAP(controlID)
	if err != nil {
		return nil, err
	}
	if err := vap.requireNamespaceSelectorSupported(); err != nil {
		return nil, err
	}
	return vap, nil
}

// VAPDocument pairs a parsed policy with the exact YAML document it was decoded
// from, so callers that turn a bundle into individual rules can keep each
// policy's source separate and re-parse it on its own.
type VAPDocument struct {
	VAP *VAP
	Raw []byte
}

// ParseVAPDocuments parses every non-empty document in data as a standalone
// ValidatingAdmissionPolicy, enforcing the same Kind, APIVersion, validation,
// offline-compatibility and duplicate-key rules as ParseVAP. Empty documents
// between separators are ignored, matching the trailing `---` kubectl permits.
// An empty stream is still an error, because a custom rule file that declares
// no policy would otherwise disappear silently.
func ParseVAPDocuments(data []byte) ([]VAPDocument, error) {
	documents, err := splitVAPStream(data)
	if err != nil {
		return nil, err
	}
	parsed, _, err := parseVAPStream(documents, func([]byte) string { return "" })
	return parsed, err
}

// ParseVAPManifest is ParseVAPDocuments for a manifest a user applies to a
// cluster, which usually holds more than the policies: their bindings, or the
// params they read. Those objects are skipped, and skipped names their kinds in
// order, so the caller can say what was not evaluated. A manifest may hold no
// policy at all; parsed is empty then.
func ParseVAPManifest(data []byte) (parsed []VAPDocument, skipped []string, err error) {
	documents, err := splitVAPStream(data)
	if err != nil {
		return nil, nil, err
	}
	return parseVAPStream(documents, otherKind)
}

// otherKind returns the kind of a document that declares an object other than a
// ValidatingAdmissionPolicy, or "" for one that has to parse as a policy. A
// document without an apiVersion or a kind is not skipped, and neither is a
// list, since it may hold policies: both are errors instead of a policy that
// disappears.
func otherKind(document []byte) string {
	var object metav1.TypeMeta
	if err := k8syaml.Unmarshal(document, &object); err != nil {
		return ""
	}
	if object.APIVersion == "" || object.Kind == vapKind || strings.HasSuffix(object.Kind, "List") {
		return ""
	}
	return object.Kind
}

// splitVAPStream returns the YAML and JSON documents in data. An empty stream is
// an error.
func splitVAPStream(data []byte) ([][]byte, error) {
	chunks, err := splitYAMLDocuments(data)
	if err != nil {
		return nil, err
	}
	if len(chunks) == 0 {
		return nil, fmt.Errorf("decode ValidatingAdmissionPolicy: empty document")
	}
	documents := make([][]byte, 0, len(chunks))
	for i, chunk := range chunks {
		values, err := splitJSONStream(chunk)
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		documents = append(documents, values...)
	}
	return documents, nil
}

// parseVAPStream parses each document as a policy, except those skip returns a
// kind for.
func parseVAPStream(documents [][]byte, skip func([]byte) string) (parsed []VAPDocument, skipped []string, err error) {
	parsed = make([]VAPDocument, 0, len(documents))
	for i, document := range documents {
		if kind := skip(document); kind != "" {
			skipped = append(skipped, kind)
			continue
		}
		vap, err := parseVAPDocument(document)
		if err != nil {
			// A bundle with one bad policy reports which document failed;
			// a single-document error keeps its existing shape.
			if len(documents) > 1 {
				return nil, nil, fmt.Errorf("document %d: %w", i+1, err)
			}
			return nil, nil, err
		}
		parsed = append(parsed, VAPDocument{VAP: vap, Raw: document})
	}
	return parsed, skipped, nil
}

// ParseVAP parses a standalone ValidatingAdmissionPolicy from raw YAML/JSON data,
// validating its Kind, APIVersion, and non-empty validations, enforcing offline
// evaluation compatibility, and rejecting multi-document streams and duplicate
// mapping keys. Use ParseVAPDocuments for a bundle that intentionally holds
// more than one policy.
func ParseVAP(data []byte) (*VAP, error) {
	documents, err := ParseVAPDocuments(data)
	if err != nil {
		return nil, err
	}
	if len(documents) != 1 {
		return nil, fmt.Errorf("expected exactly one ValidatingAdmissionPolicy document, but found multiple documents")
	}
	return documents[0].VAP, nil
}

// splitYAMLDocuments returns the non-empty documents in a YAML stream. A
// comment-only chunk is not a document: it is the preamble authors write above
// a `---` separator (for example `# @baseScore 9`), so it is attached to the
// document that follows instead of being decoded as an empty policy.
func splitYAMLDocuments(data []byte) ([][]byte, error) {
	// Decode UTF-8/UTF-16 BOMs before splitting documents on "---" lines; otherwise
	// UTF-16 multi-document streams silently truncate after the first document.
	var err error
	data, err = textencoding.DecodeBOM(data)
	if err != nil {
		return nil, fmt.Errorf("decode YAML stream: %w", err)
	}

	reader := k8syaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	var (
		documents [][]byte
		pending   []byte
	)
	for {
		doc, err := reader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("read YAML document: %w", err)
		}
		if len(bytes.TrimSpace(doc)) == 0 {
			continue
		}
		if preamble := stripLeadingSeparator(doc); isCommentOnlyYAML(preamble) {
			pending = append(pending, preamble...)
			if len(pending) > 0 && pending[len(pending)-1] != '\n' {
				pending = append(pending, '\n')
			}
			continue
		}
		if len(pending) > 0 {
			doc = append(pending, doc...)
			pending = nil
		}
		documents = append(documents, doc)
	}
	return documents, nil
}

// splitJSONStream returns each value of a document that holds JSON objects one
// after another, such as `jq -c '.items[]'` output, which the YAML reader hands
// back as a single document. Like predict pss, it reads through to the end, so
// neither a later policy nor anything that can't be read after it disappears.
// A YAML document, flow-style YAML that isn't JSON, or a single JSON value comes
// back as it is. A comment above the stream stays with the first value, the way
// a preamble belongs to the document that follows it.
func splitJSONStream(doc []byte) ([][]byte, error) {
	start := jsonStreamStart(doc)
	if start == len(doc) || doc[start] != '{' {
		return [][]byte{doc}, nil
	}
	body := doc[start:]
	decoder := json.NewDecoder(bytes.NewReader(body))
	var values [][]byte
	// A trailing comment or `...` is YAML the JSON decoder can't read, but it
	// holds no policy, so the stream ends there.
	for !jsonStreamEnded(body[decoder.InputOffset():]) {
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			if len(values) == 0 {
				return [][]byte{doc}, nil
			}
			return nil, fmt.Errorf("read JSON value %d: %w", len(values)+1, err)
		}
		values = append(values, value)
	}
	if len(values) < 2 {
		return [][]byte{doc}, nil
	}
	values[0] = append(append([]byte{}, doc[:start]...), values[0]...)
	// A comment after the stream, like `# @baseScore 9`, stays with the last
	// value, so the severity it sets is still read from that policy's Raw.
	last := len(values) - 1
	values[last] = append(append([]byte{}, values[last]...), body[decoder.InputOffset():]...)
	return values, nil
}

// jsonStreamStart returns the offset of the first character of doc that is not
// whitespace, a comment line or a `---` line. A preamble that splitYAMLDocuments
// put in front of a chunk sits above that chunk's own `---`.
func jsonStreamStart(doc []byte) int {
	offset := 0
	for offset < len(doc) {
		line := doc[offset:]
		if end := bytes.IndexByte(line, '\n'); end >= 0 {
			line = line[:end+1]
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 && trimmed[0] != '#' && !isMarkerLine(bytes.TrimRight(line, " \t\r\n"), "---") {
			return offset + len(line) - len(bytes.TrimLeft(line, " \t\r"))
		}
		offset += len(line)
	}
	return offset
}

// jsonStreamEnded reports whether rest, what follows a JSON value, holds only
// whitespace, comments and at most one `...` document end line.
func jsonStreamEnded(rest []byte) bool {
	next := bytes.TrimLeft(rest, " \t\r\n")
	if len(next) == 0 {
		return true
	}
	// Another JSON value is the usual case, so only look further when the
	// rest could be a tail.
	if next[0] != '#' && next[0] != '.' {
		return false
	}
	ended := false
	// The first line is the rest of the value's own line, where `...` can't
	// start.
	for i, line := range bytes.Split(rest, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		if i > 0 && !ended && isMarkerLine(bytes.TrimRight(line, " \t\r"), "...") {
			ended = true
			continue
		}
		return false
	}
	return true
}

// isMarkerLine reports whether line is the YAML marker, `---` or `...`, alone
// or followed by a comment.
func isMarkerLine(line []byte, marker string) bool {
	rest, ok := bytes.CutPrefix(line, []byte(marker))
	if !ok {
		return false
	}
	if len(rest) == 0 {
		return true
	}
	if rest[0] != ' ' && rest[0] != '\t' {
		return false
	}
	rest = bytes.TrimSpace(rest)
	return len(rest) == 0 || rest[0] == '#'
}

// stripLeadingSeparator drops the `---` that starts doc, keeping a comment that
// follows it on the same line. The reader returns a stream's leading separator,
// or the second of two in a row, as the first line of the next chunk, so a
// stream that starts with `---` and then a comment-only preamble or an empty
// document would otherwise look like a document of its own.
func stripLeadingSeparator(doc []byte) []byte {
	rest, ok := bytes.CutPrefix(doc, []byte("---"))
	if !ok {
		return doc
	}
	line, remainder, _ := bytes.Cut(rest, []byte("\n"))
	comment := bytes.TrimSpace(line)
	if len(comment) == 0 {
		return remainder
	}
	if comment[0] != '#' {
		return doc
	}
	out := make([]byte, 0, len(comment)+1+len(remainder))
	out = append(out, comment...)
	out = append(out, '\n')
	return append(out, remainder...)
}

// isCommentOnlyYAML reports whether doc contains only comments and blank
// lines.
func isCommentOnlyYAML(doc []byte) bool {
	for _, line := range bytes.Split(doc, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		return false
	}
	return true
}

// parseVAPDocument decodes and validates one ValidatingAdmissionPolicy
// document.
func parseVAPDocument(document []byte) (*VAP, error) {
	var policy admissionregistrationv1.ValidatingAdmissionPolicy
	if err := k8syaml.UnmarshalStrict(document, &policy); err != nil {
		return nil, fmt.Errorf("decode ValidatingAdmissionPolicy: %w", err)
	}
	if policy.Kind != vapKind || policy.APIVersion != vapAPIVersion {
		return nil, fmt.Errorf("expected %s %s, got %s %s", vapAPIVersion, vapKind, policy.APIVersion, policy.Kind)
	}
	if policy.Name == "" {
		return nil, fmt.Errorf("%s %s declares no metadata.name; refusing it rather than deriving a meaningless control ID", vapAPIVersion, vapKind)
	}
	if len(policy.Spec.Validations) == 0 {
		return nil, fmt.Errorf("ValidatingAdmissionPolicy %q declares no validations; refusing it rather than producing no verdict", policy.Name)
	}
	vap := newVAP(&policy)
	if err := vap.requireNamespaceSelectorSupported(); err != nil {
		return nil, err
	}
	return vap, nil
}

// ErrParamNotFound signals that a binding's paramRef points to an object that
// is not present in the scanned input. The caller applies the binding's
// parameterNotFoundAction: Allow means the object is admitted, Deny/empty means
// the policy cannot produce a verdict and the rule is skipped.
var ErrParamNotFound = errors.New("param object not found")

// parseVAPBundle turns a multi-document bundle into a vapCatalog.
//
// It consumes only v1 ValidatingAdmissionPolicy documents and skips everything
// else. The bundle is a mixed stream synced from cel-admission-library, which
// also ships ValidatingAdmissionPolicyBinding (and blank) documents; failing the
// whole catalog over one document we do not consume would take the entire engine
// down on a routine `make sync-vap`, so a foreign kind is skipped, not fatal.
// Policies with no controlId label (cluster-scoped helper policies) land only in
// byName: they are not addressable by control and the scan never asks for them,
// but name-keyed callers still need them.
//
// A duplicate key (controlId or name) poisons only that key: two policies
// fighting over one control or name is a real bundle bug, so neither silently
// wins — the key is dropped from its index and recorded in the matching dup set,
// and lookups refuse it. The rest of the bundle still indexes, so one bad policy
// cannot take the whole engine offline. Only an unreadable/undecodable bundle is
// a whole-bundle error.
func parseVAPBundle(data []byte) (*vapCatalog, error) {
	catalog := &vapCatalog{
		byControl:   make(map[string]*VAP),
		dupControls: make(map[string]struct{}),
		byName:      make(map[string]*VAP),
		dupNames:    make(map[string]struct{}),
	}
	decoder := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var policy admissionregistrationv1.ValidatingAdmissionPolicy
		if err := decoder.Decode(&policy); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode VAP bundle: %w", err)
		}

		if policy.Kind != vapKind || policy.APIVersion != vapAPIVersion {
			continue
		}

		vap := newVAP(&policy)
		indexUnique(catalog.byName, catalog.dupNames, vap.PolicyName, vap)
		indexUnique(catalog.byControl, catalog.dupControls, vap.ControlID, vap)
	}

	return catalog, nil
}

// indexUnique adds one policy under one key, enforcing the duplicate-poisoning
// scheme: the first occurrence indexes, a second drops the key from the index
// and marks it duplicated, and further occurrences stay poisoned. An empty key
// (a helper policy with no controlId) is simply not indexed.
func indexUnique(index map[string]*VAP, duplicates map[string]struct{}, key string, vap *VAP) {
	if key == "" {
		return
	}
	if _, poisoned := duplicates[key]; poisoned {
		return
	}
	if _, seen := index[key]; seen {
		duplicates[key] = struct{}{}
		delete(index, key)
		return
	}
	index[key] = vap
}

// newVAP flattens a parsed policy into the evaluator's structs. The message and
// messageExpression travel with each validation so the evaluator can resolve the
// violation message the same way the apiserver does. matchConditions and
// matchConstraints are carried so the evaluator can honor the gate and scope
// evaluation to the GVKs the policy applies to (see appliesTo).
//
// spec.failurePolicy is captured so the evaluator can map eval errors to the
// same pass/violation outcome the apiserver would.
func newVAP(policy *admissionregistrationv1.ValidatingAdmissionPolicy) *VAP {
	failurePolicy := policy.Spec.FailurePolicy
	if failurePolicy == nil {
		defaultPolicy := admissionregistrationv1.Fail
		failurePolicy = &defaultPolicy
	}
	matchConditions := make([]MatchCondition, 0, len(policy.Spec.MatchConditions))
	for _, c := range policy.Spec.MatchConditions {
		matchConditions = append(matchConditions, MatchCondition{Name: c.Name, Expression: c.Expression})
	}
	manifestBytes, _ := sigyaml.Marshal(policy)
	vap := &VAP{
		ControlID:        policy.Labels[controlIDLabel],
		PolicyName:       policy.Name,
		manifest:         string(manifestBytes),
		failurePolicy:    *failurePolicy,
		matchConditions:  matchConditions,
		matchConstraints: policy.Spec.MatchConstraints,
		paramKind:        policy.Spec.ParamKind,
	}
	for _, v := range policy.Spec.Variables {
		vap.Variables = append(vap.Variables, Variable{Name: v.Name, Expression: v.Expression})
	}
	for _, v := range policy.Spec.Validations {
		vap.Validations = append(vap.Validations, Validation{
			Expression:        v.Expression,
			Message:           v.Message,
			MessageExpression: v.MessageExpression,
		})
	}
	return vap
}

// ResolveParamObject returns the value bound to the evaluator's "params"
// variable for one binding's paramRef. A policy with no paramKind gets nil. A
// binding with no paramRef falls back to the bundled ControlConfiguration. A
// binding that names a specific param object is resolved from the scanned input
// via findParam. If the object is not found, ErrParamNotFound is returned so
// the caller can honor parameterNotFoundAction.
func ResolveParamObject(vap *VAP, paramRef *admissionregistrationv1.ParamRef, resourceNamespace string, findParam func(apiVersion, kind, namespace, name string) (map[string]any, bool)) (any, error) {
	if vap.paramKind == nil {
		return nil, nil
	}
	if paramRef == nil || paramRef.Name == "" {
		return resolveParams(vap)
	}
	for _, ns := range paramLookupNamespaces(paramRef, resourceNamespace) {
		if obj, ok := findParam(vap.paramKind.APIVersion, vap.paramKind.Kind, ns, paramRef.Name); ok {
			return obj, nil
		}
	}
	return nil, ErrParamNotFound
}

// paramLookupNamespaces returns the namespaces to look the param object up in,
// in order. An explicit namespace on the ref is the only candidate; without one
// the paramKind's scope decides where the object lives and offline there is no
// discovery to read that scope from, so both candidates are tried: the scanned
// resource's namespace for a namespaced kind, then the empty namespace the index
// keys a cluster-scoped one by. A kind is registered at exactly one scope, so the
// order cannot pick the wrong object. Trying only the resource's namespace missed
// the bundled ControlConfiguration (scope: Cluster) for every namespaced resource.
func paramLookupNamespaces(paramRef *admissionregistrationv1.ParamRef, resourceNamespace string) []string {
	if paramRef.Namespace != "" {
		return []string{paramRef.Namespace}
	}
	if resourceNamespace == "" {
		return []string{""}
	}
	return []string{resourceNamespace, ""}
}

// resolveParams returns the value bound to the evaluator's "params" variable. A
// policy with no paramKind gets nil (matching a live binding with no ParamRef).
// Otherwise the whole ControlConfiguration is returned so expressions can reach
// params.settings.<field>, exactly what a live ParamRef would supply.
//
// A paramKind the shipped file does not answer is an error rather than the
// config: binding the wrong object would answer the policy's params.* reads
// with another kind's fields. loadVAP refuses such a policy before we get here
// (see requireSupported), so this is the invariant kept where params are bound.
//
// The returned map is shared across calls (see controlConfig) and is treated as
// read-only: the evaluator only binds it into a CEL activation, which never
// mutates it.
func resolveParams(vap *VAP) (any, error) {
	if vap.paramKind == nil {
		return nil, nil
	}
	shipped, err := controlConfigParamKind()
	if err != nil {
		return nil, err
	}
	if *vap.paramKind != *shipped {
		return nil, fmt.Errorf("control %q takes params of kind %s %s, which the bundled %s %s cannot supply", vap.ControlID, vap.paramKind.APIVersion, vap.paramKind.Kind, shipped.APIVersion, shipped.Kind)
	}
	return controlConfig()
}

// controlConfigParamKind is the paramKind the embedded params file answers,
// read off the file's own apiVersion and kind so a `make sync-vap` that bumps
// the ControlConfiguration version carries the check with it.
func controlConfigParamKind() (*admissionregistrationv1.ParamKind, error) {
	config, err := controlConfig()
	if err != nil {
		return nil, err
	}
	apiVersion, _ := config["apiVersion"].(string)
	kind, _ := config["kind"].(string)
	if apiVersion == "" || kind == "" {
		return nil, fmt.Errorf("embedded control configuration %q declares no apiVersion/kind, so no policy's paramKind can be matched against it", controlConfigFile)
	}
	return &admissionregistrationv1.ParamKind{APIVersion: apiVersion, Kind: kind}, nil
}

// controlConfig parses the embedded ControlConfiguration once and caches it. It
// is one shared file with identical content for every params-bearing control, so
// re-reading and re-parsing it per evaluation would be wasted work.
var (
	controlConfigOnce sync.Once
	controlConfigVal  map[string]any
	controlConfigErr  error
)

func controlConfig() (map[string]any, error) {
	controlConfigOnce.Do(func() {
		data, err := vapdataFS.ReadFile(vapdataDir + "/" + controlConfigFile)
		if err != nil {
			controlConfigErr = fmt.Errorf("read embedded control configuration: %w", err)
			return
		}
		// Preserve integers as the apiserver does, including inside lists and maps.
		if err := k8syaml.Unmarshal(data, &controlConfigVal); err != nil {
			controlConfigErr = fmt.Errorf("parse embedded control configuration: %w", err)
		}
	})
	return controlConfigVal, controlConfigErr
}
