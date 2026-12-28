package anonymizer

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

type recordingTransformer struct {
	delegate Transformer
	byPrefix map[string]map[string]string
}

func newRecordingTransformer(delegate Transformer) *recordingTransformer {
	return &recordingTransformer{
		delegate: delegate,
		byPrefix: map[string]map[string]string{
			"res": {},
			"ns":  {},
			"lbl": {},
		},
	}
}

// isEncryptionTransformer reports whether the transformer is an encryption
// transformer, including when it is wrapped by a recordingTransformer.
func isEncryptionTransformer(transformer Transformer) bool {
	switch t := transformer.(type) {
	case *EncryptionTransformer:
		return true
	case *recordingTransformer:
		return isEncryptionTransformer(t.delegate)
	default:
		return false
	}
}

func (t *recordingTransformer) Transform(prefix, value string) (string, error) {
	transformed, err := t.delegate.Transform(prefix, value)
	if err != nil {
		return "", err
	}

	if replacements, ok := t.byPrefix[prefix]; ok && value != "" {
		if _, exists := replacements[value]; !exists {
			replacements[value] = transformed
		}
	}

	return transformed, nil
}

// replaceKnownIdentities rewrites complete identity tokens in plaintext
// diagnostic portions while preserving encrypted envelopes byte-for-byte.
// This avoids corrupting unrelated diagnostic words or Base64 ciphertext.
func (t *recordingTransformer) replaceKnownIdentities(value string) string {
	const envelopePrefix = "ENC[AES256_GCM,"
	const envelopeSuffix = "]"

	var result strings.Builder
	remainder := value

	for {
		start := strings.Index(remainder, envelopePrefix)
		if start < 0 {
			result.WriteString(t.replaceKnownIdentitiesInPlaintext(remainder))
			break
		}

		// Only run identity matching on the plaintext before this envelope.
		result.WriteString(
			t.replaceKnownIdentitiesInPlaintext(remainder[:start]),
		)

		// Preserve the encrypted envelope exactly as it was produced.
		remainder = remainder[start:]
		payloadStart := len(envelopePrefix)
		endOffset := strings.Index(
			remainder[payloadStart:],
			envelopeSuffix,
		)
		if endOffset < 0 {
			// A malformed or incomplete envelope is not safe to rewrite.
			// Preserve the remainder rather than risk changing ciphertext.
			result.WriteString(remainder)
			break
		}

		end := payloadStart + endOffset + len(envelopeSuffix)
		result.WriteString(remainder[:end])
		remainder = remainder[end:]
	}

	return result.String()
}

// replaceKnownIdentitiesPreservingLabelSelector rewrites known resource and
// namespace identities in a pull diagnostic while keeping already-masked
// labelSelector value pseudonyms untouched. Inside labelSelector, only each
// requirement's key (or bare existence key) is passed through identity
// masking; operators, separators, and value pseudonyms are preserved verbatim.
func (t *recordingTransformer) replaceKnownIdentitiesPreservingLabelSelector(value string) string {
	seg, ok := findDiagnosticSegment(value, "labelSelector: ", ", fieldSelector: ")
	if !ok {
		return t.replaceKnownIdentities(value)
	}
	return t.replaceKnownIdentities(value[:seg.valueStart]) +
		t.replaceKnownIdentitiesInLabelSelector(value[seg.valueStart:seg.valueEnd]) +
		t.replaceKnownIdentities(value[seg.valueEnd:])
}

func (t *recordingTransformer) isGeneratedLabelValue(value string) bool {
	if strings.HasPrefix(value, "ENC[AES256_GCM,") {
		return true
	}
	for _, transformed := range t.byPrefix["lbl"] {
		if transformed == value {
			return true
		}
	}
	return false
}

func (t *recordingTransformer) replaceKnownIdentitiesInLabelSelector(selector string) string {
	parts := splitLabelSelectorRequirements(selector)
	for i, part := range parts {
		if opStart := findLabelSelectorOperatorStart(part); opStart >= 0 {
			if part[opStart] == '<' || part[opStart] == '>' {
				rawVal := part[opStart+1:]
				trimmed := strings.TrimSpace(rawVal)
				if trimmed != "" && !t.isGeneratedLabelValue(trimmed) {
					parts[i] = t.replaceKnownIdentities(part[:opStart]) + part[opStart:opStart+1] + t.replaceKnownIdentities(rawVal)
					continue
				}
			}
			parts[i] = t.replaceKnownIdentities(part[:opStart]) + part[opStart:]
		} else {
			parts[i] = t.replaceKnownIdentities(part)
		}
	}
	return strings.Join(parts, ",")
}

// findLabelSelectorOperatorStart returns the byte offset where a label
// selector requirement's operator begins, or -1 for bare existence keys.
// Set operators ("in"/"notin") are matched only as standalone tokens after the
// key token so keys named "in"/"notin" or containing them (e.g. "domain") are
// not mistaken for the operator.
func findLabelSelectorOperatorStart(requirement string) int {
	isSelectorWhitespace := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\r' || c == '\n'
	}

	earliest := -1
	update := func(idx int) {
		if idx >= 0 && (earliest < 0 || idx < earliest) {
			earliest = idx
		}
	}

	// Skip leading whitespace and the key token so set-operator matching never
	// inspects the key itself (e.g. " in in (2)" or " notin in (2)").
	keyStart := 0
	for keyStart < len(requirement) && isSelectorWhitespace(requirement[keyStart]) {
		keyStart++
	}
	keyEnd := keyStart
	for keyEnd < len(requirement) && !isSelectorWhitespace(requirement[keyEnd]) {
		c := requirement[keyEnd]
		if c == '=' || c == '<' || c == '>' || c == '(' || (c == '!' && keyEnd+1 < len(requirement) && requirement[keyEnd+1] == '=') {
			break
		}
		keyEnd++
	}

	// Check comparison/equality operators outside parentheses.
	depth := 0
	for i := keyStart; i < len(requirement); i++ {
		switch requirement[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '!':
			if depth == 0 && i+1 < len(requirement) && requirement[i+1] == '=' {
				update(i)
			}
		case '=', '<', '>':
			if depth == 0 {
				update(i)
			}
		}
		if earliest >= 0 {
			break
		}
	}

	// Check standalone set operators ("in", "notin") after the key token and before '('.
	if open := strings.IndexByte(requirement, '('); open > keyEnd {
		for _, op := range []string{"notin", "in"} {
			search := requirement[keyEnd:open]
			offset := keyEnd
			for {
				idx := strings.Index(search, op)
				if idx < 0 {
					break
				}
				abs := offset + idx
				end := abs + len(op)
				leftWS := abs > 0 && isSelectorWhitespace(requirement[abs-1])
				rightBound := end == open || isSelectorWhitespace(requirement[end])
				if leftWS && rightBound {
					update(abs)
					break
				}
				offset = end
				search = requirement[end:open]
			}
		}
	}

	return earliest
}

func (t *recordingTransformer) replaceKnownIdentitiesInPlaintext(value string) string {
	if value == "" {
		return value
	}

	replacements := make(map[string]string)
	for _, prefix := range []string{"res", "ns"} {
		for original, transformed := range t.byPrefix[prefix] {
			if _, exists := replacements[original]; !exists {
				replacements[original] = transformed
			}
		}
	}

	if len(replacements) == 0 {
		return value
	}

	identities := make([]string, 0, len(replacements))
	for original := range replacements {
		identities = append(identities, original)
	}

	sort.Slice(identities, func(i, j int) bool {
		return len(identities[i]) > len(identities[j])
	})

	alternatives := make([]string, 0, len(identities))
	for _, identity := range identities {
		alternatives = append(alternatives, regexp.QuoteMeta(identity))
	}

	pattern := regexp.MustCompile(strings.Join(alternatives, "|"))
	matches := pattern.FindAllStringIndex(value, -1)

	if len(matches) == 0 {
		return value
	}

	isIdentityByte := func(c byte) bool {
		return (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-'
	}

	var result strings.Builder
	result.Grow(len(value))

	last := 0

	for _, match := range matches {
		start, end := match[0], match[1]

		hasLeftBoundary := start == 0 || !isIdentityByte(value[start-1])
		hasRightBoundary := end == len(value) || !isIdentityByte(value[end])
		// A trailing period ends an identity, but a period followed by
		// another identity character remains part of a dotted identifier.
		if !hasRightBoundary && value[end] == '.' {
			hasRightBoundary = end+1 == len(value) ||
				!isIdentityByte(value[end+1])
		}

		if !hasLeftBoundary || !hasRightBoundary {
			continue
		}

		result.WriteString(value[last:start])
		result.WriteString(replacements[value[start:end]])
		last = end
	}

	if last == 0 {
		return value
	}

	result.WriteString(value[last:])
	return result.String()
}

// In a valid Kubernetes label selector, < and > only occur as comparison
// operators. Capture just the operand to preserve key spelling and whitespace.
var numericLabelOperand = regexp.MustCompile(`[<>]\s*([0-9]+)`)

func (t *recordingTransformer) replacePullDiagnostic(diagnostic string) (string, error) {
	diagnostic, err := t.replaceDiagnosticIdentities(diagnostic)
	if err != nil {
		return "", err
	}

	const labelMarker = "labelSelector: "
	const fieldMarker = ", fieldSelector: "
	before, rest, ok := strings.Cut(diagnostic, labelMarker)
	if !ok {
		return diagnostic, nil
	}
	selector, after, ok := strings.Cut(rest, fieldMarker)
	if !ok {
		return diagnostic, nil
	}

	var out strings.Builder
	last := 0
	for _, match := range numericLabelOperand.FindAllStringSubmatchIndex(selector, -1) {
		start, end := match[2], match[3]
		value, err := t.Transform("lbl", selector[start:end])
		if err != nil {
			return "", fmt.Errorf("failed to transform numeric label operand: %w", err)
		}
		out.WriteString(selector[last:start])
		out.WriteString(value)
		last = end
	}
	if last == 0 {
		return diagnostic, nil
	}
	out.WriteString(selector[last:])
	return before + labelMarker + out.String() + fieldMarker + after, nil
}

// replaceSelectorIdentities uses the selector field to select the appropriate
// mapping instead of guessing whether a value is a resource name or namespace.
func (t *recordingTransformer) replaceSelectorIdentities(
	selector string,
) (string, error) {
	parts := strings.Split(selector, ",")

	for i, part := range parts {
		operatorIndex := -1
		operator := ""

		for j := 0; j < len(part); j++ {
			switch {
			case part[j] == '!' && j+1 < len(part) && part[j+1] == '=':
				operatorIndex = j
				operator = "!="
			case part[j] == '=':
				operatorIndex = j
				operator = "="
				if j+1 < len(part) && part[j+1] == '=' {
					operator = "=="
				}
			}

			if operatorIndex >= 0 {
				break
			}
		}

		if operatorIndex < 0 {
			continue
		}

		key := strings.TrimSpace(part[:operatorIndex])
		prefix := ""

		switch key {
		case "metadata.name":
			prefix = "res"
		case "metadata.namespace":
			prefix = "ns"
		default:
			// Operators with no value (in/notin sets, bare existence keys)
			// carry no identity this function owns. A label selector's
			// value is a label value, not a resource identity, so it is
			// left as written: it names the scan's own --label-selector
			// filter, which the shared report already records elsewhere.
			continue
		}

		rawValue := part[operatorIndex+len(operator):]
		trimmed := strings.TrimSpace(rawValue)

		if trimmed == "" {
			continue
		}

		// Reuse an existing mapping. EncryptionTransformer generates a
		// fresh nonce on each call, so transforming an existing identity
		// again would produce an inconsistent ciphertext.
		transformed, exists := t.byPrefix[prefix][trimmed]
		if !exists {
			var err error
			transformed, err = t.Transform(prefix, trimmed)
			if err != nil {
				return "", fmt.Errorf(
					"failed to transform selector identity %q: %w",
					trimmed,
					err,
				)
			}
		}

		leading := rawValue[:len(rawValue)-len(strings.TrimLeft(rawValue, " \t"))]
		trailing := rawValue[len(strings.TrimRight(rawValue, " \t")):]

		parts[i] = part[:operatorIndex] +
			operator +
			leading +
			transformed +
			trailing
	}

	return strings.Join(parts, ","), nil
}

// diagnosticSegment locates one `"<marker><value><endMarker>"` span inside a
// resource-pull diagnostic built as
// "failed to get resource: %v, labelSelector: %v, fieldSelector: %v, reason: %w".
type diagnosticSegment struct {
	valueStart int
	valueEnd   int
}

// findDiagnosticSegment returns the span of the value introduced by startMarker
// and ended by endMarker. It reports false when either marker is absent, so a
// diagnostic in any other shape is left untouched instead of guessed at.
func findDiagnosticSegment(diagnostic, startMarker, endMarker string) (diagnosticSegment, bool) {
	markerIndex := strings.Index(diagnostic, startMarker)
	if markerIndex < 0 {
		return diagnosticSegment{}, false
	}

	valueStart := markerIndex + len(startMarker)
	endOffset := strings.Index(diagnostic[valueStart:], endMarker)
	if endOffset < 0 {
		return diagnosticSegment{}, false
	}

	return diagnosticSegment{valueStart: valueStart, valueEnd: valueStart + endOffset}, true
}

// spliceDiagnosticSegment replaces the given span with its transformed form,
// rebuilding the diagnostic from the untouched prefix and suffix.
func spliceDiagnosticSegment(diagnostic string, seg diagnosticSegment, transformed string) string {
	return diagnostic[:seg.valueStart] + transformed + diagnostic[seg.valueEnd:]
}

// replaceDiagnosticIdentities transforms both selector spans of a resource-pull
// diagnostic: the fieldSelector's resource and namespace identities, and the
// labelSelector's label values. The label values use the same label namespace
// as labels in the rest of the report, so an arbitrary filter such as
// `app=private-name` is masked even when private-name is not a registered
// resource or namespace. Selector keys are left as written: they name the
// selector's fields, not identities.
func (t *recordingTransformer) replaceDiagnosticIdentities(
	diagnostic string,
) (string, error) {
	if seg, ok := findDiagnosticSegment(diagnostic, "labelSelector: ", ", fieldSelector: "); ok {
		selector := diagnostic[seg.valueStart:seg.valueEnd]
		if strings.TrimSpace(selector) != "" {
			transformed, err := t.replaceLabelSelectorValues(selector)
			if err != nil {
				return "", fmt.Errorf(
					"failed to transform diagnostic labelSelector: %w",
					err,
				)
			}
			diagnostic = spliceDiagnosticSegment(diagnostic, seg, transformed)
		}
	}

	seg, ok := findDiagnosticSegment(diagnostic, "fieldSelector: ", ", reason: ")
	if !ok {
		return diagnostic, nil
	}

	selector := diagnostic[seg.valueStart:seg.valueEnd]
	if strings.TrimSpace(selector) == "" {
		return diagnostic, nil
	}

	transformed, err := t.replaceSelectorIdentities(selector)
	if err != nil {
		return "", fmt.Errorf(
			"failed to transform diagnostic fieldSelector: %w",
			err,
		)
	}

	return spliceDiagnosticSegment(diagnostic, seg, transformed), nil
}

// replaceLabelSelectorValues transforms the values in a label selector with
// the label namespace. It understands equality requirements (key=value,
// key==value, key!=value) and set requirements (key in (...), key notin (...));
// existence requirements carry no value and are left as written. The selector
// is rebuilt from the original text so spacing and key spelling stay intact.
func (t *recordingTransformer) replaceLabelSelectorValues(selector string) (string, error) {
	parts := splitLabelSelectorRequirements(selector)
	for i, part := range parts {
		transformed, err := t.replaceLabelSelectorRequirement(part)
		if err != nil {
			return "", err
		}
		parts[i] = transformed
	}
	return strings.Join(parts, ","), nil
}

// splitLabelSelectorRequirements splits on commas that are not inside a set
// value's parentheses or an ENC[AES256_GCM,...] envelope, so
// `env in (prod,staging)` and encrypted selector values stay intact.
func splitLabelSelectorRequirements(selector string) []string {
	const envelopePrefix = "ENC[AES256_GCM,"
	const envelopeSuffix = "]"

	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(selector); i++ {
		if strings.HasPrefix(selector[i:], envelopePrefix) {
			endOffset := strings.Index(selector[i+len(envelopePrefix):], envelopeSuffix)
			if endOffset < 0 {
				// Unclosed envelope: leave the remainder intact as one part.
				break
			}
			i += len(envelopePrefix) + endOffset
			continue
		}
		switch selector[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, selector[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, selector[start:])
}

func (t *recordingTransformer) replaceLabelSelectorRequirement(requirement string) (string, error) {
	if open := strings.IndexByte(requirement, '('); open >= 0 {
		closeIdx := strings.LastIndexByte(requirement, ')')
		if closeIdx > open {
			values := strings.Split(requirement[open+1:closeIdx], ",")
			for i, value := range values {
				trimmed := strings.TrimSpace(value)
				if trimmed == "" {
					continue
				}
				transformed, err := t.transformLabelValue(trimmed)
				if err != nil {
					return "", err
				}
				leading := value[:len(value)-len(strings.TrimLeft(value, " \t"))]
				trailing := value[len(strings.TrimRight(value, " \t")):]
				values[i] = leading + transformed + trailing
			}
			return requirement[:open+1] + strings.Join(values, ",") + requirement[closeIdx:], nil
		}
	}

	operatorIndex := -1
	operator := ""
	for j := 0; j < len(requirement); j++ {
		switch {
		case requirement[j] == '!' && j+1 < len(requirement) && requirement[j+1] == '=':
			operatorIndex, operator = j, "!="
		case requirement[j] == '=':
			operatorIndex = j
			operator = "="
			if j+1 < len(requirement) && requirement[j+1] == '=' {
				operator = "=="
			}
		}
		if operatorIndex >= 0 {
			break
		}
	}
	if operatorIndex < 0 {
		return requirement, nil
	}

	rawValue := requirement[operatorIndex+len(operator):]
	trimmed := strings.TrimSpace(rawValue)
	if trimmed == "" {
		return requirement, nil
	}
	transformed, err := t.transformLabelValue(trimmed)
	if err != nil {
		return "", err
	}
	leading := rawValue[:len(rawValue)-len(strings.TrimLeft(rawValue, " \t"))]
	trailing := rawValue[len(strings.TrimRight(rawValue, " \t")):]
	return requirement[:operatorIndex] + operator + leading + transformed + trailing, nil
}

func (t *recordingTransformer) transformLabelValue(value string) (string, error) {
	if transformed, exists := t.byPrefix["lbl"][value]; exists {
		return transformed, nil
	}
	transformed, err := t.Transform("lbl", value)
	if err != nil {
		return "", fmt.Errorf("failed to transform label selector value %q: %w", value, err)
	}
	return transformed, nil
}

func transformScanCoverage(
	coverage *cautils.ScanCoverage,
	transformer *recordingTransformer,
) error {
	if coverage == nil || transformer == nil {
		return nil
	}

	// First register identities from every partial-pull selector.
	for i := range coverage.PartialGVRPulls {
		selector, err := transformer.replaceSelectorIdentities(
			coverage.PartialGVRPulls[i].Selector,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to transform scanCoverage.partialGVRPulls[%d].selector: %w",
				i,
				err,
			)
		}
		coverage.PartialGVRPulls[i].Selector = selector
	}

	// Transform pull diagnostics before the general identity replacement pass.
	for i := range coverage.FailedGVRPulls {
		diagnostic, err := transformer.replacePullDiagnostic(
			coverage.FailedGVRPulls[i].Error,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to transform scanCoverage.failedGVRPulls[%d].error: %w",
				i,
				err,
			)
		}
		coverage.FailedGVRPulls[i].Error = diagnostic
	}

	for i := range coverage.PartialGVRPulls {
		diagnostic, err := transformer.replacePullDiagnostic(
			coverage.PartialGVRPulls[i].Error,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to transform scanCoverage.partialGVRPulls[%d].error: %w",
				i,
				err,
			)
		}
		coverage.PartialGVRPulls[i].Error = diagnostic
	}

	// Finally rewrite diagnostics using the complete mapping while keeping the
	// already-transformed labelSelector span intact.
	for i := range coverage.FailedGVRPulls {
		coverage.FailedGVRPulls[i].Error =
			transformer.replaceKnownIdentitiesPreservingLabelSelector(coverage.FailedGVRPulls[i].Error)
	}

	for i := range coverage.PartialGVRPulls {
		coverage.PartialGVRPulls[i].Error =
			transformer.replaceKnownIdentitiesPreservingLabelSelector(coverage.PartialGVRPulls[i].Error)
	}

	for i := range coverage.NotEvaluatedControls {
		coverage.NotEvaluatedControls[i].Reason =
			transformer.replaceKnownIdentities(coverage.NotEvaluatedControls[i].Reason)
	}

	for i := range coverage.PolicyDegradations {
		coverage.PolicyDegradations[i].Reason =
			transformer.replaceKnownIdentities(coverage.PolicyDegradations[i].Reason)
	}

	for i := range coverage.SkippedManifests {
		coverage.SkippedManifests[i].Reason =
			transformer.replaceKnownIdentities(coverage.SkippedManifests[i].Reason)
	}

	return nil
}
