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

// replaceKnownIdentities replaces complete identity tokens only. This avoids
// corrupting unrelated diagnostic words when a resource has a short name.
func (t *recordingTransformer) replaceKnownIdentities(value string) string {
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

// replaceDiagnosticIdentities transforms resource and namespace identities
// embedded in the fieldSelector portion of a resource-pull diagnostic.
func (t *recordingTransformer) replaceDiagnosticIdentities(
	diagnostic string,
) (string, error) {
	const fieldSelectorMarker = "fieldSelector: "
	const reasonMarker = ", reason: "

	markerIndex := strings.Index(diagnostic, fieldSelectorMarker)
	if markerIndex < 0 {
		return diagnostic, nil
	}

	valueStart := markerIndex + len(fieldSelectorMarker)
	reasonIndex := strings.Index(diagnostic[valueStart:], reasonMarker)
	if reasonIndex < 0 {
		return diagnostic, nil
	}

	valueEnd := valueStart + reasonIndex
	selector := diagnostic[valueStart:valueEnd]

	if strings.TrimSpace(selector) == "" {
		return diagnostic, nil
	}

	transformed, err := t.replaceSelectorIdentities(selector)
	if err != nil {
		return "", fmt.Errorf(
			"failed to transform diagnostic field selector: %w",
			err,
		)
	}

	return diagnostic[:valueStart] + transformed + diagnostic[valueEnd:], nil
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

	// Then register identities embedded in every diagnostic field selector.
	for i := range coverage.FailedGVRPulls {
		diagnostic, err := transformer.replaceDiagnosticIdentities(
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
		diagnostic, err := transformer.replaceDiagnosticIdentities(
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

	// Finally rewrite diagnostics using the complete mapping.
	for i := range coverage.FailedGVRPulls {
		coverage.FailedGVRPulls[i].Error =
			transformer.replaceKnownIdentities(coverage.FailedGVRPulls[i].Error)
	}

	for i := range coverage.PartialGVRPulls {
		coverage.PartialGVRPulls[i].Error =
			transformer.replaceKnownIdentities(coverage.PartialGVRPulls[i].Error)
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
