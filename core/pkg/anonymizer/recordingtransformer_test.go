package anonymizer

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestReplaceKnownIdentities_SinglePassAndAdjacentIdentities(t *testing.T) {
	transformer := &recordingTransformer{
		byPrefix: map[string]map[string]string{
			"res": {
				"alpha": "beta",
				"beta":  "gamma",
			},
			"ns": {},
		},
	}

	// Adjacent identities must both be replaced without consuming
	// the delimiter between them.
	got := transformer.replaceKnownIdentities("alpha beta")
	require.Equal(t, "beta gamma", got)

	// A generated replacement must not be transformed again.
	got = transformer.replaceKnownIdentities("alpha!")
	require.Equal(t, "beta!", got)
}

type recordingTransformerTestDelegate struct {
	failOn string
}

func (d *recordingTransformerTestDelegate) Transform(
	prefix, value string,
) (string, error) {
	if value == d.failOn {
		return "", errors.New("test transformation failure")
	}

	return "masked-" + prefix, nil
}

func TestReplaceSelectorIdentities_OperatorsAndUnknownIdentities(t *testing.T) {
	delegate := &recordingTransformerTestDelegate{}
	transformer := newRecordingTransformer(delegate)

	selector := "metadata.name=secret-pod," +
		"metadata.name==another-pod," +
		"metadata.name!=third-pod," +
		"metadata.namespace==production," +
		"metadata.namespace!=staging"

	got, err := transformer.replaceSelectorIdentities(selector)
	require.NoError(t, err)

	require.Equal(
		t,
		"metadata.name=masked-res,"+
			"metadata.name==masked-res,"+
			"metadata.name!=masked-res,"+
			"metadata.namespace==masked-ns,"+
			"metadata.namespace!=masked-ns",
		got,
	)

	// All previously unknown identities were registered through the
	// delegate and can now be consistently replaced in diagnostics.
	diagnostic := transformer.replaceKnownIdentities(
		"failed secret-pod another-pod third-pod production staging",
	)

	require.Equal(
		t,
		"failed masked-res masked-res masked-res masked-ns masked-ns",
		diagnostic,
	)
}

func TestReplaceSelectorIdentities_TransformationError(t *testing.T) {
	delegate := &recordingTransformerTestDelegate{
		failOn: "secret-pod",
	}
	transformer := newRecordingTransformer(delegate)

	_, err := transformer.replaceSelectorIdentities(
		"metadata.name==secret-pod",
	)

	require.Error(t, err)
	require.ErrorContains(t, err, "test transformation failure")
	require.Empty(t, transformer.byPrefix["res"])
}

func TestTransformScanCoverage_AnonymizesEmbeddedFieldSelectors(t *testing.T) {
	transformer := newRecordingTransformer(
		&recordingTransformerTestDelegate{},
	)

	coverage := &cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				Error: "failed to get resource: pods, labelSelector: , " +
					"fieldSelector: metadata.name==secret-pod, reason: forbidden",
			},
		},
		PartialGVRPulls: []cautils.PartialGVRPull{
			{
				Selector: "metadata.name==another-pod",
				Error: "failed to get resource: pods, labelSelector: , " +
					"fieldSelector: metadata.name==secret-pod, reason: forbidden",
			},
		},
	}

	err := transformScanCoverage(coverage, transformer)
	require.NoError(t, err)

	require.NotContains(t, coverage.FailedGVRPulls[0].Error, "secret-pod")
	require.Contains(t, coverage.FailedGVRPulls[0].Error, "masked-res")

	require.NotContains(t, coverage.PartialGVRPulls[0].Selector, "another-pod")
	require.Contains(t, coverage.PartialGVRPulls[0].Selector, "masked-res")

	require.NotContains(t, coverage.PartialGVRPulls[0].Error, "secret-pod")
	require.Contains(t, coverage.PartialGVRPulls[0].Error, "masked-res")
}

func TestReplaceDiagnosticIdentities_LeavesUnrelatedErrorsUnchanged(t *testing.T) {
	transformer := newRecordingTransformer(
		&recordingTransformerTestDelegate{},
	)

	diagnostic := "discovery failed: forbidden"
	got, err := transformer.replaceDiagnosticIdentities(diagnostic)

	require.NoError(t, err)
	require.Equal(t, diagnostic, got)
}

func TestTransformScanCoverage_RegistersAllSelectorsBeforeDiagnostics(t *testing.T) {
	transformer := newRecordingTransformer(
		&recordingTransformerTestDelegate{},
	)

	coverage := &cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{
			{Error: "failed to collect private-ns"},
		},
		PartialGVRPulls: []cautils.PartialGVRPull{
			{Error: "failed to list private-ns"},
			{Selector: "metadata.namespace==private-ns"},
		},
	}

	err := transformScanCoverage(coverage, transformer)
	require.NoError(t, err)

	require.NotContains(t, coverage.FailedGVRPulls[0].Error, "private-ns")
	require.Contains(t, coverage.FailedGVRPulls[0].Error, "masked-ns")

	require.NotContains(t, coverage.PartialGVRPulls[0].Error, "private-ns")
	require.Contains(t, coverage.PartialGVRPulls[0].Error, "masked-ns")

	require.NotContains(t, coverage.PartialGVRPulls[1].Selector, "private-ns")
	require.Contains(t, coverage.PartialGVRPulls[1].Selector, "masked-ns")
}

func TestReplaceKnownIdentities_TrailingPeriodBoundary(t *testing.T) {
	transformer := &recordingTransformer{
		byPrefix: map[string]map[string]string{
			"res": {
				"foo": "masked-foo",
			},
			"ns": {
				"private-ns": "masked-ns",
			},
		},
	}

	// A sentence-ending period must not prevent identity replacement.
	got := transformer.replaceKnownIdentities(
		"failed to list private-ns.",
	)
	require.Equal(t, "failed to list masked-ns.", got)

	// A period followed by an identity character is part of a dotted name.
	got = transformer.replaceKnownIdentities("failed to inspect foo.bar")
	require.Equal(t, "failed to inspect foo.bar", got)
}

func TestTransformScanCoverage_AnonymizesLabelSelectorInDiagnostics(t *testing.T) {
	transformer := newRecordingTransformer(
		&recordingTransformerTestDelegate{},
	)

	coverage := &cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				Error: "failed to get resource: pods, labelSelector: , " +
					"fieldSelector: metadata.namespace==production, reason: forbidden",
			},
		},
		PartialGVRPulls: []cautils.PartialGVRPull{
			{
				Selector: "metadata.namespace==staging",
				Error: "failed to get resource: pods, " +
					"labelSelector: app=production,team!=staging, " +
					"fieldSelector: metadata.name==secret-pod,metadata.namespace==production, " +
					"reason: forbidden",
			},
		},
	}

	err := transformScanCoverage(coverage, transformer)
	require.NoError(t, err)

	// The field selector's resource and namespace identities become
	// pseudonyms, and the label selector's values use the label namespace, so
	// no original selector value survives.
	require.Contains(t, coverage.PartialGVRPulls[0].Selector, "metadata.namespace==masked-ns")
	require.Contains(t, coverage.PartialGVRPulls[0].Error, "fieldSelector: metadata.name==masked-res,metadata.namespace==masked-ns")
	require.NotContains(t, coverage.PartialGVRPulls[0].Error, "secret-pod")
	require.Contains(t, coverage.FailedGVRPulls[0].Error, "fieldSelector: metadata.namespace==masked-ns")
	require.Contains(t, coverage.PartialGVRPulls[0].Error, "labelSelector: app=masked-lbl,team!=masked-lbl")
	require.NotContains(t, coverage.PartialGVRPulls[0].Error, "production")
	require.NotContains(t, coverage.PartialGVRPulls[0].Error, "staging")
}

func TestTransformScanCoverage_MasksUnregisteredLabelSelectorValues(t *testing.T) {
	transformer := newRecordingTransformer(&recordingTransformerTestDelegate{})

	coverage := &cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				Error: "failed to get resource: pods, labelSelector: app=private-name,env in (prod,staging), " +
					"fieldSelector: metadata.name==secret-pod, reason: forbidden",
			},
		},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))

	errText := coverage.FailedGVRPulls[0].Error
	require.NotContains(t, errText, "private-name")
	require.NotContains(t, errText, "prod")
	require.NotContains(t, errText, "staging")
	require.NotContains(t, errText, "secret-pod")
	require.Contains(t, errText, "labelSelector: app=masked-lbl,env in (masked-lbl,masked-lbl)")
	require.Contains(t, errText, "fieldSelector: metadata.name==masked-res")
}
