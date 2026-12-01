package anonymizer

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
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
