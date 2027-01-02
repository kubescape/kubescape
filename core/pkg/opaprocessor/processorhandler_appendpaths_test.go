package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppendPaths_QuotesOverflowingDigits(t *testing.T) {
	const big = "12345678901234567890"

	assisted := reporthandling.AssistedRemediation{
		DeletePaths: []string{
			"data[" + big + "]",
			"data[12345]",
			"data['" + big + "']",
			"data[api_token]",
		},
		ReviewPaths: []string{
			"metadata.annotations[" + big + "]",
		},
		FixPaths: []armotypes.FixPath{
			{Path: "data[" + big + "]", Value: "fixed=value[" + big + "]"},
			{Path: "spec.containers[0].image", Value: "nginx:1.27"},
		},
		FixCommand: "kubectl patch configmap c --type=json -p '[{\"op\":\"replace\",\"path\":\"/data/" + big + "\"}]'",
	}

	wantAssisted := reporthandling.AssistedRemediation{
		DeletePaths: []string{
			"data[" + big + "]",
			"data[12345]",
			"data['" + big + "']",
			"data[api_token]",
		},
		ReviewPaths: []string{
			"metadata.annotations[" + big + "]",
		},
		FixPaths: []armotypes.FixPath{
			{Path: "data[" + big + "]", Value: "fixed=value[" + big + "]"},
			{Path: "spec.containers[0].image", Value: "nginx:1.27"},
		},
		FixCommand: assisted.FixCommand,
	}

	existing := []armotypes.PosturePaths{{ResourceID: "other", DeletePath: "spec.hostNetwork"}}
	got := appendPaths(existing, assisted, "cm-1")

	assert.Equal(t, wantAssisted, assisted, "appendPaths must not mutate the caller's AssistedRemediation")
	require.Len(t, got, 1+4+1+2+1)

	assert.Equal(t, armotypes.PosturePaths{ResourceID: "cm-1", DeletePath: "data['" + big + "']"}, got[1])
	assert.Equal(t, armotypes.PosturePaths{ResourceID: "cm-1", DeletePath: "data[12345]"}, got[2])
	assert.Equal(t, armotypes.PosturePaths{ResourceID: "cm-1", DeletePath: "data['" + big + "']"}, got[3])
	assert.Equal(t, armotypes.PosturePaths{ResourceID: "cm-1", DeletePath: "data[api_token]"}, got[4])
	assert.Equal(t, armotypes.PosturePaths{ResourceID: "cm-1", ReviewPath: "metadata.annotations['" + big + "']"}, got[5])
	assert.Equal(t, armotypes.FixPath{Path: "data['" + big + "']", Value: "fixed=value[" + big + "]"}, got[6].FixPath)
	assert.Equal(t, armotypes.FixPath{Path: "spec.containers[0].image", Value: "nginx:1.27"}, got[7].FixPath)
	assert.Equal(t, assisted.FixCommand, got[8].FixCommand, "FixCommand is a command, not a path")
}
