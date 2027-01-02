package resourcesprioritization

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
)

func TestPrioritizeResourcesWithoutControls(t *testing.T) {
	session := &cautils.OPASessionObj{AllPolicies: &cautils.Policies{}}
	assert.NoError(t, (&ResourcesPrioritizationHandler{}).PrioritizeResources(session))
}
