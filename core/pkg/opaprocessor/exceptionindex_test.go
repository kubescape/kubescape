package opaprocessor

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUpdateResults_ComparesInlineExceptionsWithTheirOwnResource checks that the
// inline exceptions of other resources add no comparisons for a resource. With
// them, a scan takes four times as long when the annotated resources double.
func TestUpdateResults_ComparesInlineExceptionsWithTheirOwnResource(t *testing.T) {
	reads := func(annotated int) int {
		pod := &namespaceReads{IMetadata: mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app"}]}}`)}
		opap := narrowingProcessor(pod, 1, nil)
		opap.HonorInlineExceptions = true
		for i := range annotated {
			opap.SetResource(mustWorkload(t, fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"other-%d","namespace":"default","annotations":{"kubescape.io/skip-controls":"C-0000"}}}`, i)))
		}
		pod.count = 0
		opap.updateResults(context.Background())
		require.Len(t, opap.Exceptions, annotated)
		return pod.count
	}

	assert.Equal(t, reads(1), reads(50), "49 more annotated resources must not be compared with this one")
}

// TestUpdateResults_MatchesExceptionsByResourceID checks that exceptions with a
// resourceID reach the same findings, in the same order, whether the ID can be
// looked up or has to be matched as a pattern.
func TestUpdateResults_MatchesExceptionsByResourceID(t *testing.T) {
	pod := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app.v1","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app"}]}}`)
	sibling := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"appxv1","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app"}]}}`)
	subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "admins",
		"relatedObjects": []map[string]any{pod.GetObject()},
	})
	quoted := func(resource workloadinterface.IMetadata) map[string]string {
		return map[string]string{"resourceID": regexp.QuoteMeta(resource.GetID())}
	}

	exceptions := []armotypes.PostureExceptionPolicy{
		narrowingException("other", quoted(sibling)),
		narrowingException("own-first", quoted(pod)),
		narrowingException("by-namespace", map[string]string{"namespace": "default"}),
		// The dot is not quoted, so the ID also matches the sibling's.
		narrowingException("unquoted", map[string]string{"resourceID": pod.GetID()}),
		narrowingException("any-id", map[string]string{"resourceID": ".*"}),
		narrowingException("own-or-namespace", quoted(sibling), map[string]string{"namespace": "default"}),
		narrowingException("both", quoted(sibling), quoted(pod)),
		narrowingException("wrong-kind", map[string]string{"resourceID": regexp.QuoteMeta(pod.GetID()), "kind": "Deployment"}),
		narrowingException("subject", quoted(subject)),
	}

	tests := []struct {
		name     string
		resource workloadinterface.IMetadata
		want     []string
	}{
		{"own ID", pod, []string{"own-first", "by-namespace", "unquoted", "any-id", "own-or-namespace", "both"}},
		{"sibling", sibling, []string{"other", "by-namespace", "unquoted", "any-id", "own-or-namespace", "own-or-namespace", "both"}},
		{"RBAC subject", subject, []string{"own-first", "by-namespace", "unquoted", "any-id", "own-or-namespace", "both", "subject"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opap := narrowingProcessor(tt.resource, 1, exceptions)
			opap.updateResults(context.Background())

			var got []string
			for _, exception := range opap.ResourcesResult[tt.resource.GetID()].AssociatedControls[0].ResourceAssociatedRules[0].Exception {
				got = append(got, exception.Name)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
