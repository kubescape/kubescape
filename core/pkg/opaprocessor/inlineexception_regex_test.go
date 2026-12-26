package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/require"
)

// inlineAnnotatedWorkload builds a manifest-sourced Deployment, optionally
// carrying the kubescape.io/skip-controls annotation. sourcePath is shared by
// every document in one file, mirroring a rendered multi-document manifest.
func inlineAnnotatedWorkload(sourcePath, name string, skip bool) workloadinterface.IMetadata {
	metadata := map[string]any{"name": name, "namespace": "prod"}
	if skip {
		metadata["annotations"] = map[string]any{skipControlsAnnotation: "C-0057"}
	}
	return localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   metadata,
		"sourcePath": sourcePath,
	})
}

// TestInlineExceptionDoesNotLeakToSiblingResource pins that an inline exception
// applies only to the resource that carries the annotation. The exceptions
// processor matches designator attributes as anchored regular expressions, so
// an unquoted name is a pattern: "web.api" would also match the sibling
// "web-api" and silently suppress the annotated control on a workload nobody
// asked to exempt.
func TestInlineExceptionDoesNotLeakToSiblingResource(t *testing.T) {
	const manifest = "/repo/rendered.yaml"

	annotated := inlineAnnotatedWorkload(manifest, "web.api", true)
	sibling := inlineAnnotatedWorkload(manifest, "web-api", false)

	policies := inlineExceptionFromResource(annotated, "cluster")
	require.Len(t, policies, 1)

	processor := exceptions.NewProcessor()
	require.Len(t, processor.GetResourceExceptions(policies, annotated, "cluster"), 1,
		"the annotated resource must still be exempted")
	require.Empty(t, processor.GetResourceExceptions(policies, sibling, "cluster"),
		"a resource without the annotation must never be exempted by a sibling's inline exception")
}

// TestInlineExceptionMatchesDottedNameItself guards the other direction: quoting
// the attributes must not stop an inline exception from matching the resource it
// was authored on.
func TestInlineExceptionMatchesDottedNameItself(t *testing.T) {
	workload := inlineAnnotatedWorkload("/repo/rendered.yaml", "app.kubernetes.io", true)

	policies := inlineExceptionFromResource(workload, "cluster")
	require.Len(t, policies, 1)

	processor := exceptions.NewProcessor()
	require.Len(t, processor.GetResourceExceptions(policies, workload, "cluster"), 1)
}

// rbacSubjectFinding builds the object an RBAC control reports a ServiceAccount
// under: the subject itself, with the binding and role that grant it access as
// related objects. Its ID is a composite of those, not the ServiceAccount's own.
func rbacSubjectFinding(name, namespace string) workloadinterface.IMetadata {
	return objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"kind":      "ServiceAccount",
		"name":      name,
		"namespace": namespace,
		objectsenvelopes.RelatedObjectsKey: []map[string]any{
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRoleBinding",
				"metadata":   map[string]any{"name": "deployer-binding"},
				"roleRef":    map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "deployer"},
				"subjects":   []any{map[string]any{"kind": "ServiceAccount", "name": name, "namespace": namespace}},
			},
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRole",
				"metadata":   map[string]any{"name": "deployer"},
			},
		},
	})
}

func newServiceAccount(apiVersion, name, namespace, sourcePath string, skip bool) workloadinterface.IMetadata {
	metadata := map[string]any{}
	if name != "" {
		metadata["name"] = name
	} else {
		metadata["generateName"] = "ci-deployer-"
	}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	if skip {
		metadata["annotations"] = map[string]any{skipControlsAnnotation: "C-0035"}
	}
	return localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": apiVersion,
		"kind":       "ServiceAccount",
		"metadata":   metadata,
		"sourcePath": sourcePath,
	})
}

// inlineExceptionsFor runs the scan-time gathering of inline exceptions over the
// given resources, which is where the scanned ServiceAccounts are known.
func inlineExceptionsFor(resources ...workloadinterface.IMetadata) []armotypes.PostureExceptionPolicy {
	all := map[string]workloadinterface.IMetadata{}
	for _, r := range resources {
		all[r.GetID()] = r
	}
	opap := &OPAProcessor{
		OPASessionObj: &cautils.OPASessionObj{AllResources: all},
		clusterName:   "cluster",
	}
	return opap.gatherInlineExceptions()
}

func exemptedBy(policies []armotypes.PostureExceptionPolicy, finding workloadinterface.IMetadata) bool {
	return len(exceptions.NewProcessor().GetResourceExceptions(policies, finding, "cluster")) > 0
}

// TestInlineExceptionOnServiceAccountCoversItsRBACFindings pins that the
// skip-controls annotation on a ServiceAccount suppresses the RBAC findings
// reported against that subject, and only against it.
func TestInlineExceptionOnServiceAccountCoversItsRBACFindings(t *testing.T) {
	annotated := newServiceAccount("v1", "ci-deployer", "prod", "/repo/rbac.yaml", true)
	policies := inlineExceptionsFor(annotated, newServiceAccount("v1", "other", "prod", "/repo/rbac.yaml", false))
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "prod")),
		"the annotated ServiceAccount's RBAC finding must be exempted")
	require.True(t, exemptedBy(policies, annotated),
		"findings reported on the ServiceAccount object itself must still be exempted")

	require.False(t, exemptedBy(policies, rbacSubjectFinding("other", "prod")),
		"another ServiceAccount in the namespace must not be exempted")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "dev")),
		"a ServiceAccount of the same name in another namespace must not be exempted")
}

// TestInlineExceptionOnServiceAccountWithoutNamespaceStaysPinned pins that a
// ServiceAccount manifest that omits metadata.namespace does not turn into a
// subject exception for every namespace: with no namespace to scope it, the
// exception keeps its resourceID pin and only covers the object itself.
func TestInlineExceptionOnServiceAccountWithoutNamespaceStaysPinned(t *testing.T) {
	annotated := newServiceAccount("v1", "ci-deployer", "", "/repo/rbac.yaml", true)
	policies := inlineExceptionsFor(annotated)
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, annotated),
		"findings reported on the annotated object itself must still be exempted")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "prod")),
		"a subject in the prod namespace must not be exempted by a manifest with no namespace")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "dev")),
		"a subject in the dev namespace must not be exempted by a manifest with no namespace")
}

// TestInlineExceptionOnServiceAccountWithoutNameStaysPinned pins that a
// ServiceAccount that only has generateName does not turn into an exception
// for every subject in its namespace.
func TestInlineExceptionOnServiceAccountWithoutNameStaysPinned(t *testing.T) {
	annotated := newServiceAccount("v1", "", "prod", "/repo/rbac.yaml", true)
	policies := inlineExceptionsFor(annotated)
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, annotated),
		"findings reported on the annotated object itself must still be exempted")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("other", "prod")),
		"a manifest with no name must not exempt every subject in its namespace")
}

// TestInlineExceptionOnServiceAccountDeclaredInTwoFiles pins that an
// annotation on one file is not taken for an annotation on another file that
// declares the same ServiceAccount: these may be alternative configurations
// scanned together.
func TestInlineExceptionOnServiceAccountDeclaredInTwoFiles(t *testing.T) {
	annotated := newServiceAccount("v1", "ci-deployer", "prod", "/repo/a/rbac.yaml", true)
	unannotated := newServiceAccount("v1", "ci-deployer", "prod", "/repo/b/rbac.yaml", false)
	require.NotEqual(t, annotated.GetID(), unannotated.GetID())

	policies := inlineExceptionsFor(annotated, unannotated)
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, annotated), "the annotated object keeps its exception")
	require.False(t, exemptedBy(policies, unannotated),
		"a finding on the unannotated ServiceAccount of the other file must not be exempted")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "prod")),
		"a subject finding cannot be tied to one of the two files, so it is not exempted")
}

// TestInlineExceptionOnServiceAccountIsLimitedToTheCoreGroup pins that an
// annotated object of kind ServiceAccount in another API group does not exempt
// the RBAC findings of the core ServiceAccount of the same name.
func TestInlineExceptionOnServiceAccountIsLimitedToTheCoreGroup(t *testing.T) {
	foreign := newServiceAccount("example.com/v1", "ci-deployer", "prod", "/repo/crd.yaml", true)
	policies := inlineExceptionsFor(foreign)
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, foreign), "the annotated object keeps its exception")
	require.False(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "prod")),
		"the finding of the core ServiceAccount must not be exempted by another group's object")
}

// TestInlineExceptionOnServiceAccountDoesNotReachAnotherGroupsObject pins that
// the identity match of an annotated core ServiceAccount does not exempt an
// object of kind ServiceAccount from another API group with the same name and
// namespace.
func TestInlineExceptionOnServiceAccountDoesNotReachAnotherGroupsObject(t *testing.T) {
	annotated := newServiceAccount("v1", "ci-deployer", "prod", "/repo/rbac.yaml", true)
	foreign := newServiceAccount("example.com/v1", "ci-deployer", "prod", "/repo/crd.yaml", false)
	policies := inlineExceptionsFor(annotated, foreign)
	require.Len(t, policies, 1)

	require.True(t, exemptedBy(policies, rbacSubjectFinding("ci-deployer", "prod")))
	require.False(t, exemptedBy(policies, foreign),
		"an object of another API group must not be exempted by the core ServiceAccount's annotation")
}

// TestInlineExceptionOnServiceAccountMatchesEachFindingOnce pins that a finding is
// matched by the exception of an annotated ServiceAccount exactly once. The
// exception audit adds one match for every copy of a policy that a finding
// returns, so a second designator selecting the same object would double the
// audited count.
func TestInlineExceptionOnServiceAccountMatchesEachFindingOnce(t *testing.T) {
	annotated := newServiceAccount("v1", "ci-deployer", "prod", "/repo/rbac.yaml", true)
	policies := inlineExceptionsFor(annotated)
	require.Len(t, policies, 1)
	processor := exceptions.NewProcessor()

	for name, finding := range map[string]workloadinterface.IMetadata{
		"the ServiceAccount object": annotated,
		"its RBAC subject finding":  rbacSubjectFinding("ci-deployer", "prod"),
	} {
		require.Len(t, processor.GetResourceExceptions(policies, finding, "cluster"), 1,
			"%s must be matched by the exception once", name)
	}
}
