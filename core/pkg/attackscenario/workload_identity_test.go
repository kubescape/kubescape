package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestWorkloadTemplateServiceAccountAllows(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	daemonSet := workloadIdentityResource("DaemonSet", "team", "agent", "reader")
	session := testSession(reader, role, binding, cronJob, daemonSet)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}, {group: "apps", resource: "daemonsets"}}, rbacRequirements...)...)
	runtime := newFullRuntime(session)

	for _, kind := range []string{"CronJob", "DaemonSet"} {
		result := runtime.Evaluate("workload.templateServiceAccountAllows", map[string]any{
			"kind": kind, "verb": "get", "resource": "secrets",
		})
		if result.Value != True || result.Reason != "workload_service_account_rule_allows" {
			t.Fatalf("%s = %#v, want TRUE", kind, result)
		}
		if len(result.Evidence) != 1 {
			t.Fatalf("%s evidence = %#v", kind, result.Evidence)
		}
	}
}

func TestWorkloadTemplateServiceAccountAllowsCompleteNegative(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	session := testSession(reader, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != False || result.Reason != "workload_service_account_rule_not_found" {
		t.Fatalf("result = %#v, want complete FALSE", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsSkipsMissingIdentityAndSuspendedCronJob(t *testing.T) {
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	missingBinding := testResource(clusterRoleBindingObject("missing-reader", "reader", "team", "missing"))
	missingIdentity := workloadIdentityResource("CronJob", "team", "missing-identity", "missing")
	suspended := workloadIdentityResource("CronJob", "team", "suspended", "reader")
	suspended.GetObject()["spec"].(map[string]any)["suspend"] = true
	reader := testResource(serviceAccountObject("team", "reader"))
	session := testSession(role, binding, missingBinding, missingIdentity, suspended, reader)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != False {
		t.Fatalf("result = %#v, want FALSE for missing or suspended identities", result)
	}
}

func TestControllerUpdateCanEvaluateSuspendedCronJobTemplate(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "paused", "reader")
	cronJob.GetObject()["spec"].(map[string]any)["suspend"] = true
	session := testSession(reader, role, binding, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, cronJobRequirement}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"workload": resourceValue(cronJob), "verb": "get", "resource": "secrets", "allow_suspended": true,
	})
	if result.Value != True {
		t.Fatalf("updatable suspended CronJob template = %#v, want TRUE", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsPreservesNameLimitedUnknown(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"one-secret"})}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	session := testSession(reader, role, binding, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Reason != "rbac_resource_name_required" {
		t.Fatalf("result = %#v, want name-limited UNKNOWN", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsBoundsNameLimitedEvidence(t *testing.T) {
	names := make([]any, 7000)
	for i := range names {
		names[i] = "secret"
	}
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	resources := []workloadinterface.IMetadata{reader, role, binding}
	for i := 0; i < 100; i++ {
		resources = append(resources, workloadIdentityResource("CronJob", "team", fmt.Sprintf("backup-%03d", i), "reader"))
	}
	session := testSession(resources...)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	if len(result.Evidence) != maxWorkloadIdentityNameLimitedEvidence {
		t.Fatalf("evidence length = %d, want %d", len(result.Evidence), maxWorkloadIdentityNameLimitedEvidence)
	}
	for _, item := range result.Evidence {
		names, ok := item.(map[string]any)["resourceNames"].([]any)
		if !ok || len(names) != maxWorkloadIdentityResourceNamesPerEvidenceItem {
			t.Fatalf("resourceNames = %#v, want capped length %d", item, maxWorkloadIdentityResourceNamesPerEvidenceItem)
		}
	}
	if truncated, _ := result.Details["providerEvidenceTruncated"].(bool); !truncated {
		t.Fatalf("details = %#v, want providerEvidenceTruncated=true", result.Details)
	}

	report := Evaluate([]Definition{builtInDefinition(t, "scheduled-workload-to-secret-read")}, newFullRuntime(session), fixtureBinder{}, Options{}, "", "")
	if len(report.Results) != 1 || len(report.Results[0].Steps) == 0 || report.Results[0].Steps[0].Details["providerEvidenceTruncated"] != true {
		t.Fatalf("normalized report lost provider truncation: %#v", report.Results)
	}
}

func TestWorkloadTemplateServiceAccountAllowsDeduplicatesRepeatedGrants(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	resources := []workloadinterface.IMetadata{reader, role, workloadIdentityResource("CronJob", "team", "backup", "reader")}
	for i := 0; i < 1000; i++ {
		resources = append(resources, testResource(clusterRoleBindingObject(fmt.Sprintf("reader-%04d", i), "reader", "team", "reader")))
	}
	session := testSession(resources...)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
}

func TestWorkloadTemplateServiceAccountAllowsBoundsAggregateCachedRules(t *testing.T) {
	firstRules := []any{
		policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, nil),
		policyRule([]any{""}, []any{"pods"}, []any{"get"}, nil),
		policyRule([]any{""}, []any{"services"}, []any{"get"}, nil),
	}
	secondRules := []any{
		policyRule([]any{""}, []any{"deployments"}, []any{"get"}, nil),
		policyRule([]any{""}, []any{"daemonsets"}, []any{"get"}, nil),
		policyRule([]any{""}, []any{"statefulsets"}, []any{"get"}, nil),
	}
	resources := []workloadinterface.IMetadata{
		testResource(serviceAccountObject("team", "first")),
		testResource(serviceAccountObject("team", "second")),
		testResource(clusterRoleObject("first", firstRules)),
		testResource(clusterRoleObject("second", secondRules)),
		testResource(clusterRoleBindingObject("first", "first", "team", "first")),
		testResource(clusterRoleBindingObject("second", "second", "team", "second")),
		workloadIdentityResource("CronJob", "team", "a-first", "first"),
		workloadIdentityResource("CronJob", "team", "z-second", "second"),
	}
	session := testSession(resources...)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).evaluateWorkloadTemplateServiceAccountWithRuleBudget(map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	}, 25) // Each subject costs 13 units including its binding visit; the combined 26 exceeds the budget.
	assertFactResult(t, result, Unknown, StatusInputMissing, "workload_identity_rule_budget_reached")
}

func TestWorkloadTemplateServiceAccountAllowsUsesSharedBudgetInEitherWorkloadOrder(t *testing.T) {
	matchingRules := []any{
		policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, nil),
		policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil),
	}
	nonMatchingRules := []any{
		policyRule([]any{""}, []any{"pods"}, []any{"get"}, nil),
	}

	for _, test := range []struct {
		name               string
		matchingName       string
		nonMatchingName    string
		matchingSubject    string
		nonMatchingSubject string
	}{
		{
			name: "matching subject first", matchingName: "a-matching", nonMatchingName: "z-nonmatching",
			matchingSubject: "a-matching", nonMatchingSubject: "z-nonmatching",
		},
		{
			name: "matching subject last", matchingName: "z-matching", nonMatchingName: "a-nonmatching",
			matchingSubject: "z-matching", nonMatchingSubject: "a-nonmatching",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			resources := []workloadinterface.IMetadata{
				testResource(serviceAccountObject("team", test.matchingSubject)),
				testResource(serviceAccountObject("team", test.nonMatchingSubject)),
				testResource(clusterRoleObject("matching", matchingRules)),
				testResource(clusterRoleObject("nonmatching", nonMatchingRules)),
				testResource(clusterRoleBindingObject("matching", "matching", "team", test.matchingSubject)),
				testResource(clusterRoleBindingObject("nonmatching", "nonmatching", "team", test.nonMatchingSubject)),
				workloadIdentityResource("CronJob", "team", test.matchingName, test.matchingSubject),
				workloadIdentityResource("CronJob", "team", test.nonMatchingName, test.nonMatchingSubject),
			}
			session := testSession(resources...)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

			result := newFullRuntime(session).evaluateWorkloadTemplateServiceAccountWithRuleBudget(map[string]any{
				"kind": "CronJob", "verb": "get", "resource": "secrets",
			}, 14) // Two binding visits, four units for the non-match, and eight for the match.
			assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
		})
	}
}

func TestWorkloadTemplateServiceAccountAllowsLaterMatchWinsAfterTruncation(t *testing.T) {
	wideRules := make([]any, 5)
	for i := range wideRules {
		wideRules[i] = policyRule([]any{""}, []any{fmt.Sprintf("resource-%d", i)}, []any{"get"}, nil)
	}

	for _, test := range []struct {
		name           string
		wideName       string
		allowedName    string
		wideSubject    string
		allowedSubject string
	}{
		{name: "truncated subject first", wideName: "a-wide", allowedName: "z-allowed", wideSubject: "a-wide", allowedSubject: "z-allowed"},
		{name: "allowed subject first", wideName: "z-wide", allowedName: "a-allowed", wideSubject: "z-wide", allowedSubject: "a-allowed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resources := []workloadinterface.IMetadata{
				testResource(serviceAccountObject("team", test.wideSubject)),
				testResource(serviceAccountObject("team", test.allowedSubject)),
				testResource(clusterRoleObject("wide", wideRules)),
				testResource(clusterRoleObject("allowed", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
				testResource(clusterRoleBindingObject("wide", "wide", "team", test.wideSubject)),
				testResource(clusterRoleBindingObject("allowed", "allowed", "team", test.allowedSubject)),
				workloadIdentityResource("CronJob", "team", test.wideName, test.wideSubject),
				workloadIdentityResource("CronJob", "team", test.allowedName, test.allowedSubject),
			}
			session := testSession(resources...)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

			result := newFullRuntime(session).evaluateWorkloadTemplateServiceAccountWithRuleBudget(map[string]any{
				"kind": "CronJob", "verb": "get", "resource": "secrets",
			}, 8) // The shared traversal still reaches the one-rule match after charging both bindings.
			assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
		})
	}
}

func TestWorkloadTemplateServiceAccountAllowsDefiniteLaterMatchWins(t *testing.T) {
	limited := testResource(serviceAccountObject("team", "limited"))
	allowed := testResource(serviceAccountObject("team", "allowed"))
	limitedRole := testResource(clusterRoleObject("limited", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"one-secret"})}))
	allowedRole := testResource(clusterRoleObject("allowed", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	limitedBinding := testResource(clusterRoleBindingObject("limited", "limited", "team", "limited"))
	allowedBinding := testResource(clusterRoleBindingObject("allowed", "allowed", "team", "allowed"))
	first := workloadIdentityResource("CronJob", "team", "a-limited", "limited")
	later := workloadIdentityResource("CronJob", "team", "z-allowed", "allowed")
	session := testSession(limited, allowed, limitedRole, allowedRole, limitedBinding, allowedBinding, first, later)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
}

func TestWorkloadTemplateServiceAccountAllowsLaterMatchWinsAfterPodSpecFailure(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	malformed := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "DaemonSet",
		"metadata": map[string]any{"namespace": "team", "name": "a-malformed"},
		"spec":     map[string]any{"template": "invalid"},
	})
	allowed := workloadIdentityResource("DaemonSet", "team", "z-allowed", "reader")

	t.Run("later definite match", func(t *testing.T) {
		session := testSession(reader, role, binding, malformed, allowed)
		markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "apps", resource: "daemonsets"}}, rbacRequirements...)...)
		result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
			"kind": "DaemonSet", "verb": "get", "resource": "secrets",
		})
		assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
	})

	t.Run("malformed only remains unknown", func(t *testing.T) {
		session := testSession(malformed)
		markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "apps", resource: "daemonsets"}}, rbacRequirements...)...)
		result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
			"kind": "DaemonSet", "verb": "get", "resource": "secrets",
		})
		assertFactResult(t, result, Unknown, StatusInputMissing, "workload_pod_spec_unavailable")
	})
}

func TestWorkloadTemplateServiceAccountAllowsMissingCollection(t *testing.T) {
	session := testSession()
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Reason != "collection_not_listed:cronjobs" {
		t.Fatalf("result = %#v, want missing-collection UNKNOWN", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsPinnedWorkloadFromPartialCollection(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	deployment := workloadIdentityResource("Deployment", "team", "api", "reader")
	session := testSession(reader, role, binding, deployment)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)

	pinned := runtime.Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"workload": resourceValue(deployment), "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, pinned, True, StatusEvaluated, "workload_service_account_rule_allows")

	kindWide := runtime.Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "Deployment", "verb": "get", "resource": "secrets",
	})
	if kindWide.Value != Unknown || kindWide.Reason != "collection_not_listed:deployments" {
		t.Fatalf("kind-wide partial collection = %#v, want missing-collection UNKNOWN", kindWide)
	}
}

func TestWorkloadTemplateServiceAccountAllowsRejectsUnsupportedQueries(t *testing.T) {
	deployment := workloadIdentityResource("Deployment", "team", "api", "reader")
	session := testSession(deployment)
	markListed(session, append([]gvrRequirement{{group: "apps", resource: "deployments"}}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	for _, test := range []struct {
		name string
		args map[string]any
	}{
		{name: "unsupported kind", args: map[string]any{"kind": "Pod", "verb": "get", "resource": "secrets"}},
		{name: "malformed workload does not broaden", args: map[string]any{"kind": "Deployment", "workload": map[string]any{"name": 7}, "verb": "get", "resource": "secrets"}},
		{name: "malformed kind does not use resolved workload", args: map[string]any{
			"kind": 7,
			"workload": map[string]any{
				"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "team", "name": "api",
			},
			"verb": "get", "resource": "secrets",
		}},
		{name: "cluster scope", args: map[string]any{"kind": "CronJob", "verb": "get", "resource": "secrets", "scope": "cluster"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := runtime.Evaluate("workload.templateServiceAccountAllows", test.args)
			if result.Value != Unknown || result.Status != StatusInputInvalid {
				t.Fatalf("result = %#v, want input-invalid UNKNOWN", result)
			}
		})
	}
}

func TestControllerRecreationScenarioKeepsActorAndWorkloadCorrelated(t *testing.T) {
	buildRuntime := func(actorNamespace string) *KubescapeRuntime {
		actor := testResource(serviceAccountObject("builders", "actor"))
		alphaReader := testResource(serviceAccountObject("alpha", "reader"))
		betaReader := testResource(serviceAccountObject("beta", "reader"))
		alpha := workloadIdentityResource("Deployment", "alpha", "api", "reader")
		beta := workloadIdentityResource("Deployment", "beta", "api", "reader")
		readerRole := testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
		readerBinding := testResource(clusterRoleBindingObject("secret-reader", "secret-reader", "alpha", "reader"))
		updater := testResource(roleObject(actorNamespace, "deployment-updater", []any{
			policyRule([]any{"apps"}, []any{"deployments"}, []any{"update"}, nil),
		}))
		updaterBinding := testResource(roleBindingObject("deployment-updater", actorNamespace, "Role", "deployment-updater", "builders", "actor"))
		session := testSession(actor, alphaReader, betaReader, alpha, beta, readerRole, readerBinding, updater, updaterBinding)
		markListed(session, append([]gvrRequirement{
			serviceAccountRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement,
		}, rbacRequirements...)...)
		return newFullRuntime(session)
	}

	definition := builtInDefinition(t, "controller-recreation-to-credential-access")
	disjointRuntime := buildRuntime("beta")
	disjoint := Evaluate([]Definition{definition}, disjointRuntime, disjointRuntime, Options{}, "", "")
	if disjoint.Summary.True != 0 {
		t.Fatalf("disjoint actor/workload evidence composed into TRUE: summary=%#v results=%#v", disjoint.Summary, disjoint.Results)
	}
	correlatedRuntime := buildRuntime("alpha")
	correlated := Evaluate([]Definition{definition}, correlatedRuntime, correlatedRuntime, Options{}, "", "")
	if correlated.Summary.True == 0 {
		t.Fatalf("correlated actor/workload evidence did not produce TRUE: summary=%#v results=%#v", correlated.Summary, correlated.Results)
	}
}

func TestWorkloadTemplateServiceAccountAllowsRejectsWideTargetRulesBeforeEvaluation(t *testing.T) {
	names := make([]any, maxAttackScenarioRBACEscalationNodes+1)
	for i := range names {
		names[i] = "secret"
	}
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	session := testSession(reader, role, binding, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Reason != "workload_identity_rule_budget_reached" {
		t.Fatalf("result = %#v, want bounded target-rule UNKNOWN", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsIgnoresUnrelatedWideRole(t *testing.T) {
	names := make([]any, maxAttackScenarioRBACEscalationNodes+1)
	for i := range names {
		names[i] = "unrelated"
	}
	reader := testResource(serviceAccountObject("team", "reader"))
	readerRole := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	readerBinding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	unrelatedRole := testResource(clusterRoleObject("unrelated-wide", []any{policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, names)}))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	session := testSession(reader, readerRole, readerBinding, unrelatedRole, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != True {
		t.Fatalf("result = %#v, want unrelated wide role not to hide TRUE", result)
	}
}

func TestWorkloadTemplateServiceAccountAllowsTypedScanContainers(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	podSpec := cronJob.GetObject()["spec"].(map[string]any)["jobTemplate"].(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	podSpec["containers"] = []corev1.Container{{Name: "job", Image: "example.invalid/job"}}
	session := testSession(reader, role, binding, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, {group: "batch", resource: "cronjobs"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != True {
		t.Fatalf("typed scan containers = %#v, want TRUE", result)
	}
}

func TestWorkloadIdentityScenariosUseRealRuntimeBoundaries(t *testing.T) {
	runtimeFor := func(kind, state string) *KubescapeRuntime {
		reader := testResource(serviceAccountObject("team", "reader"))
		workload := workloadIdentityResource(kind, "team", "workload", "reader")
		resources := []workloadinterface.IMetadata{reader, workload}
		if state == "true" {
			role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
			binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
			resources = append(resources, role, binding)
		}
		session := testSession(resources...)
		requirement := workloadIdentityRequirements[kind]
		if state == "unknown" {
			markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
		} else {
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, requirement}, rbacRequirements...)...)
		}
		return newFullRuntime(session)
	}

	for name, kind := range map[string]string{
		"scheduled-workload-to-secret-read": "CronJob",
		"multinode-workload-to-secret-read": "DaemonSet",
	} {
		t.Run(name, func(t *testing.T) {
			for _, test := range []struct {
				state   string
				verdict Value
			}{
				{state: "true", verdict: True},
				{state: "false", verdict: False},
				{state: "unknown", verdict: Unknown},
			} {
				t.Run(test.state, func(t *testing.T) {
					report := Evaluate([]Definition{builtInDefinition(t, name)}, runtimeFor(kind, test.state), fixtureBinder{}, Options{}, "", "")
					if len(report.Results) != 1 || report.Results[0].Verdict != test.verdict.String() {
						t.Fatalf("report = %#v, want one %s result", report.Results, test.verdict.String())
					}
					if report.Results[0].ExecutionVerified {
						t.Fatal("static workload composition claimed execution verification")
					}
				})
			}
		})
	}
}

func TestWorkloadTemplateServiceAccountRejectsUnsupportedAPIGroup(t *testing.T) {
	workload := testResource(map[string]any{
		"apiVersion": "example.test/v1", "kind": "Deployment",
		"metadata": map[string]any{"namespace": "team", "name": "foreign"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader",
			"containers":         []any{map[string]any{"name": "workload", "image": "example.invalid/workload"}},
		}}},
	})
	session := testSession(workload)
	markListed(session, append([]gvrRequirement{deploymentRequirement, serviceAccountRequirement}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"workload": resourceValue(workload), "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Status != StatusInputInvalid || result.Reason != "unsupported_workload_group" {
		t.Fatalf("result = %#v, want unsupported workload group", result)
	}
}

func TestControllerWorkloadDomainIncludesCronJobsButPreservesCollectorUncertainty(t *testing.T) {
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	deployment := workloadIdentityResource("Deployment", "team", "web", "reader")
	session := testSession(cronJob, deployment)
	markListed(session, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement)

	domain := newFullRuntime(session).Domain("workloads.controllers", 0)
	if domain.Complete || domain.Reason != "replicaset_inventory_may_be_filtered" {
		t.Fatalf("domain completeness = %#v, want filtered ReplicaSet uncertainty", domain)
	}
	if len(domain.Values) != 2 {
		t.Fatalf("domain values = %#v, want Deployment and CronJob", domain.Values)
	}
	kinds := map[string]bool{}
	for _, raw := range domain.Values {
		value, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("domain value = %#v, want object", raw)
		}
		workload, ok := value["workload"].(map[string]any)
		if !ok {
			t.Fatalf("workload value = %#v, want object", value["workload"])
		}
		kind, _ := workload["kind"].(string)
		kinds[kind] = true
	}
	if !kinds["Deployment"] || !kinds["CronJob"] {
		t.Fatalf("domain kinds = %#v, want Deployment and CronJob", kinds)
	}
}

func TestControllerWorkloadDomainKeepsCandidatesWhenAnotherListFails(t *testing.T) {
	deployment := workloadIdentityResource("Deployment", "team", "web", "reader")
	session := testSession(deployment)
	markListed(session, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement)
	session.ScanCoverage.FailedGVRPulls = []cautils.FailedGVRPull{{GVR: "batch/v1/cronjobs", Error: "forbidden"}}

	domain := newFullRuntime(session).Domain("workloads.controllers", 0)
	if domain.Complete || domain.Reason != "collection_failed:cronjobs" {
		t.Fatalf("domain completeness = %#v, want CronJob collection failure", domain)
	}
	if len(domain.Values) != 1 {
		t.Fatalf("domain values = %#v, want retained Deployment", domain.Values)
	}
	value, ok := domain.Values[0].(map[string]any)
	if !ok {
		t.Fatalf("domain value = %#v, want object", domain.Values[0])
	}
	workload, ok := value["workload"].(map[string]any)
	if !ok || workload["kind"] != "Deployment" || workload["name"] != "web" {
		t.Fatalf("retained workload = %#v, want team/web Deployment", value["workload"])
	}
}

func workloadIdentityResource(kind, namespace, name, serviceAccount string) workloadinterface.IMetadata {
	apiVersion := "apps/v1"
	spec := map[string]any{"template": map[string]any{"spec": map[string]any{
		"serviceAccountName": serviceAccount,
		"containers":         []any{map[string]any{"name": "workload", "image": "example.invalid/workload"}},
	}}}
	if kind == "CronJob" {
		apiVersion = "batch/v1"
		spec = map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": serviceAccount,
			"containers":         []any{map[string]any{"name": "workload", "image": "example.invalid/workload"}},
			"restartPolicy":      "Never",
		}}}}}
	}
	return testResource(map[string]any{
		"apiVersion": apiVersion, "kind": kind,
		"metadata": map[string]any{"namespace": namespace, "name": name}, "spec": spec,
	})
}
