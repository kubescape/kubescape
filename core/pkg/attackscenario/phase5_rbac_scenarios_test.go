package attackscenario

import "testing"

type phase5RBACProvider struct {
	mode     Value
	verb     string
	resource string
}

func (p phase5RBACProvider) Evaluate(name string, args map[string]any) FactResult {
	if name != "rbac.directlyAllows" {
		return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: "fixture_fact_unexpected"}
	}
	verb, _ := args["verb"].(string)
	resource := ""
	switch value := args["resource"].(type) {
	case string:
		resource = value
	case map[string]any:
		resource, _ = value["resource"].(string)
	}
	if verb == "get" && resource == "secrets" && phase5ActorSubject(args["subject"]) {
		return FactResult{Value: False, Status: StatusEvaluated, Reason: "fixture_actor_has_no_direct_secret_read"}
	}
	if verb == p.verb && resource == p.resource {
		if p.mode == Unknown {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_permission_unknown"}
		}
		if p.mode == False {
			return FactResult{Value: False, Status: StatusEvaluated, Reason: "fixture_permission_denied"}
		}
	}
	return FactResult{Value: True, Status: StatusEvaluated, Reason: "fixture_permission_allowed"}
}

func phase5ActorSubject(value any) bool {
	subject, ok := value.(map[string]any)
	if !ok {
		return false
	}
	_, actor := subject["username"]
	return actor
}

func TestPhase5RBACScenariosGoldenVerdicts(t *testing.T) {
	cases := []struct {
		name     string
		mode     Value
		verb     string
		resource string
		want     Value
	}{
		{name: "cluster-role-escalation-and-binding", mode: True, verb: "escalate", resource: "clusterroles", want: True},
		{name: "cluster-role-escalation-and-binding", mode: False, verb: "escalate", resource: "clusterroles", want: False},
		{name: "cluster-role-escalation-and-binding", mode: Unknown, verb: "escalate", resource: "clusterroles", want: Unknown},
		{name: "workload-creation-through-secret-reader", mode: True, verb: "create", resource: "pods", want: True},
		{name: "workload-creation-through-secret-reader", mode: False, verb: "create", resource: "pods", want: False},
		{name: "workload-creation-through-secret-reader", mode: Unknown, verb: "create", resource: "pods", want: Unknown},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/"+tc.want.String(), func(t *testing.T) {
			definition := builtInDefinition(t, tc.name)
			report := Evaluate([]Definition{definition}, phase5RBACProvider{mode: tc.mode, verb: tc.verb, resource: tc.resource}, fixtureBinder{}, Options{}, "input", "context")
			if len(report.Results) != 1 {
				t.Fatalf("results = %#v", report.Results)
			}
			if report.Results[0].Verdict != tc.want.String() {
				t.Fatalf("verdict = %#v, want %s", report.Results[0], tc.want)
			}
			if report.Results[0].ExecutionVerified {
				t.Fatalf("executionVerified = true: %#v", report.Results[0])
			}
		})
	}
}

func TestClusterRoleEscalationAndBindingThroughKubescapeRuntime(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "rbac-escalator"},
		"rules": []any{
			map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"clusterroles"},
				"verbs": []any{"create", "escalate", "bind"},
			},
			map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"clusterrolebindings"},
				"verbs": []any{"create"},
			},
		},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "rbac-escalator"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "rbac-escalator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{builtInDefinition(t, "cluster-role-escalation-and-binding")}, runtime, runtime, Options{}, "", "")
	if report.Summary.True != 1 || report.Summary.Total != 1 {
		t.Fatalf("runtime report = %#v; results = %#v", report.Summary, report.Results)
	}
}

func TestClusterRoleEscalationAndBindingRuntimeRejectsMissingEscalatePermission(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "rbac-writer"},
		"rules": []any{
			map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"clusterroles"},
				"verbs": []any{"create", "bind"},
			},
			map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"clusterrolebindings"},
				"verbs": []any{"create"},
			},
		},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "rbac-writer"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "rbac-writer"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{builtInDefinition(t, "cluster-role-escalation-and-binding")}, runtime, runtime, Options{}, "", "")
	if report.Summary.True != 0 || report.Summary.False != 1 || report.Summary.Total != 1 {
		t.Fatalf("runtime report = %#v; results = %#v, want one FALSE path", report.Summary, report.Results)
	}
}

func TestWorkloadCreationThroughSecretReaderThroughKubescapeRuntime(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "builders", "name": "actor"},
	})
	reader := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "target", "name": "secret-reader"},
	})
	podCreator := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "target", "name": "pod-creator"},
		"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"}}},
	})
	podCreatorBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "target", "name": "pod-creator"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-creator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "builders", "name": "actor"}},
	})
	secretReader := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "secret-reader"},
		"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	})
	secretReaderBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "secret-reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "target", "name": "secret-reader"}},
	})
	session := testSession(actor, reader, podCreator, podCreatorBinding, secretReader, secretReaderBinding)
	markListed(session, rbacRequirements...)
	markListed(session, serviceAccountRequirement)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{builtInDefinition(t, "workload-creation-through-secret-reader")}, runtime, runtime, Options{}, "", "")
	if report.Summary.True == 0 {
		t.Fatalf("runtime report has no supported path: summary=%#v results=%#v", report.Summary, report.Results)
	}
	for _, result := range report.Results {
		if result.Verdict == True.String() && result.ExecutionVerified {
			t.Fatalf("static path claimed execution verification: %#v", result)
		}
	}
}

func TestWorkloadCreationThroughSecretReaderExcludesDirectSecretReader(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "builders", "name": "actor"},
	})
	reader := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "target", "name": "secret-reader"},
	})
	actorRole := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "actor-pod-and-secret-access"},
		"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}},
		},
	})
	actorBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "actor-pod-and-secret-access"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "actor-pod-and-secret-access"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "builders", "name": "actor"}},
	})
	readerRole := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "secret-reader"},
		"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	})
	readerBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "secret-reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "target", "name": "secret-reader"}},
	})
	session := testSession(actor, reader, actorRole, actorBinding, readerRole, readerBinding)
	markListed(session, rbacRequirements...)
	markListed(session, serviceAccountRequirement)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{builtInDefinition(t, "workload-creation-through-secret-reader")}, runtime, runtime, Options{}, "", "")
	if report.Summary.True != 0 {
		t.Fatalf("direct Secret reader must be excluded: summary=%#v results=%#v", report.Summary, report.Results)
	}
}
