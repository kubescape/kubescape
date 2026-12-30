package attackscenario

import "testing"

func TestCSRApprovalScenarioChecksBothKubernetesAuthorizations(t *testing.T) {
	actor := testResource(serviceAccountObject("builders", "approver"))
	role := testResource(clusterRoleObject("csr-approver", []any{
		policyRule([]any{"certificates.k8s.io"}, []any{"certificatesigningrequests/approval"}, []any{"update"}, nil),
		policyRule([]any{"certificates.k8s.io"}, []any{"signers"}, []any{"approve"}, nil),
	}))
	binding := testResource(clusterRoleBindingObject("csr-approver", "csr-approver", "builders", "approver"))
	session := testSession(actor, role, binding)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)

	report := Evaluate([]Definition{builtInDefinition(t, "csr-approval-to-workload-execution")}, runtime, runtime, Options{}, "", "")
	if len(report.Results) != 1 {
		t.Fatalf("results = %#v, want one actor result", report.Results)
	}
	steps := report.Results[0].Steps
	if len(steps) != 3 || steps[0].ID != "subject-updates-csr-approval" || steps[0].Verdict != True.String() ||
		steps[1].ID != "subject-approves-csr-signer" || steps[1].Verdict != True.String() ||
		steps[2].ID != "certificate-identity-used" || steps[2].Verdict != Unknown.String() {
		t.Fatalf("steps = %#v, want both authorization checks TRUE and external use UNKNOWN", steps)
	}
}

func TestCSRApprovalScenarioRejectsMissingSignerAuthorization(t *testing.T) {
	actor := testResource(serviceAccountObject("builders", "approver"))
	role := testResource(clusterRoleObject("csr-updater", []any{
		policyRule([]any{"certificates.k8s.io"}, []any{"certificatesigningrequests/approval"}, []any{"update"}, nil),
	}))
	binding := testResource(clusterRoleBindingObject("csr-updater", "csr-updater", "builders", "approver"))
	session := testSession(actor, role, binding)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)

	report := Evaluate([]Definition{builtInDefinition(t, "csr-approval-to-workload-execution")}, runtime, runtime, Options{}, "", "")
	if len(report.Results) != 1 || len(report.Results[0].Steps) != 3 || report.Results[0].Steps[1].Verdict != False.String() {
		t.Fatalf("report = %#v, want signer authorization FALSE", report)
	}
}
