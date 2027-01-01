package opaprocessor

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// Parity harness for the Rego-to-CEL migration.
//
// A control that has been converted now has two implementations: the Rego rules
// regolibrary still ships, and the ValidatingAdmissionPolicy the CEL bundle
// ships. Nothing in the tree checked that they say the same thing. This runs
// both over the same objects and compares them.
//
// Both sides go through processRule, so the only difference between the two
// runs is the rule's language. That keeps enumeration, namespace filtering and
// pass-inference identical and leaves the evaluation itself as the only place a
// disagreement can come from.
//
// It compares verdicts and nothing else. Remediation paths are deliberately out
// of scope: the two engines describe a failure differently on purpose (Rego
// yields failedPaths per matching term, the CEL side yields hints off the
// expression), and so are risk-score denominators, which count resources rather
// than assess them.
//
// The fixtures are regolibrary's own rule tests, vendored under
// testdata/regocelparity — see the README there for what is copied, what is
// changed and why.
//
// Each side is configured the way a scan configures it, which means from
// different files: the Rego rules read the postureControlInputs regolibrary
// ships, and the CEL policies read the ControlConfiguration make sync-vap
// vendors. Handing both the same settings would be a tidier experiment and a
// less useful one, because configuration that has drifted between the two
// libraries changes scan results just as surely as an expression that has.

const (
	regoCELParityDir      = "testdata/regocelparity"
	regoCELParityRulesDir = regoCELParityDir + "/rules"

	// regoCELParityConfigPath is regolibrary's default-config-inputs.json,
	// vendored alongside the rules. It is what a scan feeds the Rego side when
	// the customer has not overridden anything.
	regoCELParityConfigPath = regoCELParityDir + "/default-config-inputs.json"

	// regoCELParityLibraryVersion is the regolibrary tag testdata/regocelparity
	// was copied from. Kept next to the harness so a refresh that forgets to
	// update the README is still recorded somewhere the test reads.
	regoCELParityLibraryVersion = "v2.0.39"
)

// psaNamespaceSubject is the reason the Pod Security Admission controls are not
// expected to agree. Their Rego rules read the enforcing Namespace's
// pod-security.kubernetes.io/enforce label and fail the Namespace; the CEL
// policies check the workload the CIS item is actually about. Different subject,
// so the two sides do not report on the same resources, and regolibrary's
// Namespace fixtures never reach the CEL policy at all. This is a decision, not
// an unfinished conversion, and it is one divergence repeated across seven
// controls rather than seven of them.
const psaNamespaceSubject = "the Rego rule fails the Namespace on its PSA enforce label; the CEL policy checks the workload"

// regoCELControl pairs a control with the regolibrary rules it runs.
type regoCELControl struct {
	controlID string
	// rules are directory names under regoCELParityRulesDir. A control fails a
	// resource when any of them fails it, which is how processControl folds a
	// multi-rule control together.
	rules []string
	// divergence, when set, says why this control's two implementations do not
	// agree. Such a control is still evaluated on both sides, and is required to
	// actually disagree somewhere: an entry that has gone stale is a worse
	// outcome than one that was never written.
	divergence string
	// expect is the exact set of disagreements this control produces, one line
	// per resource in the form "<case> <resourceID>: rego=<verdict>
	// cel=<verdict>". Required whenever divergence is set. Pinning the set
	// rather than just asserting that something disagreed means a gap that gets
	// fixed upstream and a new disagreement that appears for an unrelated reason
	// both fail here, instead of one hiding behind the other.
	expect []string
	// gap marks a divergence that is a defect rather than a decision — the CEL
	// side is meant to match the Rego and does not yet. The fix belongs in
	// cel-admission-library and never here, so an entry stands until a pin bump
	// brings the corrected policy in and this test starts failing for the
	// opposite reason. Empty of gaps is the goal.
	gap bool
	// cloudProviders sets the cluster's cloud provider for the named cases
	// (test directory names) on both sides: the Rego rule reads it from the
	// scan report, the CEL policy from its params, which a binding supplies as
	// it would on a live cluster. A control such as C-0020 does nothing for an
	// unknown cloud, so without this its fixtures pass on both engines without
	// exercising the check.
	cloudProviders map[string]string
	// expectedPasses lists resource IDs that must pass on both engines, by test directory name.
	expectedPasses map[string][]string
}

// regoCELParityControls covers the controls that ship as both a Rego rule set
// and a CEL policy. The rule lists come from rulesNames in each control's
// regolibrary JSON, which is authoritative — ControlID_RuleName.csv covers only
// part of the library and is missing most of these.
//
// C-0081 (CVE-2022-24348) is converted but absent: regolibrary ships no rule
// tests for it, so there is nothing to feed either engine. Covering it needs
// hand-written fixtures, which is a different argument from "regolibrary's own
// cases agree", so it belongs in its own change.
var regoCELParityControls = []regoCELControl{
	{
		controlID: "C-0001",
		rules:     []string{"rule-identify-blocklisted-image-registries", "rule-identify-blocklisted-image-registries-v1"},
		gap:       true,
		divergence: "regolibrary's default config leaves untrustedRegistries empty, so the Rego blocks nothing; " +
			"the CEL bundle ships docker.io, gcr.io, quay.io and registry.hub.docker.com, so a quay.io image " +
			"passes the Rego and fails the policy",
		expect: []string{
			"rule-identify-blocklisted-image-registries/cronjob batch/v1//CronJob/hello: rego=passed cel=failed",
			"rule-identify-blocklisted-image-registries/pod /v1//Pod/audit-pod: rego=passed cel=failed",
			"rule-identify-blocklisted-image-registries/workloads apps/v1//Deployment/my-deployment: rego=passed cel=failed",
		},
	},
	{
		controlID: "C-0004",
		rules:     []string{"resources-memory-limit-and-request"},
		expectedPasses: map[string][]string{
			"pod_pass":              {"/v1//Pod/frontend"},
			"workload-exceeded":     {"apps/v1/default/Deployment/test"},
			"workload-milli-suffix": {"apps/v1/default/Deployment/milli"},
		},
	},
	{controlID: "C-0009", rules: []string{"resource-policies"}},
	{
		controlID: "C-0012",
		rules:     []string{"rule-credentials-in-env-var", "rule-credentials-configmap"},
		gap:       true,
		divergence: "three things the Rego does and the CEL policy does not: it excuses a value that is a " +
			"file path (is_not_file_path), it matches sensitiveValues case-insensitively via (?i), and " +
			"the bundle's ControlConfiguration is missing four of the sensitiveValues regexes regolibrary " +
			"ships (AKIA, AIza, ghp_, xox)",
		expect: []string{
			"rule-credentials-configmap/env-value-akia-key /v1//ConfigMap/akia-key-configmap: rego=failed cel=passed",
			"rule-credentials-in-env-var/deployment-env-with-filepath-value apps/v1/default/Deployment/test-metallb: rego=passed cel=failed",
			"rule-credentials-in-env-var/env-value-akia-key /v1//Pod/akia-key-pod: rego=failed cel=passed",
			"rule-credentials-in-env-var/env-value-lowercase-bearer /v1//Pod/lowercase-bearer-pod: rego=failed cel=passed",
		},
	},
	{
		controlID:  "C-0013",
		rules:      []string{"non-root-containers"},
		gap:        true,
		divergence: "the CEL policy also requires allowPrivilegeEscalation=false, which non-root-containers does not check; a container that is non-root but silent on escalation passes the Rego and fails the policy",
		expect: []string{
			"non-root-containers/deployment-pass apps/v1//Deployment/nginx-deployment: rego=passed cel=failed",
		},
	},
	{controlID: "C-0016", rules: []string{"rule-allow-privilege-escalation"}},
	{controlID: "C-0017", rules: []string{"immutable-container-filesystem"}},
	{controlID: "C-0018", rules: []string{"configured-readiness-probe"}},
	{
		controlID: "C-0020",
		rules:     []string{"alert-mount-potential-credentials-paths"},
		// deployment_no_cloud_provider_pass stays without one: it is the case
		// where nothing is checked.
		cloudProviders: map[string]string{
			"deployment_eks_failed": "eks",
			"pod_eks_failed":        "eks",
			"pod_eks_passed":        "eks",
		},
		expectedPasses: map[string][]string{
			"pod_eks_passed":                    {"/v1//Pod/test-pd"},
			"deployment_no_cloud_provider_pass": {"apps/v1//Deployment/my-deployment", "batch/v1//CronJob/hello"},
		},
	},
	{controlID: "C-0026", rules: []string{"rule-deny-cronjobs"}},
	{
		controlID: "C-0034",
		rules:     []string{"automount-service-account"},
		divergence: "the CEL policy also evaluates ServiceAccounts and fails any that does not set " +
			"automountServiceAccountToken to false; the Rego rule only evaluates workloads, so a ServiceAccount is " +
			"never a subject on that side and passes. The two sides also treat an inherited setting differently: " +
			"the Rego rule honors a ServiceAccount's automountServiceAccountToken=false for a workload that omits " +
			"its own, while the CEL policy requires an explicit false on the workload",
		expect: []string{
			"automount-service-account/both-mount /v1/default/ServiceAccount/default: rego=passed cel=failed",
			"automount-service-account/both-mount-default /v1/default/ServiceAccount/default: rego=passed cel=failed",
			"automount-service-account/deployment-inherit-sa-false apps/v1/kubescape-test/Deployment/test-deploy: rego=passed cel=failed",
			"automount-service-account/deployment-pod-false-sa-true /v1/kubescape-test/ServiceAccount/test-sa: rego=passed cel=failed",
			"automount-service-account/deployment-pod-true-sa-true /v1/kubescape-test/ServiceAccount/test-sa: rego=passed cel=failed",
			"automount-service-account/sa-mount /v1/default/ServiceAccount/default: rego=passed cel=failed",
		},
	},
	{controlID: "C-0038", rules: []string{"host-pid-ipc-privileges"}},
	{controlID: "C-0041", rules: []string{"host-network-access"}},
	{
		controlID: "C-0042",
		rules:     []string{"rule-can-ssh-to-pod-v1"},
		divergence: "the two sides flag the same exposure on different resources: the Rego reports the Pod or " +
			"workload that a Service exposes on an SSH port, as an external object whose ID carries no apiVersion, " +
			"while the CEL policy fails the Service itself and passes the Pod or workload",
		expect: []string{
			"rule-can-ssh-to-pod-v1/pod /default/Pod/audit-pod: rego=failed cel=not evaluated",
			"rule-can-ssh-to-pod-v1/pod /v1/default/Pod/audit-pod: rego=not evaluated cel=passed",
			"rule-can-ssh-to-pod-v1/pod /v1/default/Service/my-service: rego=not evaluated cel=failed",
			"rule-can-ssh-to-pod-v1/workloads /default/Deployment/test2: rego=failed cel=not evaluated",
			"rule-can-ssh-to-pod-v1/workloads /v1/default/Service/my-service: rego=not evaluated cel=failed",
			"rule-can-ssh-to-pod-v1/workloads apps/v1/default/Deployment/test2: rego=not evaluated cel=passed",
		},
	},
	{
		controlID: "C-0044",
		rules:     []string{"container-hostPort"},
		divergence: "the Rego rule tests port.hostPort for truthiness, and 0 is truthy in Rego, so a port with " +
			"hostPort: 0 is reported; Kubernetes treats 0 as unset and the CEL policy only counts a non-zero " +
			"hostPort, so such a container fails the Rego and passes the policy. The Rego is the side that is off",
		expect: []string{
			"container-hostPort/hostport-zero /v1//Pod/hostport-zero: rego=failed cel=passed",
		},
	},
	{controlID: "C-0045", rules: []string{"alert-rw-hostpath"}},
	{controlID: "C-0046", rules: []string{"insecure-capabilities"}},
	{controlID: "C-0048", rules: []string{"alert-any-hostpath"}},
	{
		controlID: "C-0050",
		rules:     []string{"resources-cpu-limit-and-request"},
		expectedPasses: map[string][]string{
			"pod-above-maximum": {"/v1//Pod/cpu-above-max"},
			"pod-below-minimum": {"/v1//Pod/cpu-below-min"},
		},
	},
	{
		controlID: "C-0055",
		rules:     []string{"linux-hardening"},
		gap:       true,
		divergence: "the Rego rule flags a container with no seccomp profile at pod or container level even when it " +
			"drops capabilities or has a valid AppArmor annotation; CEL counts seccomp, SELinux, AppArmor or a " +
			"capabilities drop as hardening, so these containers fail Rego and pass the policy",
		expect: []string{
			"linux-hardening/apparmor-only-no-seccomp /v1//Pod/audit-pod-apparmor-only: rego=failed cel=passed",
			"linux-hardening/issue-container-with-capabilities-no-seccomp /v1//Pod/linkerd-app-pod: rego=failed cel=passed",
		},
	},
	{controlID: "C-0056", rules: []string{"configured-liveness-probe"}},
	{controlID: "C-0057", rules: []string{"rule-privilege-escalation"}},
	{controlID: "C-0061", rules: []string{"pods-in-default-namespace"}},
	{controlID: "C-0062", rules: []string{"sudo-in-container-entrypoint"}},
	{controlID: "C-0073", rules: []string{"naked-pods"}},
	{controlID: "C-0074", rules: []string{"containers-mounting-docker-socket"}},
	{
		controlID: "C-0075",
		rules:     []string{"image-pull-policy-is-not-set-to-always"},
		gap:       true,
		divergence: "the Rego rule treats a tag as floating only when it is in floatingImageTags, which the default " +
			"config leaves empty; the CEL policy treats any tag made only of letters (redis:alpine) as latest, " +
			"so such an image with imagePullPolicy IfNotPresent passes the Rego and fails the policy",
		expect: []string{
			"image-pull-policy-is-not-set-to-always/pod-configured-floating-tag /v1//Pod/floating-tag-test: rego=passed cel=failed",
		},
	},
	{controlID: "C-0076", rules: []string{"label-usage-for-resources"}},
	{controlID: "C-0077", rules: []string{"k8s-common-labels-usage"}},
	{
		controlID: "C-0078",
		rules:     []string{"container-image-repository", "container-image-repository-v1"},
		gap:       true,
		divergence: "regolibrary's default config leaves imageRepositoryAllowList empty, so the Rego treats every " +
			"image as untrusted; the CEL bundle allows gcr.io, so a gcr.io image fails the Rego and passes the " +
			"policy. The vendored cases all use other registries, which fail on both sides",
		expect: []string{
			"container-image-repository/gcr-io-image /v1//Pod/gcr-io-image: rego=failed cel=passed",
		},
	},
	{controlID: "C-0193", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{controlID: "C-0194", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{controlID: "C-0195", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{
		controlID: "C-0197",
		rules: []string{
			"pod-security-admission-restricted-applied-1",
			"pod-security-admission-restricted-applied-2",
		},
		divergence: psaNamespaceSubject,
		expect: []string{
			"pod-security-admission-restricted-applied-1/test /v1//Namespace/my-baseline-namespace: rego=failed cel=not evaluated",
			"pod-security-admission-restricted-applied-1/test2 /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
			"pod-security-admission-restricted-applied-2/test /v1//Namespace/my-baseline-namespace: rego=failed cel=not evaluated",
			"pod-security-admission-restricted-applied-2/test2 /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
		},
	},
	{controlID: "C-0202", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{controlID: "C-0203", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{controlID: "C-0204", rules: psaBaselineRules, divergence: psaNamespaceSubject, expect: psaBaselineExpect},
	{controlID: "C-0207", rules: []string{"rule-secrets-in-env-var"}},
	{
		controlID: "C-0210",
		rules:     []string{"set-seccomp-profile-RuntimeDefault"},
		gap:       true,
		divergence: "the Rego rule requires seccompProfile.type to be RuntimeDefault, so Localhost fails; the CEL " +
			"policy (deny-seccomp-profile-unconfined) fails only an Unconfined or missing profile, so a " +
			"container with a Localhost profile passes",
		expect: []string{
			"set-seccomp-profile-RuntimeDefault/pod /v1//Pod/audit-pod: rego=failed cel=passed",
			"set-seccomp-profile-RuntimeDefault/workloads apps/v1//Deployment/my-deployment: rego=failed cel=passed",
		},
	},
	{
		controlID: "C-0212",
		rules: []string{
			// One control fanning out to seventeen rules, one per kind that must not
			// live in the default namespace. Its verdict is the OR over all of them.
			"pods-in-default-namespace",
			"rolebinding-in-default-namespace",
			"role-in-default-namespace",
			"configmap-in-default-namespace",
			"endpoints-in-default-namespace",
			"persistentvolumeclaim-in-default-namespace",
			"podtemplate-in-default-namespace",
			"replicationcontroller-in-default-namespace",
			"service-in-default-namespace",
			"serviceaccount-in-default-namespace",
			"endpointslice-in-default-namespace",
			"horizontalpodautoscaler-in-default-namespace",
			"lease-in-default-namespace",
			"csistoragecapacity-in-default-namespace",
			"ingress-in-default-namespace",
			"poddisruptionbudget-in-default-namespace",
			"resources-secret-in-default-namespace",
		}},
	{
		controlID: "C-0225",
		rules: []string{
			"ensure-default-service-accounts-has-only-default-roles",
			"automount-default-service-account",
		},
		divergence: "the Rego exempts a binding labelled kubernetes.io/bootstrapping=rbac-defaults; since " +
			"cel-admission-library v0.17 the policy also requires the authenticated API server identity " +
			"(system:apiserver in system:masters) before it honours that label, and an offline scan has no " +
			"request identity, so a labelled binding to the default ServiceAccount passes the Rego and fails " +
			"the policy",
		expect: []string{
			"ensure-default-service-accounts-has-only-default-roles/passed_rolebinding_one_subject rbac.authorization.k8s.io/v1/default/RoleBinding/pod: rego=passed cel=failed",
		},
	},
	{controlID: "C-0231", rules: []string{"ensure-https-loadbalancers-encrypted-with-tls-aws"}},
	{controlID: "C-0234", rules: []string{"ensure-external-secrets-storage-is-in-use"}},
	{controlID: "C-0262", rules: []string{"anonymous-access-enabled"}},
	{controlID: "C-0263", rules: []string{"ingress-no-tls"}},
	{
		controlID: "C-0268",
		rules:     []string{"resources-cpu-requests"},
		expectedPasses: map[string][]string{
			"pod-above-maximum": {"/v1//Pod/cpu-above-max"},
			"pod-below-minimum": {"/v1//Pod/cpu-below-min"},
		},
	},
	{
		controlID: "C-0269",
		rules:     []string{"resources-memory-requests"},
		expectedPasses: map[string][]string{
			"pod_pass": {"/v1//Pod/frontend"},
		},
	},
	{
		controlID: "C-0270",
		rules:     []string{"resources-cpu-limits"},
		expectedPasses: map[string][]string{
			"pod-above-maximum": {"/v1//Pod/cpu-above-max"},
			"pod-below-minimum": {"/v1//Pod/cpu-below-min"},
		},
	},
	{
		controlID: "C-0271",
		rules:     []string{"resources-memory-limits"},
		expectedPasses: map[string][]string{
			"pod_pass": {"/v1//Pod/frontend"},
		},
	},
	{controlID: "C-0275", rules: []string{"host-pid-privileges"}},
	{controlID: "C-0276", rules: []string{"host-ipc-privileges"}},
	{
		controlID: "C-0280",
		rules:     []string{"rule-can-approve-cert-signing-request"},
		divergence: "the two sides report on different subjects, so every case lists twice: the Rego reports one " +
			"result per subject, role and binding path, the CEL policy one per Role or ClusterRole. The verdicts " +
			"match in all five cases (pass, fail, fail, pass, fail)",
		expect: []string{
			"rule-can-approve-cert-signing-request/clusterrole-clusterrolebinding rbac.authorization.k8s.io//Group/dev/rbac.authorization.k8s.io/v1//ClusterRole/test/rbac.authorization.k8s.io/v1//ClusterRoleBinding/read-secrets-global: rego=passed cel=not evaluated",
			"rule-can-approve-cert-signing-request/clusterrole-clusterrolebinding rbac.authorization.k8s.io//Group/manager/rbac.authorization.k8s.io/v1//ClusterRole/test/rbac.authorization.k8s.io/v1//ClusterRoleBinding/read-secrets-global: rego=passed cel=not evaluated",
			"rule-can-approve-cert-signing-request/clusterrole-clusterrolebinding rbac.authorization.k8s.io/v1//ClusterRole/test: rego=not evaluated cel=passed",
			"rule-can-approve-cert-signing-request/clusterrole-rolebinding rbac.authorization.k8s.io//User/jane/rbac.authorization.k8s.io/v1//ClusterRole/test/rbac.authorization.k8s.io/v1/kube-system/RoleBinding/pod: rego=failed cel=not evaluated",
			"rule-can-approve-cert-signing-request/clusterrole-rolebinding rbac.authorization.k8s.io/v1//ClusterRole/test: rego=not evaluated cel=failed",
			"rule-can-approve-cert-signing-request/role-rolebinding rbac.authorization.k8s.io//User/jane/rbac.authorization.k8s.io/v1/kube-system/Role/test/rbac.authorization.k8s.io/v1/kube-system/RoleBinding/pod: rego=failed cel=not evaluated",
			"rule-can-approve-cert-signing-request/role-rolebinding rbac.authorization.k8s.io/v1/kube-system/Role/test: rego=not evaluated cel=failed",
			"rule-can-approve-cert-signing-request/role-rolebinding-wildcard-other-subresource rbac.authorization.k8s.io//User/jane/rbac.authorization.k8s.io/v1/kube-system/Role/test/rbac.authorization.k8s.io/v1/kube-system/RoleBinding/pod: rego=passed cel=not evaluated",
			"rule-can-approve-cert-signing-request/role-rolebinding-wildcard-other-subresource rbac.authorization.k8s.io/v1/kube-system/Role/test: rego=not evaluated cel=passed",
			"rule-can-approve-cert-signing-request/role-rolebinding-wildcard-subresource rbac.authorization.k8s.io//User/jane/rbac.authorization.k8s.io/v1/kube-system/Role/test/rbac.authorization.k8s.io/v1/kube-system/RoleBinding/pod: rego=failed cel=not evaluated",
			"rule-can-approve-cert-signing-request/role-rolebinding-wildcard-subresource rbac.authorization.k8s.io/v1/kube-system/Role/test: rego=not evaluated cel=failed",
		},
	},
	{controlID: "C-0292", rules: []string{"detect-nginx-ingress-controller-eol"}},
	{controlID: "C-0295", rules: []string{"duplicate-env-var"}},
	{controlID: "C-0296", rules: []string{"mismatching-selector"}},
	{controlID: "C-0297", rules: []string{"agent-sandbox-hardened-runtime-class"}},
	{controlID: "C-0309", rules: []string{"agent-sandbox-service-account-token"}},
	{controlID: "C-0311", rules: []string{"agent-sandbox-container-limits"}},
	{controlID: "C-0312", rules: []string{"agent-runtime-image-digests"}},
	{
		controlID:  "C-0313",
		rules:      []string{"agent-runtime-image-registries"},
		gap:        true,
		divergence: agentRegistryDrift,
		expect:     agentRegistryExpect,
	},
	{controlID: "C-0314", rules: []string{"agent-sandbox-managed-networking"}},
}

// psaBaselineRules is shared by the six baseline PSA controls, which differ in
// which CIS item they cite rather than in what they evaluate.
var psaBaselineRules = []string{
	"pod-security-admission-baseline-applied-1",
	"pod-security-admission-baseline-applied-2",
}

// psaBaselineExpect is what those six produce: every Namespace fixture fails the
// Rego and reaches no CEL verdict at all, because the policies match workloads
// and the fixtures hold nothing but Namespaces.
var psaBaselineExpect = []string{
	"pod-security-admission-baseline-applied-1/test /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
	"pod-security-admission-baseline-applied-1/test2 /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
	"pod-security-admission-baseline-applied-2/test /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
	"pod-security-admission-baseline-applied-2/test2 /v1//Namespace/my-namespace: rego=failed cel=not evaluated",
}

// agentRegistryDrift is why C-0313 disagrees on 55 of its 61 cases. The Rego rule
// returns nothing while imageRepositoryAllowList is empty, which is regolibrary's
// default, so it passes every case; the CEL bundle ships [gcr.io] and enforces it.
// Only the gcr.io cases and the unrelated kind agree.
const agentRegistryDrift = "the Rego rule does nothing while imageRepositoryAllowList is empty, which is its default, so it passes every case; " +
	"the CEL bundle ships imageRepositoryAllowList [gcr.io], so the policy fails any image outside gcr.io"

// agentRegistryExpect is what that produces: every case that does not use a gcr.io
// image passes the Rego and fails the policy.
var agentRegistryExpect = []string{
	"agent-runtime-image-registries/sandbox-containers-docker-digest agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-docker-digest: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-docker-path agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-docker-path: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-docker-path-tag agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-docker-path-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-docker-short agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-docker-short: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-docker-tag agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-docker-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-empty agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-empty: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-evil agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-evil: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-host agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-host: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-local agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-local: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-missing agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-missing: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-containers-port agents.x-k8s.io/v1beta1//Sandbox/sandbox-containers-port: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-docker-digest agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-docker-digest: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-docker-path agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-docker-path: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-docker-path-tag agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-docker-path-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-docker-short agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-docker-short: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-docker-tag agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-docker-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-empty agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-empty: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-evil agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-evil: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-host agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-host: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-local agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-local: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-missing agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-missing: rego=passed cel=failed",
	"agent-runtime-image-registries/sandbox-initContainers-port agents.x-k8s.io/v1beta1//Sandbox/sandbox-initContainers-port: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-docker-digest extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-docker-digest: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-docker-path extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-docker-path: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-docker-path-tag extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-docker-path-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-docker-short extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-docker-short: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-docker-tag extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-docker-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-empty extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-empty: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-evil extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-evil: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-host extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-host: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-local extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-local: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-missing extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-missing: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-containers-port extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-containers-port: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-docker-digest extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-docker-digest: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-docker-path extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-docker-path: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-docker-path-tag extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-docker-path-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-docker-short extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-docker-short: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-docker-tag extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-docker-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-empty extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-empty: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-evil extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-evil: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-host extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-host: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-local extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-local: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-missing extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-missing: rego=passed cel=failed",
	"agent-runtime-image-registries/sandboxtemplate-initContainers-port extensions.agents.x-k8s.io/v1beta1//SandboxTemplate/sandboxtemplate-initContainers-port: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-docker-digest ate.dev/v1alpha1//WorkerPool/worker-docker-digest: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-docker-path ate.dev/v1alpha1//WorkerPool/worker-docker-path: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-docker-path-tag ate.dev/v1alpha1//WorkerPool/worker-docker-path-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-docker-short ate.dev/v1alpha1//WorkerPool/worker-docker-short: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-docker-tag ate.dev/v1alpha1//WorkerPool/worker-docker-tag: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-empty ate.dev/v1alpha1//WorkerPool/worker-empty: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-evil ate.dev/v1alpha1//WorkerPool/worker-evil: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-host ate.dev/v1alpha1//WorkerPool/worker-host: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-local ate.dev/v1alpha1//WorkerPool/worker-local: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-missing ate.dev/v1alpha1//WorkerPool/worker-missing: rego=passed cel=failed",
	"agent-runtime-image-registries/worker-port ate.dev/v1alpha1//WorkerPool/worker-port: rego=passed cel=failed",
}

// parityVerdict is a per-resource outcome, as one engine reported it. It is the
// scan status plus the case processRule expresses by omission: a resource the
// engine never reached a verdict on, because no match block enumerated it or
// because the CEL policy's matchConstraints excluded it.
type parityVerdict string

const parityNotEvaluated parityVerdict = "not evaluated"

// parityCase is one regolibrary rule test: the objects it feeds a rule, kept
// together because a rule that correlates resources (a ServiceAccount with its
// RoleBinding, say) reads the whole input at once. Cases are evaluated
// separately so objects from one cannot answer for another.
type parityCase struct {
	name    string
	objects []map[string]any
	// cloudProvider is set from the control's cloudProviders.
	cloudProvider string
}

func TestRegoCELParity(t *testing.T) {
	settings := regoLibrarySettings(t)

	for _, control := range regoCELParityControls {
		t.Run(control.controlID, func(t *testing.T) {
			rules := loadParityRules(t, control.rules)
			cases := parityCases(t, control.rules)
			require.NotEmpty(t, cases, "no regolibrary rule tests vendored for %s", control.controlID)

			evaluated := 0
			var disagreements []string
			unusedProviders := maps.Clone(control.cloudProviders)
			unusedExpectedPasses := maps.Clone(control.expectedPasses)

			for _, testCase := range cases {
				caseDir := filepath.Base(testCase.name)
				testCase.cloudProvider = control.cloudProviders[caseDir]
				delete(unusedProviders, caseDir)
				delete(unusedExpectedPasses, caseDir)

				t.Run(testCase.name, func(t *testing.T) {
					rego := regoVerdicts(t, control, rules, testCase, settings)
					cel := celVerdicts(t, control, rules, testCase, settings)
					evaluated += len(cel)

					// A provider-specific "failed" fixture must fail, or the
					// provider never reached the check and both sides agree
					// for the emptiest of reasons.
					if testCase.cloudProvider != "" && strings.HasSuffix(caseDir, "_failed") {
						require.True(t, anyFailed(rego), "%s: the Rego rule reports no failure with cloud provider %q", testCase.name, testCase.cloudProvider)
						require.True(t, anyFailed(cel), "%s: the CEL policy reports no failure with cloud provider %q", testCase.name, testCase.cloudProvider)
					}

					for _, resourceID := range control.expectedPasses[caseDir] {
						want := parityVerdict(apis.StatusPassed)
						assert.Equal(t, want, verdictOr(rego, resourceID), "Rego verdict for %s", resourceID)
						assert.Equal(t, want, verdictOr(cel, resourceID), "CEL verdict for %s", resourceID)
					}

					diff := compareVerdicts(rego, cel)
					disagreements = append(disagreements, prefixEach(testCase.name, diff)...)
					if control.divergence == "" && len(diff) > 0 {
						t.Errorf("%s: Rego and CEL disagree:\n  %s", control.controlID, strings.Join(diff, "\n  "))
					}
				})
			}

			require.Empty(t, unusedProviders, "%s sets a cloud provider for cases that do not exist", control.controlID)
			require.Empty(t, unusedExpectedPasses, "%s expects passing verdicts for cases that do not exist", control.controlID)

			if control.divergence != "" {
				require.NotEmpty(t, control.expect,
					"%s declares a divergence but records no expected disagreements", control.controlID)
				sort.Strings(disagreements)
				require.Equal(t, control.expect, disagreements,
					"%s no longer diverges the way it is recorded to (%s). Fewer lines than expected means the "+
						"divergence is resolved and its entry should go; more or different lines mean something "+
						"else has changed and needs its own explanation.",
					control.controlID, control.divergence)
				for _, line := range disagreements {
					t.Logf("known gap %s: %s", control.controlID, line)
				}
				return
			}

			// A control whose CEL policy matched nothing in any vendored fixture
			// agrees with Rego for the emptiest of reasons. Not asked of the
			// diverging controls: the PSA ones diverge precisely because the two
			// sides do not share a subject kind, so there is nothing for the CEL
			// policy to match in a fixture written for the Rego rule.
			require.NotZero(t, evaluated,
				"%s: the CEL policy did not evaluate a single vendored resource, so this control is not actually covered",
				control.controlID)
		})
	}
}

// TestRegoCELParityTestdataIsReferenced keeps the vendored tree and the control
// table in step. An orphan rule directory means a refresh copied something the
// harness never runs, which reads like coverage that is not there.
func TestRegoCELParityTestdataIsReferenced(t *testing.T) {
	referenced := make(map[string]struct{})
	for _, control := range regoCELParityControls {
		for _, rule := range control.rules {
			referenced[rule] = struct{}{}
		}
	}

	entries, err := os.ReadDir(regoCELParityRulesDir)
	require.NoError(t, err)

	var orphans []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, ok := referenced[entry.Name()]; !ok {
			orphans = append(orphans, entry.Name())
		}
	}
	require.Empty(t, orphans, "vendored rules no control in regoCELParityControls runs (from regolibrary %s)", regoCELParityLibraryVersion)

	for rule := range referenced {
		_, err := os.Stat(filepath.Join(regoCELParityRulesDir, rule, "raw.rego"))
		require.NoError(t, err, "rule %q is named in regoCELParityControls but not vendored", rule)
	}
}

// regoVerdicts runs the control's Rego rules and folds them into one verdict per
// resource, the way processControl folds a multi-rule control: any rule failing
// a resource fails it for the control.
func regoVerdicts(t *testing.T, control regoCELControl, rules []reporthandling.PolicyRule, testCase parityCase, settings map[string][]string) map[string]parityVerdict {
	t.Helper()

	scanner := newParityScanner(t, testCase.objects, settings)
	setParityCloudProvider(t, scanner, control.controlID, testCase.cloudProvider)
	asControl := reporthandling.Control{ControlID: control.controlID, Rules: rules}

	verdicts := make(map[string]parityVerdict)
	for i := range rules {
		results, err := scanner.processRule(context.Background(), &rules[i], nil, evaluationScope{}, &asControl)
		require.NoError(t, err, "control %s, rule %s", control.controlID, rules[i].Name)
		mergeVerdicts(verdicts, results)
	}
	return verdicts
}

// celVerdicts runs the control's CEL policy over the same objects. The synthetic
// rule carries every match block the Rego rules carry, so both engines are
// offered the same candidates; whatever the policy's own matchConstraints then
// exclude shows up as a resource CEL never reached a verdict on, which is a
// disagreement worth seeing rather than one to hide.
//
// settings only keeps this scanner identical to the Rego one. Nothing on the CEL
// path reads postureControlInputs: the policy takes the params the bundle ships.
func celVerdicts(t *testing.T, control regoCELControl, rules []reporthandling.PolicyRule, testCase parityCase, settings map[string][]string) map[string]parityVerdict {
	t.Helper()

	celRule := reporthandling.PolicyRule{RuleLanguage: reporthandling.CELLanguage}
	celRule.Name = "cel-" + control.controlID
	for i := range rules {
		celRule.Match = append(celRule.Match, rules[i].Match...)
		celRule.DynamicMatch = append(celRule.DynamicMatch, rules[i].DynamicMatch...)
	}

	scanner := newParityScanner(t, testCase.objects, settings)
	setParityCloudProvider(t, scanner, control.controlID, testCase.cloudProvider)
	asControl := reporthandling.Control{ControlID: control.controlID, Rules: []reporthandling.PolicyRule{celRule}}

	// An error here is almost always the bundle: a control the policies do not
	// carry, or one loadVAP refuses because the offline engine cannot honor it.
	results, err := scanner.processRule(context.Background(), &celRule, nil, evaluationScope{}, &asControl)
	require.NoError(t, err, "control %s", control.controlID)

	verdicts := make(map[string]parityVerdict)
	mergeVerdicts(verdicts, results)
	return verdicts
}

// mergeVerdicts folds one rule's results into the control's, using the same
// precedence the report does: a failure outranks an unknown verdict, which
// outranks a pass.
func mergeVerdicts(into map[string]parityVerdict, results map[string]*resourcesresults.ResourceAssociatedRule) {
	for resourceID, result := range results {
		if result == nil {
			continue
		}
		status := result.Status
		if existing, ok := into[resourceID]; ok {
			status = apis.Compare(apis.ScanningStatus(existing), status)
		}
		into[resourceID] = parityVerdict(status)
	}
}

// compareVerdicts returns one line per resource the two engines disagree on.
func compareVerdicts(rego, cel map[string]parityVerdict) []string {
	resourceIDs := make([]string, 0, len(rego)+len(cel))
	seen := make(map[string]struct{}, len(rego)+len(cel))
	for _, side := range []map[string]parityVerdict{rego, cel} {
		for resourceID := range side {
			if _, ok := seen[resourceID]; ok {
				continue
			}
			seen[resourceID] = struct{}{}
			resourceIDs = append(resourceIDs, resourceID)
		}
	}
	sort.Strings(resourceIDs)

	var diff []string
	for _, resourceID := range resourceIDs {
		regoVerdict, celVerdict := verdictOr(rego, resourceID), verdictOr(cel, resourceID)
		if regoVerdict != celVerdict {
			diff = append(diff, fmt.Sprintf("%s: rego=%s cel=%s", resourceID, regoVerdict, celVerdict))
		}
	}
	return diff
}

func verdictOr(verdicts map[string]parityVerdict, resourceID string) parityVerdict {
	if verdict, ok := verdicts[resourceID]; ok {
		return verdict
	}
	return parityNotEvaluated
}

func prefixEach(prefix string, lines []string) []string {
	prefixed := make([]string, 0, len(lines))
	for _, line := range lines {
		prefixed = append(prefixed, prefix+" "+line)
	}
	return prefixed
}

// newParityScanner builds a scanner over one case's objects. Each side gets its
// own, because processRuleOnScope writes aggregator output back into
// AllResources and neither run should see what the other added.
func newParityScanner(t *testing.T, objects []map[string]any, settings map[string][]string) *OPAProcessor {
	t.Helper()

	sessionObj := cautils.NewOPASessionObjMock()
	sessionObj.K8SResources = make(cautils.K8SResources)
	// NewOPAProcessor copies the session's RegoInputData over whatever the
	// dependencies argument carries, so the settings have to go in here.
	sessionObj.RegoInputData.PostureControlInputs = settings

	for _, object := range objects {
		workload := workloadinterface.NewWorkloadObj(object)
		require.NotNil(t, workload, "fixture is not a Kubernetes object: %v", object)
		// AllResources is keyed by ID, so two fixtures in one case that agree on
		// kind, namespace and name would silently collapse into one and the case
		// would quietly test half of what it claims to.
		require.NotContains(t, sessionObj.AllResources, workload.GetID(),
			"two fixtures in this case share a resource ID, rename one of them")
		sessionObj.AllResources[workload.GetID()] = workload

		key := resourceGroupKey(t, object)
		sessionObj.K8SResources[key] = append(sessionObj.K8SResources[key], workload.GetID())
	}
	for key := range sessionObj.K8SResources {
		sort.Strings(sessionObj.K8SResources[key])
	}

	return NewOPAProcessor(sessionObj, &resources.RegoDependenciesData{}, "test", "", "", false, nil)
}

// setParityCloudProvider gives a scanner the cluster's cloud provider. The Rego
// side reads it from the scan report (makeRegoDeps). The CEL policy reads it
// from its params, so the bundled ControlConfiguration is copied with
// cloudProvider set and bound to the control's policy with a paramRef, the way
// a live cluster's binding supplies it.
func setParityCloudProvider(t *testing.T, scanner *OPAProcessor, controlID, provider string) {
	t.Helper()
	if provider == "" {
		return
	}
	scanner.Report.ClusterCloudProvider = provider

	vap, err := cel.LoadVAP(controlID)
	require.NoError(t, err)

	raw, err := os.ReadFile(filepath.Join("cel", "vapdata", "basic-control-configuration.yaml"))
	require.NoError(t, err)
	params := make(map[string]any)
	require.NoError(t, yaml.Unmarshal(raw, &params))
	settings, ok := params["settings"].(map[string]any)
	require.True(t, ok, "the bundled control configuration has no settings")
	settings["cloudProvider"] = provider
	params["metadata"] = map[string]any{"name": "parity-cloud-provider"}

	scanner.VAPParamObjects = append(scanner.VAPParamObjects, unstructured.Unstructured{Object: params})
	scanner.VAPBindings = append(scanner.VAPBindings, unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicyBinding",
		"metadata":   map[string]any{"name": "parity-cloud-provider"},
		"spec": map[string]any{
			"policyName":        vap.PolicyName,
			"paramRef":          map[string]any{"name": "parity-cloud-provider", "parameterNotFoundAction": "Deny"},
			"validationActions": []any{"Deny"},
		},
	}})
}

func anyFailed(verdicts map[string]parityVerdict) bool {
	for _, verdict := range verdicts {
		if verdict == parityVerdict(apis.StatusFailed) {
			return true
		}
	}
	return false
}

// resourceGroupKey spells the collection key a fixture would have been collected
// under. The last segment is the kind rather than the plural resource name,
// which getKubernetesObjects accepts, so the harness needs no plural table of
// its own to cover the twenty-odd kinds these fixtures span.
func resourceGroupKey(t *testing.T, object map[string]any) string {
	t.Helper()

	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	require.NotEmpty(t, apiVersion, "fixture has no apiVersion")
	require.NotEmpty(t, kind, "fixture has no kind")

	group, version := "", apiVersion
	if slash := strings.Index(apiVersion, "/"); slash >= 0 {
		group, version = apiVersion[:slash], apiVersion[slash+1:]
	}
	return strings.Join([]string{group, version, kind}, "/")
}

// loadParityRules assembles the PolicyRule regolibrary's own export builds:
// rule.metadata.json with raw.rego as the rule body and filter.rego, where there
// is one, as the resource enumerator.
func loadParityRules(t *testing.T, names []string) []reporthandling.PolicyRule {
	t.Helper()

	rules := make([]reporthandling.PolicyRule, 0, len(names))
	for _, name := range names {
		dir := filepath.Join(regoCELParityRulesDir, name)

		metadata, err := os.ReadFile(filepath.Join(dir, "rule.metadata.json"))
		require.NoError(t, err)
		var rule reporthandling.PolicyRule
		require.NoError(t, json.Unmarshal(metadata, &rule))
		require.Equal(t, name, rule.Name, "rule directory and rule name disagree")

		body, err := os.ReadFile(filepath.Join(dir, "raw.rego"))
		require.NoError(t, err)
		rule.Rule = string(body)

		enumerator, err := os.ReadFile(filepath.Join(dir, "filter.rego"))
		switch {
		case err == nil:
			rule.ResourceEnumerator = string(enumerator)
		case os.IsNotExist(err):
		default:
			require.NoError(t, err)
		}

		rules = append(rules, rule)
	}
	return rules
}

// parityCases collects the regolibrary rule tests for a control's rules. A case
// is either a directory of manifests (test/<case>/input/) or a single file
// (test/<case>/input.yaml), which is how regolibrary writes them. Anything else
// fails the test rather than being skipped: a skipped case would let the
// control pass on the cases that did load.
func parityCases(t *testing.T, ruleNames []string) []parityCase {
	t.Helper()

	cases, unread := parityCasesIn(t, regoCELParityRulesDir, ruleNames)
	require.Empty(t, unread, "the harness cannot read these fixtures, so they would not run; "+
		"a case keeps its manifests in input/ or in a single input.yaml (see testdata/regocelparity/README.md)")
	return cases
}

// parityCasesIn reads the cases under rulesDir and returns, next to them, the
// paths it could not read: a case directory with no input/, input.yaml or
// input.json, and a manifest kept directly in a case directory beside its
// input. regolibrary has written the second layout (the README's
// workload_passed cases), and a refresh with cp -r brings it back.
func parityCasesIn(t *testing.T, rulesDir string, ruleNames []string) (cases []parityCase, unread []string) {
	t.Helper()

	for _, ruleName := range ruleNames {
		testDir := filepath.Join(rulesDir, ruleName, "test")
		entries, err := os.ReadDir(testDir)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			caseDir := filepath.Join(testDir, entry.Name())
			unread = append(unread, strayCaseManifests(t, caseDir)...)
			objects := readCaseObjects(t, caseDir)
			if len(objects) == 0 {
				unread = append(unread, caseDir)
				continue
			}
			cases = append(cases, parityCase{
				name:    ruleName + "/" + entry.Name(),
				objects: objects,
			})
		}
	}
	return cases, unread
}

// strayCaseManifests lists the manifests in a case directory that
// readCaseObjects does not read: any .yaml, .yml or .json file there other
// than the selected input.yaml or input.json, and those two as well when
// input/ exists, since input/ is read instead. input.yaml takes precedence
// over input.json when both are present, so input.json is reported then.
// regolibrary's expected.json and data.json are not manifests; the refresh
// deletes them (see the README).
func strayCaseManifests(t *testing.T, caseDir string) []string {
	t.Helper()

	entries, err := os.ReadDir(caseDir)
	require.NoError(t, err)

	hasInputDir := false
	hasInputYAML := false
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() == "input" {
			hasInputDir = true
		}
		if !entry.IsDir() && entry.Name() == "input.yaml" {
			hasInputYAML = true
		}
	}

	var stray []string
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case entry.IsDir(), name == "expected.json", name == "data.json":
			continue
		case name == "input.yaml" && !hasInputDir:
			continue
		case name == "input.json" && !hasInputDir && !hasInputYAML:
			continue
		}
		switch filepath.Ext(name) {
		case ".yaml", ".yml", ".json":
			stray = append(stray, filepath.Join(caseDir, name))
		}
	}
	return stray
}

func readCaseObjects(t *testing.T, caseDir string) []map[string]any {
	t.Helper()

	inputDir := filepath.Join(caseDir, "input")
	if info, err := os.Stat(inputDir); err == nil && info.IsDir() {
		entries, err := os.ReadDir(inputDir)
		require.NoError(t, err)

		objects := make([]map[string]any, 0, len(entries))
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			objects = append(objects, readManifest(t, filepath.Join(inputDir, entry.Name())))
		}
		return objects
	}

	for _, name := range []string{"input.yaml", "input.json"} {
		path := filepath.Join(caseDir, name)
		if _, err := os.Stat(path); err == nil {
			return []map[string]any{readManifest(t, path)}
		}
	}
	return nil
}

func readManifest(t *testing.T, path string) map[string]any {
	t.Helper()

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	// sigs.k8s.io/yaml decodes a single document, and silently ignoring the rest
	// would quietly shrink a fixture. No vendored fixture is multi-document
	// today; one that arrives with a refresh should be split, or this needs a
	// document-splitting reader. A leading separator is just a document opener.
	body := strings.TrimPrefix(string(raw), "---\n")
	require.NotContains(t, body, "\n---", "%s is a multi-document manifest, which the harness does not read", path)

	object := make(map[string]any)
	require.NoError(t, yaml.Unmarshal(raw, &object), "%s", path)
	return object
}

// regoLibrarySettings reads the postureControlInputs regolibrary ships, which is
// what a scan hands the Rego side when nothing has been overridden. The CEL side
// is not configured from here: its policies take the params the bundle ships.
func regoLibrarySettings(t *testing.T) map[string][]string {
	t.Helper()

	raw, err := os.ReadFile(regoCELParityConfigPath)
	require.NoError(t, err)

	var configuration struct {
		Settings struct {
			PostureControlInputs map[string][]string `json:"postureControlInputs"`
		} `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(raw, &configuration))
	require.NotEmpty(t, configuration.Settings.PostureControlInputs,
		"%s carries no postureControlInputs", regoCELParityConfigPath)

	return configuration.Settings.PostureControlInputs
}
