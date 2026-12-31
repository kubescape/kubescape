package mcpserver

import (
	"maps"
	"slices"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/resources"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	utilnet "k8s.io/apimachinery/pkg/util/net"
)

// The places a scan can take its control inputs from.
const (
	controlInputResource   = "control_input"
	controlInputsPolicy    = "policy_source"
	controlInputsBundled   = "bundled_defaults"
	controlInputsComponent = "controlInputs" // of a cautils.PolicyDegradation
)

// usedControlInputs tells which control inputs one scan of the live cluster
// used.
type usedControlInputs struct {
	Source string `json:"source"`
	// Fallbacks lists the sources the scan could not use, in the order it tried
	// them.
	Fallbacks []controlInputsFallback `json:"fallbacks,omitempty"`
	// CosignPolicyFile names the declared inputs that come from the file in
	// KUBESCAPE_COSIGN_POLICY_FILE, not from Source. One that the file does not
	// set has no value.
	CosignPolicyFile []string `json:"cosign_policy_file,omitempty"`
	// Values holds the inputs that the selected controls declare, as this scan
	// had them for its rules. That a value is here does not mean that a rule read
	// it: a control can time out or find no resource to check. An input that is not
	// set is left out; one set to an empty list is kept.
	Values map[string][]string `json:"values"`
}

// controlInputsFallback says why a scan did not use a source. The message is a
// fixed text: the error itself can hold anything the API server or a file
// contains, so it only goes to the log.
type controlInputsFallback struct {
	Source  string `json:"source"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (u *usedControlInputs) fallBack(to, reason, message string) {
	u.Fallbacks = append(u.Fallbacks, controlInputsFallback{Source: u.Source, Reason: reason, Message: message})
	u.Source = to
}

// resourceUnreadable records that the scan goes on with the policy source,
// because reading the ControlInput resource failed with err.
func (u *usedControlInputs) resourceUnreadable(err error) {
	u.Source = controlInputResource
	switch {
	case utilnet.IsTimeout(err), apierrors.IsTimeout(err), apierrors.IsServerTimeout(err):
		u.fallBack(controlInputsPolicy, "timeout", "the ControlInput resource could not be read in time")
	case apierrors.IsForbidden(err):
		u.fallBack(controlInputsPolicy, "forbidden", "no permission to read the ControlInput resource")
	default:
		u.fallBack(controlInputsPolicy, "unreadable", "the ControlInput resource could not be read; the server log has the error")
	}
}

// policiesCollected records whether the policy handler replaced the inputs with
// the bundled defaults.
func (u *usedControlInputs) policiesCollected(degradations []cautils.PolicyDegradation) {
	if !slices.ContainsFunc(degradations, func(d cautils.PolicyDegradation) bool { return d.Component == controlInputsComponent }) {
		return
	}
	if u.Source == controlInputResource {
		// The resource was read before, so it can only be empty.
		u.fallBack(controlInputsBundled, "empty", "the ControlInput resource sets no control input")
		return
	}
	u.fallBack(controlInputsBundled, "unavailable", "the policy source has no usable control inputs; the server log has the error")
}

// scanned takes the values from the finished scan, selected as the rules get
// them, for every selected control, also one that did not run. An input that a
// control fixes itself does not come from the source, nor from the signature
// policy file.
func (u *usedControlInputs) scanned(scanData *cautils.OPASessionObj) {
	u.Values = map[string][]string{}
	inputs := resources.RegoDependenciesData{PostureControlInputs: scanData.RegoInputData.PostureControlInputs}
	// Selected in the same way, to find the declared inputs that the file owns.
	owned := resources.RegoDependenciesData{PostureControlInputs: map[string][]string{}}
	for _, name := range getter.CosignPolicyInputs() {
		owned.PostureControlInputs[name] = []string{}
	}
	fromFile := map[string]struct{}{}
	for _, control := range scanData.AllPolicies.Controls {
		for i := range control.Rules {
			for name, values := range inputs.GetFilteredPostureControlConfigInputs(control.Rules[i].ControlConfigInputs) {
				if _, fixed := control.FixedInput[name]; !fixed {
					u.Values[name] = values
				}
			}
			for name := range owned.GetFilteredPostureControlConfigInputs(control.Rules[i].ControlConfigInputs) {
				if _, fixed := control.FixedInput[name]; !fixed {
					fromFile[name] = struct{}{}
				}
			}
		}
	}
	u.CosignPolicyFile = slices.Sorted(maps.Keys(fromFile))
}
