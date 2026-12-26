package resourcesprioritization

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	corev1 "k8s.io/api/core/v1"
)

type ResourcesPrioritizationHandler struct {
	resourceToAttackTracks map[string][]v1alpha1.IAttackTrack
	attackTracks           []v1alpha1.IAttackTrack
	supportedKinds         []string
	podTemplateFallback    bool
	buildResourcesMap      bool
}

// policyArtifactPersistence is implemented by the attack-track getters that
// know whether what they return may be published to Kubescape's shared,
// unversioned disk fallback: getter.LoadPolicy never may (it reads a local
// file, such as an --use-artifacts-from directory's), and
// getter.DownloadReleasedPolicy may not for a pinned release.
type policyArtifactPersistence interface {
	ShouldPersistPolicyArtifacts() bool
}

var defaultSupportedKinds = []string{
	"Deployment",
	"Pod",
	"ReplicaSet",
	"Node",
	"DaemonSet",
	"StatefulSet",
	"Job",
	"CronJob",
}

func DefaultSupportedKinds() []string {
	return slices.Clone(defaultSupportedKinds)
}

func NewResourcesPrioritizationHandler(ctx context.Context, attackTracksGetter getter.IAttackTracksGetter, buildResourcesMap bool) (*ResourcesPrioritizationHandler, error) {
	handler := &ResourcesPrioritizationHandler{
		attackTracks:           make([]v1alpha1.IAttackTrack, 0),
		resourceToAttackTracks: make(map[string][]v1alpha1.IAttackTrack),
		podTemplateFallback:    true,
		buildResourcesMap:      buildResourcesMap,
	}

	tracks, err := attackTracksGetter.GetAttackTracks()
	if err != nil {
		return nil, err
	} else {
		for _, attackTrack := range tracks {
			if !attackTrack.IsValid() {
				return nil, fmt.Errorf("invalid attack track: %s", attackTrack.GetName())
			}

			t := attackTrack
			handler.attackTracks = append(handler.attackTracks, &t)
		}
	}

	if len(handler.attackTracks) == 0 {
		return nil, fmt.Errorf("expected to find at least one attack track")
	}

	// Store attack tracks in the shared fallback a later offline scan reads,
	// unless their source opts out the way it does for frameworks and controls:
	// the cache path records no provenance, so tracks from an explicit local
	// file or a pinned release would later be served as the latest release's.
	persistAttackTracks := true
	if persistence, ok := attackTracksGetter.(policyArtifactPersistence); ok {
		persistAttackTracks = persistence.ShouldPersistPolicyArtifacts()
	}
	if persistAttackTracks {
		cache := getter.GetDefaultPath(cautils.LocalAttackTracksFilename)
		if err := getter.SaveInFile(tracks, cache); err != nil {
			logger.L().Ctx(ctx).Warning("failed to cache attack track", helpers.String("file", cache), helpers.Error(err))
		}
	}

	return handler, nil
}

func (handler *ResourcesPrioritizationHandler) SetSupportedKinds(kinds []string) {
	if kinds == nil {
		handler.supportedKinds = nil
	} else {
		handler.supportedKinds = append([]string{}, kinds...)
	}
}

func (handler *ResourcesPrioritizationHandler) AddSupportedKinds(kinds ...string) {
	if handler.supportedKinds == nil {
		handler.supportedKinds = append([]string(nil), defaultSupportedKinds...)
	}
	for _, kind := range kinds {
		if !slices.Contains(handler.supportedKinds, kind) {
			handler.supportedKinds = append(handler.supportedKinds, kind)
		}
	}
}

func (handler *ResourcesPrioritizationHandler) GetSupportedKinds() []string {
	if handler.supportedKinds == nil {
		return slices.Clone(defaultSupportedKinds)
	}
	return slices.Clone(handler.supportedKinds)
}

func (handler *ResourcesPrioritizationHandler) SetPodTemplateFallback(fallback bool) {
	handler.podTemplateFallback = fallback
}

func (handler *ResourcesPrioritizationHandler) GetPodTemplateFallback() bool {
	return handler.podTemplateFallback
}

func (handler *ResourcesPrioritizationHandler) PrioritizeResources(sessionObj *cautils.OPASessionObj) error {
	if sessionObj == nil {
		return fmt.Errorf("expected sessionObj to not be nil")
	}
	if sessionObj.AllPolicies == nil {
		return fmt.Errorf("expected to find policies map")
	} else if len(sessionObj.AllPolicies.Controls) == 0 {
		return fmt.Errorf("expected to find controls in policies map")
	}
	allControls := make(map[string]v1alpha1.IAttackTrackControl, len(sessionObj.AllPolicies.Controls))
	for id := range sessionObj.AllPolicies.Controls {
		ctrl := sessionObj.AllPolicies.Controls[id]
		allControls[id] = &ctrl
	}

	for resourceId, result := range sessionObj.ResourcesResult {
		resourcePriorityVector := []prioritization.ControlsVector{}
		resource, exist := sessionObj.GetResource(resourceId)
		if !exist || resource == nil {
			continue
		}

		workload := workloadinterface.NewWorkloadObj(resource.GetObject())

		if workload != nil && handler.isSupportedKind(workload) {
			// build a map of attack track categories to a list of failed controls for the specific resource
			var summary *reportsummary.SummaryDetails
			if sessionObj.Report != nil {
				summary = &sessionObj.Report.SummaryDetails
			}
			controlsIds := cautils.ControlIDsByStatus(summary, &result)
			if controlsIds.Failed() > 0 {
				// GetItems ranges over a map, so its order changes from run to
				// run. The attack track lookup lists each step's controls in
				// this order, and every vector is built from those lists, so
				// sort it to give identical scans an identical priorityVector.
				failedControls := controlsIds.GetItems(apis.StatusFailed)
				slices.Sort(failedControls)
				controlsLookup := v1alpha1.NewAttackTrackControlsLookup(handler.attackTracks, failedControls, allControls)
				replicaCount := workload.GetReplicas()

				for _, attackTrack := range handler.attackTracks {
					if !controlsLookup.HasAssociatedControls(attackTrack.GetName()) {
						continue
					}

					// Load the failed controls into the attack track
					allPathsHandler := v1alpha1.NewAttackTrackAllPathsHandler(attackTrack, &controlsLookup)

					// only build the map if the user requested it
					if handler.buildResourcesMap {
						// Store the attack track for returning to the caller. A
						// resource can be implicated by more than one attack
						// track at once (e.g. both an external-exposure track
						// and a credential-access track can each have their own
						// failed controls on the same resource) -- each one
						// contributes its own vectors to the resource's score
						// below, so each one is appended here too, rather than
						// overwriting whichever attack track this loop visits
						// last and silently dropping the others from the
						// printed attack-tree output.
						handler.resourceToAttackTracks[resourceId] = append(
							handler.resourceToAttackTracks[resourceId],
							handler.copyAttackTrack(attackTrack, &controlsLookup),
						)
					}

					// Calculate all the paths for the attack track
					allAttackPaths := allPathsHandler.CalculateAllPaths()

					// Create priority vectors from every attack path
					controlsVectors := prioritization.ControlsVectorFromAttackTrackPaths(attackTrack, allAttackPaths)

					// Calculate the score and severity for every priority vector, and add it to the resource priority vector
					for _, controlsVector := range controlsVectors {
						if score, err := controlsVector.CalculateScore(allControls, replicaCount); err == nil {
							controlsVector.SetScore(score)
						} else {
							return err
						}

						if severity, err := controlsVector.CalculateSeverity(allControls); err == nil {
							controlsVector.SetSeverity(severity)
						} else {
							return err
						}

						resourcePriorityVector = append(resourcePriorityVector, controlsVector)
					}
				}
			}
		}

		// Resource priority vector is ready, add it to the session object
		prioritizedResource := prioritization.PrioritizedResource{
			ResourceID:     resourceId,
			PriorityVector: resourcePriorityVector,
		}

		prioritizedResource.SetSeverity(prioritizedResource.CalculateSeverity())
		prioritizedResource.SetScore(prioritizedResource.CalculateScore())

		if prioritizedResource.GetScore() == 0 {
			continue
		}

		sessionObj.ResourcesPrioritized[resourceId] = prioritizedResource
	}

	sessionObj.ResourceAttackTracks = handler.resourceToAttackTracks

	return nil
}

func (handler *ResourcesPrioritizationHandler) isSupportedKind(obj workloadinterface.IMetadata) bool {
	if obj == nil {
		return false
	}
	kinds := handler.supportedKinds
	if kinds == nil {
		kinds = defaultSupportedKinds
	}
	if slices.Contains(kinds, obj.GetKind()) {
		return true
	}
	// Dynamic fallback detector: check if the Kubernetes resource contains a Pod template spec (spec.template.spec.containers)
	if handler.podTemplateFallback {
		return hasPodTemplateSpec(obj.GetObject())
	}
	return false
}

// hasPodTemplateSpec checks if the Kubernetes resource contains a Pod template spec (spec.template.spec.containers) or spec.containers
func hasPodTemplateSpec(object map[string]any) bool {
	if object == nil {
		return false
	}
	spec, ok := object["spec"].(map[string]any)
	if !ok {
		return false
	}
	if hasContainerEntries(spec["containers"]) {
		return true
	}
	template, ok := spec["template"].(map[string]any)
	if !ok {
		return false
	}
	templateSpec, ok := template["spec"].(map[string]any)
	if !ok {
		return false
	}
	return hasContainerEntries(templateSpec["containers"])
}

// hasContainerEntries reports whether raw is a non-empty container slice,
// handling both generic JSON slices and typed []corev1.Container written by
// opaprocessor.removePodData.
func hasContainerEntries(raw any) bool {
	switch containers := raw.(type) {
	case []any:
		return len(containers) > 0
	case []map[string]any:
		return len(containers) > 0
	case []corev1.Container:
		return len(containers) > 0
	default:
		return false
	}
}

func (handler *ResourcesPrioritizationHandler) copyAttackTrack(attackTrack v1alpha1.IAttackTrack, lookup v1alpha1.IAttackTrackControlsLookup) v1alpha1.IAttackTrack {
	copyBytes, _ := json.Marshal(attackTrack)
	var copyObj v1alpha1.AttackTrack
	json.Unmarshal(copyBytes, &copyObj) // #nosec G104 -- copyBytes is the output of json.Marshal on the same object, so the round-trip cannot fail

	iter := copyObj.Iterator()
	for iter.HasNext() {
		step := iter.Next()
		failedControls := lookup.GetAssociatedControls(copyObj.GetName(), step.GetName())
		step.SetControls(failedControls)
	}

	return &copyObj
}
