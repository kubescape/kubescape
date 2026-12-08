package resourcehandler

import (
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
)

func addWorkloadsToResourcesMap(allResources map[string][]workloadinterface.IMetadata, workloads []workloadinterface.IMetadata) {
	for i := range workloads {
		workload := workloads[i]
		group, version := k8sinterface.SplitApiVersion(workload.GetApiVersion())
		resourceTriplets := offlineManifestResourceTriplets(group, version, workload.GetKind())
		if len(resourceTriplets) == 0 {
			logger.L().Warning("unable to resolve object resource", helpers.String("kind", workload.GetKind()), helpers.String("id", workload.GetID()))
			continue
		}

		for _, resourceTriplet := range resourceTriplets {
			allResources[resourceTriplet] = append(allResources[resourceTriplet], workload)
		}
	}
}

func offlineManifestResourceTriplets(group, version, kind string) []string {
	if version == "" || kind == "" {
		return nil
	}

	aliases := offlineManifestResourceAliases(kind)

	triplets := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		triplets = append(triplets, k8sinterface.JoinResourceTriplets(group, version, alias))
	}
	return triplets
}

// offlineManifestResourceAliases returns comparison keys for file indexing.
// They are never used to construct live API requests, so retaining all common
// candidates is safer than guessing one plural without CRD discovery data.
func offlineManifestResourceAliases(kind string) []string {
	singular := strings.ToLower(kind)
	aliases := []string{singular}
	if strings.HasSuffix(singular, "s") {
		return append(aliases, singular+"es")
	}

	aliases = append(aliases, singular+"s")
	if strings.HasSuffix(singular, "x") || strings.HasSuffix(singular, "z") ||
		strings.HasSuffix(singular, "ch") || strings.HasSuffix(singular, "sh") {
		aliases = append(aliases, singular+"es")
	}
	if n := len(singular); n >= 2 && singular[n-1] == 'y' &&
		!strings.ContainsRune("aeiou", rune(singular[n-2])) {
		aliases = append(aliases, singular[:n-1]+"ies")
	}
	return aliases
}

/* unused for now
func addCommitData(input string, workloadIDToSource map[string]reporthandling.Source) {
	giRepo, err := cautils.NewLocalGitRepository(input)
	if err != nil || giRepo == nil {
		return
	}
	for k := range workloadIDToSource {
		sourceObj := workloadIDToSource[k]
		lastCommit, err := giRepo.GetFileLastCommit(sourceObj.RelativePath)
		if err != nil {
			continue
		}
		sourceObj.LastCommit = reporthandling.LastCommit{
			Hash:           lastCommit.SHA,
			Date:           lastCommit.Author.Date,
			CommitterName:  lastCommit.Author.Name,
			CommitterEmail: lastCommit.Author.Email,
			Message:        lastCommit.Message,
		}
		workloadIDToSource[k] = sourceObj
	}
}
*/

func isScannableMetadata(r workloadinterface.IMetadata) bool {
	if r == nil {
		return false
	}
	group, _ := k8sinterface.SplitApiVersion(r.GetApiVersion())
	if group == "" || cautils.IsBuiltinGroup(group) {
		switch strings.ToLower(cautils.NormalizeWorkloadKind(r.GetKind())) {
		case "pod", "deployment", "daemonset", "statefulset", "job", "cronjob", "replicaset", "replicationcontroller":
			return k8sinterface.IsTypeWorkload(r.GetObject())
		default:
			return false
		}
	}
	// Custom resources do not need to embed a Pod spec to be valid scan
	// targets. IsTypeWorkload intentionally answers the narrower workload
	// question; BaseObject preserves the generic Kubernetes object contract.
	return k8sinterface.IsTypeWorkload(r.GetObject()) || workloadinterface.IsBaseObject(r.GetObject())
}

// findScanObjectResource finds the requested k8s object to be scanned in the resources map
func findScanObjectResource(mappedResources map[string][]workloadinterface.IMetadata, resource *objectsenvelopes.ScanObject) (workloadinterface.IMetadata, error) {
	if resource == nil {
		return nil, nil
	}

	logger.L().Debug("Single resource scan", helpers.String("resource", resource.GetID()))

	type matchResult struct {
		workloads    []workloadinterface.IMetadata
		nonWorkloads []workloadinterface.IMetadata
	}

	collectMatches := func(kindPredicate func(r workloadinterface.IMetadata) bool) matchResult {
		var res matchResult
		seenResources := make(map[string]struct{})
		for _, resources := range mappedResources {
			for _, r := range resources {
				// File-loaded resource IDs include their source path, so aliases of
				// one object collapse while distinct manifests remain distinguishable.
				if _, seen := seenResources[r.GetID()]; seen {
					continue
				}
				if r.GetName() != resource.GetName() {
					continue
				}
				if resource.GetNamespace() != "" {
					if resource.GetNamespace() == "default" {
						if r.GetNamespace() != "" && r.GetNamespace() != "default" {
							continue
						}
					} else if resource.GetNamespace() != r.GetNamespace() {
						continue
					}
				}
				if resource.GetApiVersion() != "" && !strings.EqualFold(resource.GetApiVersion(), r.GetApiVersion()) {
					continue
				}
				if !kindPredicate(r) {
					continue
				}

				seenResources[r.GetID()] = struct{}{}
				if isScannableMetadata(r) {
					res.workloads = append(res.workloads, r)
				} else {
					res.nonWorkloads = append(res.nonWorkloads, r)
				}
			}
		}
		return res
	}

	// Pass 1: Direct case-insensitive match on the requested kind.
	// This preserves bare CRD Kinds (e.g. Deploy for an example.com/v1 resource)
	// without alias normalization colliding or rewriting the kind.
	matches := collectMatches(func(r workloadinterface.IMetadata) bool {
		return strings.EqualFold(r.GetKind(), resource.GetKind())
	})

	// Pass 2: Fallback alias normalization for built-in Kubernetes resources.
	// If direct matching finds no candidates and the requested kind is a recognized
	// alias/short name for a built-in workload (e.g. "deploy", "po", "ds"), attempt
	// matching against built-in API group resources with the canonical kind.
	if len(matches.workloads) == 0 && len(matches.nonWorkloads) == 0 {
		normalizedKind := cautils.NormalizeWorkloadKind(resource.GetKind())
		if !strings.EqualFold(normalizedKind, resource.GetKind()) {
			matches = collectMatches(func(r workloadinterface.IMetadata) bool {
				group, _ := k8sinterface.SplitApiVersion(r.GetApiVersion())
				return cautils.IsBuiltinGroup(group) && strings.EqualFold(r.GetKind(), normalizedKind)
			})
		}
	}

	if len(matches.workloads) == 0 && len(matches.nonWorkloads) == 0 {
		// mcpserver-sentinel: ErrResourceNotFound — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("k8s resource '%s' not found: %w", k8sinterface.GetReadableID(resource), ErrResourceNotFound)
	}

	if len(matches.workloads) == 0 && len(matches.nonWorkloads) > 0 {
		for _, r := range matches.nonWorkloads {
			group, _ := k8sinterface.SplitApiVersion(r.GetApiVersion())
			if strings.EqualFold(r.GetKind(), "secret") && (group == "" || cautils.IsBuiltinGroup(group)) {
				// mcpserver-sentinel: ErrSecretScanDenied — do not change without updating cmd/mcpserver/mcperror_classify.go
				return nil, fmt.Errorf("scanning Secret resources via single resource scan is not supported: %s: %w", k8sinterface.GetReadableID(resource), ErrSecretScanDenied)
			}
		}
		// mcpserver-sentinel: ErrNotWorkload — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("%s is not a valid Kubernetes workload: %w", k8sinterface.GetReadableID(resource), ErrNotWorkload)
	}

	if len(matches.workloads) > 1 {
		// mcpserver-sentinel: ErrAmbiguousResource — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("more than one k8s resource found for '%s': %w", k8sinterface.GetReadableID(resource), ErrAmbiguousResource)
	}

	return matches.workloads[0], nil
}
