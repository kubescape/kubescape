package fixhandler

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	idhelpers "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// ProfileTarget finds the container a profile is compared with in the
// workload obj and returns its image, or a note that says why the profile
// cannot be compared. DetectProfileDrift finds the profile's container the
// same way: by the name in its kubescape.io/workload-container-name label,
// or, without that label, only when the workload has exactly one regular
// container.
func ProfileTarget(obj map[string]any, kind, container string) (image, note string) {
	podSpecPath := []string{"spec", "template", "spec"}
	switch strings.ToLower(kind) {
	case "pod":
		podSpecPath = []string{"spec"}
	case "cronjob":
		podSpecPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	names := map[string][]string{}
	images := map[string]string{}
	for _, list := range []string{"containers", "initContainers"} {
		items, _, _ := unstructured.NestedFieldNoCopy(obj, append(append([]string(nil), podSpecPath...), list)...)
		containers, _ := items.([]any)
		for _, item := range containers {
			if c, ok := item.(map[string]any); ok {
				cname, _ := c["name"].(string)
				names[list] = append(names[list], cname)
				if _, seen := images[cname]; !seen {
					images[cname], _ = c["image"].(string)
				}
			}
		}
	}
	if container == "" {
		if n := len(names["containers"]); n != 1 {
			return "", fmt.Sprintf("the profile does not name its container (no %s label) and the workload has %d containers, so it was not compared", idhelpers.ContainerNameMetadataKey, n)
		}
		return images[names["containers"][0]], ""
	}
	if !slices.Contains(names["containers"], container) && !slices.Contains(names["initContainers"], container) {
		return "", fmt.Sprintf("the profile is for container %q, which the workload does not have now (it may have changed since the profile was recorded), so it was not compared", container)
	}
	return images[container], ""
}

// ProfileImageNote says why a profile's observations may not describe the
// container that runs liveImage, or returns "" when the profile was recorded
// for that image. During a rollout, storage keeps the profiles of the old pod
// template, which may come from another image: what that image did not do says
// nothing about the new one.
//
// A digest names an image's contents, so an image pinned by digest is
// compared by its digest alone, whatever name it has. Any other image is
// compared by name. The same name can stand for another image after a push, so
// runningImageIDs, when it is not nil, returns the imageIDs that running pods
// report for the container, and those are compared too. It is called only when
// the names match and the profile recorded a digest.
func ProfileImageNote(profile *storagev1beta1.ContainerProfile, liveImage string, runningImageIDs func() []string) string {
	profileImage := profile.Spec.ImageTag
	recorded := imageDigest(profile.Spec.ImageID)
	if recorded == "" {
		recorded = imageDigest(profileImage)
	}
	if liveImage == "" {
		return "the container names no image in the workload, so it is not known whether the profile describes it; it was not compared"
	}
	if pinned, err := name.NewDigest(liveImage); err == nil && recorded != "" {
		if pinned.DigestStr() == recorded {
			return ""
		}
		return fmt.Sprintf("the profile was recorded for image %q with digest %q, but the container now runs %q, so it may have been learned from another image; it was not compared", profileImage, recorded, liveImage)
	}
	switch {
	case profileImage == "":
		return "the profile does not record the image it was learned from, so it may describe an earlier version of the workload; it was not compared"
	case normalizedImage(profileImage) != normalizedImage(liveImage):
		return fmt.Sprintf("the profile was recorded for image %q, but the container now runs %q (a rollout may be in progress, or the new image has not been profiled yet), so it was not compared", profileImage, liveImage)
	case imageTagMayBeRewritten(profileImage):
		return fmt.Sprintf("the profile's image %q may have been learned from another image: node-agent versions before kubescape/node-agent#1286 record \"index.docker.io\" anywhere in an image name as \"docker.io\", so two images can be recorded the same way; it was not compared (an image pinned by digest is compared by its digest)", profileImage)
	}
	if recorded == "" || runningImageIDs == nil {
		return ""
	}
	for _, id := range runningImageIDs() {
		if running := imageDigest(id); running != "" && running != recorded {
			return fmt.Sprintf("the profile was recorded for image %q with digest %q, but a running pod has %q with digest %q (the tag was pushed again), so it was not compared", profileImage, recorded, liveImage, running)
		}
	}
	return ""
}

var digestSuffix = regexp.MustCompile(`(?:^|[@/])(sha256:[0-9a-f]{64})$`)

// imageDigest returns the digest an image reference or a container runtime's
// imageID ends with ("nginx@sha256:...", "docker-pullable://nginx@sha256:...",
// "sha256:..."), or "" when it has none.
func imageDigest(image string) string {
	if m := digestSuffix.FindStringSubmatch(image); m != nil {
		return m[1]
	}
	return ""
}

// imageTagMayBeRewritten says whether a profile's imageTag can name another
// image than the one it was learned from. node-agent recorded an image as its
// full name with the first "index.docker.io" written as "docker.io", wherever
// it was (normalizeImageName before kubescape/node-agent#1286, which renames
// only the registry; profiles recorded earlier keep their tags). A Docker Hub
// image's full name starts with "index.docker.io/", so it is recorded as
// "docker.io/..." with the rest as written, and no other image is recorded
// that way. Any other tag with "docker.io" in it, "index.docker.io/..."
// included (recorded from "index.index.docker.io/..."), may come from an
// image that had "index.docker.io" there.
func imageTagMayBeRewritten(tag string) bool {
	return !strings.HasPrefix(tag, "docker.io/") && strings.Contains(tag, "docker.io")
}

// normalizedImage writes an image reference the way node-agent records it in
// a profile's imageTag: with its registry and tag, docker.io for Docker Hub.
// Only the registry is renamed, so a repository or tag that contains
// "index.docker.io" stays as it is and names another image.
func normalizedImage(image string) string {
	ref, err := name.ParseReference(image)
	if err != nil {
		return image
	}
	registry := ref.Context().RegistryStr()
	if registry == name.DefaultRegistry {
		registry = "docker.io"
	}
	separator := ":"
	if _, ok := ref.(name.Digest); ok {
		separator = "@"
	}
	return registry + "/" + ref.Context().RepositoryStr() + separator + ref.Identifier()
}
