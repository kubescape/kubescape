package reportcrypto

import (
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

// The prefixes of the resource names and namespaces that RewriteTemplateNames
// passes to its rewrite function. They are the ones used for the metadata of the
// resource itself, so the same name gets the same pseudonym in both places.
const (
	resourceNamePrefix = "res"
	namespacePrefix    = "ns"
)

// RewriteTemplateNames applies rewrite to the name, generateName and namespace in
// the metadata of the templates of a Kubernetes object, and stores what it
// returns. The templates are:
//   - spec.template of a Deployment, StatefulSet, DaemonSet, ReplicaSet,
//     ReplicationController or Job;
//   - spec.jobTemplate of a CronJob and the pod template in it;
//   - template of a PodTemplate;
//   - spec.template of any other kind, such as an Argo Rollout, if it is a pod
//     template: one whose spec has a list of containers.
//
// A field named template anywhere else can hold any data of a custom resource. It
// is left alone, since decryption can't tell a value of the user that starts like
// an encrypted one from a damaged one. The volumeClaimTemplates of a StatefulSet
// are left alone as well: their names are volume names, which the volumeMounts of
// the containers refer to and which stay readable in every pod spec.
//
// Pseudonymization, encryption and decryption all go through this function, so
// the fields they change cannot differ between them.
func RewriteTemplateNames(resource workloadinterface.IMetadata, rewrite func(prefix, value string) (string, error)) error {
	if resource == nil {
		return nil
	}
	object := resource.GetObject()
	if object == nil {
		return nil
	}
	for _, template := range objectTemplates(object) {
		if err := rewriteTemplateMetadata(template, rewrite); err != nil {
			return err
		}
	}
	resource.SetObject(object)
	return nil
}

// objectTemplates returns the templates of object, see RewriteTemplateNames.
func objectTemplates(object map[string]any) []map[string]any {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	group, _, found := strings.Cut(apiVersion, "/")
	if !found {
		group = ""
	}
	spec, _ := object["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)

	switch group + "/" + kind {
	case "/PodTemplate":
		template, _ = object["template"].(map[string]any)
	case "batch/CronJob":
		jobTemplate, _ := spec["jobTemplate"].(map[string]any)
		jobSpec, _ := jobTemplate["spec"].(map[string]any)
		template, _ = jobSpec["template"].(map[string]any)
		return []map[string]any{jobTemplate, template}
	case "apps/Deployment", "apps/StatefulSet", "apps/DaemonSet", "apps/ReplicaSet",
		"extensions/Deployment", "extensions/DaemonSet", "extensions/ReplicaSet",
		"/ReplicationController", "batch/Job":
	default:
		podSpec, _ := template["spec"].(map[string]any)
		if _, ok := podSpec["containers"].([]any); !ok {
			return nil
		}
	}
	return []map[string]any{template}
}

func rewriteTemplateMetadata(template map[string]any, rewrite func(prefix, value string) (string, error)) error {
	metadata, ok := template["metadata"].(map[string]any)
	if !ok {
		return nil
	}
	for _, field := range []struct{ key, prefix string }{
		{"name", resourceNamePrefix},
		{"generateName", resourceNamePrefix},
		{"namespace", namespacePrefix},
	} {
		value, ok := metadata[field.key].(string)
		if !ok || value == "" {
			continue
		}
		rewritten, err := rewrite(field.prefix, value)
		if err != nil {
			return err
		}
		metadata[field.key] = rewritten
	}
	return nil
}
