package reportcrypto

import (
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/objectsenvelopes"
)

// The prefixes of the resource names and namespaces that RewriteTemplateNames
// passes to its rewrite function. They are the ones used for the metadata of the
// resource itself, so the same name gets the same pseudonym in both places.
const (
	resourceNamePrefix = "res"
	namespacePrefix    = "ns"
)

// RewriteTemplateNames applies rewrite to the name, generateName and namespace in
// the metadata of every template in a Kubernetes object, and stores what it
// returns. A template is an object under a field named template or ending in
// Template, at any depth:
//   - spec.template of a Deployment, StatefulSet, DaemonSet, ReplicaSet,
//     ReplicationController or Job, and of custom resources such as a Rollout;
//   - spec.jobTemplate of a CronJob and the pod template inside it;
//   - template of a PodTemplate.
//
// The volumeClaimTemplates of a StatefulSet, and the volumeClaimTemplate of a
// custom resource or an ephemeral volume, are left alone: their names are
// volume names, which the volumeMounts of the containers refer to and which stay
// readable in every pod spec. So is the openAPIV3Schema of a
// CustomResourceDefinition, which describes fields, and the related objects of an
// RBAC subject, which are rewritten one by one as resources of their own.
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
	if err := rewriteTemplateNodes(object, rewrite); err != nil {
		return err
	}
	resource.SetObject(object)
	return nil
}

func rewriteTemplateNodes(node any, rewrite func(prefix, value string) (string, error)) error {
	switch v := node.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "openAPIV3Schema" || key == objectsenvelopes.RelatedObjectsKey {
				continue
			}
			if pathparse.IsTemplateKey(key) {
				if err := rewriteTemplateMetadata(child, rewrite); err != nil {
					return err
				}
			}
			if err := rewriteTemplateNodes(child, rewrite); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rewriteTemplateNodes(item, rewrite); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteTemplateMetadata(raw any, rewrite func(prefix, value string) (string, error)) error {
	template, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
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
