package reportcrypto

import "github.com/kubescape/k8s-interface/workloadinterface"

// LabelFunc rewrites value, the value of the label key.
type LabelFunc func(key, value string) (string, error)

// RewriteLabelValues applies rewrite to the label values of a Kubernetes object
// at the places where the built-in kinds write them, at any depth, and stores
// what it returns:
//   - the labels of every metadata map: the object's own and those of any pod
//     template, including the job template of a CronJob and the template of a
//     PodTemplate;
//   - every matchLabels map: workload selectors, pod affinity and anti-affinity
//     terms, topology spread constraints, NetworkPolicy selectors and any other
//     label selector;
//   - the values of every matchExpressions entry whose operator is In or NotIn,
//     node affinity terms included, with the entry's key as the label key
//     (Exists and DoesNotExist have no values);
//   - every nodeSelector map, which holds node labels;
//   - the values of every matchLabelExpressions entry, such as the allowed
//     topologies of a StorageClass, with the entry's key as the label key;
//   - spec.selector of a ReplicationController or a Service, which is a plain
//     label map.
//
// Label maps that only custom resources define, such as Istio's subsets[].labels
// or the plain spec.selector of an OpenShift DeploymentConfig, and selectors
// written as strings, such as status.selector, are not visited.
//
// Empty values and values that are not strings are left alone. Each value is
// visited once. An openAPIV3Schema, the schema of a CustomResourceDefinition,
// is not walked: it describes fields and holds no labels, so a property named
// matchLabels there is not a label map.
//
// Pseudonymization, encryption and decryption all go through this function, so
// the label values they change cannot differ between them. Like the annotation
// traversals, it walks the whole of resource.GetObject() and stores the result
// with SetObject.
func RewriteLabelValues(resource workloadinterface.IMetadata, rewrite LabelFunc) error {
	if resource == nil {
		return nil
	}
	object := resource.GetObject()
	if object == nil {
		return nil
	}
	if err := rewriteLabelNodes(object, rewrite); err != nil {
		return err
	}
	resource.SetObject(object)
	return nil
}

func rewriteLabelNodes(node any, rewrite LabelFunc) error {
	switch v := node.(type) {
	case map[string]any:
		if err := rewriteLabelFields(v, rewrite); err != nil {
			return err
		}
		for key, child := range v {
			if key == "openAPIV3Schema" {
				// A schema holds no labels; see RewriteLabelValues.
				continue
			}
			if err := rewriteLabelNodes(child, rewrite); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rewriteLabelNodes(item, rewrite); err != nil {
				return err
			}
		}
	}
	return nil
}

// rewriteLabelFields rewrites the label values of the fields of obj. A label
// map holds only strings, so walking into one finds nothing more to rewrite.
func rewriteLabelFields(obj map[string]any, rewrite LabelFunc) error {
	if metadata, ok := obj["metadata"].(map[string]any); ok {
		if err := rewriteLabelMap(metadata["labels"], rewrite); err != nil {
			return err
		}
	}
	if err := rewriteLabelMap(obj["matchLabels"], rewrite); err != nil {
		return err
	}
	if expressions, ok := obj["matchExpressions"].([]any); ok {
		if err := rewriteExpressionValues(expressions, rewrite); err != nil {
			return err
		}
	}
	if err := rewriteLabelMap(obj["nodeSelector"], rewrite); err != nil {
		return err
	}
	// The entries of matchLabelExpressions have no operator: their values are
	// the values the label may have.
	if expressions, ok := obj["matchLabelExpressions"].([]any); ok {
		for _, raw := range expressions {
			if expression, ok := raw.(map[string]any); ok {
				if err := rewriteRequirementValues(expression, rewrite); err != nil {
					return err
				}
			}
		}
	}
	switch obj["kind"] {
	case "ReplicationController", "Service":
		if spec, ok := obj["spec"].(map[string]any); ok {
			return rewriteLabelMap(spec["selector"], rewrite)
		}
	}
	return nil
}

func rewriteLabelMap(raw any, rewrite LabelFunc) error {
	labels, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	for key, rawValue := range labels {
		value, ok := rawValue.(string)
		if !ok || value == "" {
			continue
		}
		rewritten, err := rewrite(key, value)
		if err != nil {
			return err
		}
		labels[key] = rewritten
	}
	return nil
}

func rewriteExpressionValues(expressions []any, rewrite LabelFunc) error {
	for _, raw := range expressions {
		expression, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if operator := expression["operator"]; operator != "In" && operator != "NotIn" {
			continue
		}
		if err := rewriteRequirementValues(expression, rewrite); err != nil {
			return err
		}
	}
	return nil
}

// rewriteRequirementValues rewrites the values of a requirement on a label,
// with the requirement's key as the label key.
func rewriteRequirementValues(requirement map[string]any, rewrite LabelFunc) error {
	key, ok := requirement["key"].(string)
	if !ok {
		return nil
	}
	values, _ := requirement["values"].([]any)
	for i, rawValue := range values {
		value, ok := rawValue.(string)
		if !ok || value == "" {
			continue
		}
		rewritten, err := rewrite(key, value)
		if err != nil {
			return err
		}
		values[i] = rewritten
	}
	return nil
}
