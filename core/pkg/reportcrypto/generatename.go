package reportcrypto

import "github.com/kubescape/k8s-interface/workloadinterface"

// RewriteGenerateNames applies rewrite to non-empty metadata.generateName
// strings at root and nested Kubernetes ObjectMeta locations (such as
// PodTemplate.template.metadata, workload spec.template.metadata, CronJob
// spec.jobTemplate.metadata and spec.jobTemplate.spec.template.metadata,
// StatefulSet spec.volumeClaimTemplates[*].metadata, and List items[*])
// without touching arbitrary payload maps (such as ConfigMap/Secret data or
// container env values).
func RewriteGenerateNames(resource workloadinterface.IMetadata, rewrite func(string) (string, error)) error {
	if resource == nil || rewrite == nil {
		return nil
	}
	obj := resource.GetObject()
	if obj == nil {
		return nil
	}
	changed, err := rewriteObjectGenerateNames(obj, rewrite)
	if err != nil {
		return err
	}
	if changed {
		resource.SetObject(obj)
	}
	return nil
}

func rewriteObjectGenerateNames(obj map[string]any, rewrite func(string) (string, error)) (bool, error) {
	if obj == nil {
		return false, nil
	}
	changed := false
	applyMeta := func(holder map[string]any) error {
		metadata, ok := holder["metadata"].(map[string]any)
		if !ok {
			return nil
		}
		generateName, ok := metadata["generateName"].(string)
		if !ok || generateName == "" {
			return nil
		}
		updated, err := rewrite(generateName)
		if err != nil {
			return err
		}
		if updated != generateName {
			metadata["generateName"] = updated
			changed = true
		}
		return nil
	}

	if err := applyMeta(obj); err != nil {
		return false, err
	}
	if tmpl, ok := obj["template"].(map[string]any); ok {
		if err := applyMeta(tmpl); err != nil {
			return false, err
		}
	}
	if spec, ok := obj["spec"].(map[string]any); ok {
		if tmpl, ok := spec["template"].(map[string]any); ok {
			if err := applyMeta(tmpl); err != nil {
				return false, err
			}
		}
		if jobTmpl, ok := spec["jobTemplate"].(map[string]any); ok {
			if err := applyMeta(jobTmpl); err != nil {
				return false, err
			}
			if jobSpec, ok := jobTmpl["spec"].(map[string]any); ok {
				if podTmpl, ok := jobSpec["template"].(map[string]any); ok {
					if err := applyMeta(podTmpl); err != nil {
						return false, err
					}
				}
			}
		}
		switch vcts := spec["volumeClaimTemplates"].(type) {
		case []any:
			for _, item := range vcts {
				if m, ok := item.(map[string]any); ok {
					if err := applyMeta(m); err != nil {
						return false, err
					}
				}
			}
		case []map[string]any:
			for _, m := range vcts {
				if err := applyMeta(m); err != nil {
					return false, err
				}
			}
		}
	}
	switch items := obj["items"].(type) {
	case []any:
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				itemChanged, err := rewriteObjectGenerateNames(m, rewrite)
				if err != nil {
					return false, err
				}
				changed = changed || itemChanged
			}
		}
	case []map[string]any:
		for _, m := range items {
			itemChanged, err := rewriteObjectGenerateNames(m, rewrite)
			if err != nil {
				return false, err
			}
			changed = changed || itemChanged
		}
	}
	return changed, nil
}
