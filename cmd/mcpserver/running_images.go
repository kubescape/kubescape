package mcpserver

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// podLister lists the pods a label selector matches in one namespace.
type podLister func(selector string) ([]corev1.Pod, error)

func typedPodLister(ctx context.Context, client kubernetes.Interface, namespace string) podLister {
	return func(selector string) ([]corev1.Pod, error) {
		list, err := client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
		if err != nil {
			return nil, err
		}
		return list.Items, nil
	}
}

func dynamicPodLister(ctx context.Context, client dynamic.Interface, namespace string) podLister {
	return func(selector string) ([]corev1.Pod, error) {
		list, err := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
		if err != nil {
			return nil, err
		}
		pods := make([]corev1.Pod, len(list.Items))
		for i := range list.Items {
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &pods[i]); err != nil {
				return nil, err
			}
		}
		return pods, nil
	}
}

// runningImageIDs returns the imageIDs the workload's running pods report for
// a container (the only regular one when container is ""). Pods whose spec has
// another image than liveImage are left out: they belong to an earlier pod
// template. So are pods of other workloads that the selector matches too.
func runningImageIDs(obj map[string]any, kind, container, liveImage string, list podLister) ([]string, error) {
	var pods []corev1.Pod
	if strings.EqualFold(kind, "Pod") {
		var pod corev1.Pod
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj, &pod); err != nil {
			return nil, err
		}
		pods = []corev1.Pod{pod}
	} else {
		selector, err := podSelector(obj, kind)
		if err != nil || selector == "" {
			return nil, err
		}
		if pods, err = list(selector); err != nil {
			return nil, err
		}
	}

	var ids []string
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase != corev1.PodRunning || !ownsPod(obj, kind, pod) {
			continue
		}
		target := container
		if target == "" && len(pod.Spec.Containers) == 1 {
			target = pod.Spec.Containers[0].Name
		}
		if !podRunsImage(pod, target, liveImage) {
			continue
		}
		for _, statuses := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses} {
			for _, status := range statuses {
				if status.Name == target && status.ImageID != "" {
					ids = append(ids, status.ImageID)
				}
			}
		}
	}
	return ids, nil
}

// ownsPod says whether the workload controls the pod. The pods of a
// Deployment are controlled by its ReplicaSets, which are not read, so the
// pods of any ReplicaSet the selector matches count. Two Deployments should
// not have overlapping selectors, and if they do, an extra digest can only
// lead to fewer suggestions.
func ownsPod(obj map[string]any, kind string, pod *corev1.Pod) bool {
	owner := metav1.GetControllerOf(pod)
	switch strings.ToLower(kind) {
	case "pod":
		return true
	case "cronjob": // podSelector already picks the pods of its own Jobs
		return owner != nil && owner.Kind == "Job"
	case "deployment":
		return owner != nil && owner.Kind == "ReplicaSet"
	default:
		workload := unstructured.Unstructured{Object: obj}
		return owner != nil && owner.UID == workload.GetUID()
	}
}

func podRunsImage(pod *corev1.Pod, container, image string) bool {
	for _, containers := range [][]corev1.Container{pod.Spec.Containers, pod.Spec.InitContainers} {
		for _, c := range containers {
			if c.Name == container {
				return c.Image == image
			}
		}
	}
	return false
}

// podSelector returns the label selector of a workload's pods, or "" when it
// has none. A CronJob has no selector: its pods carry the names of its active
// Jobs.
func podSelector(obj map[string]any, kind string) (string, error) {
	if strings.EqualFold(kind, "CronJob") {
		active, _, _ := unstructured.NestedSlice(obj, "status", "active")
		var jobs []string
		for _, item := range active {
			if ref, ok := item.(map[string]any); ok {
				if job, _ := ref["name"].(string); job != "" {
					jobs = append(jobs, job)
				}
			}
		}
		if len(jobs) == 0 {
			return "", nil
		}
		return fmt.Sprintf("job-name in (%s)", strings.Join(jobs, ",")), nil
	}
	raw, found, err := unstructured.NestedMap(obj, "spec", "selector")
	if err != nil || !found {
		return "", err
	}
	var selector metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &selector); err != nil {
		return "", err
	}
	// An empty selector would match every pod in the namespace.
	if len(selector.MatchLabels) == 0 && len(selector.MatchExpressions) == 0 {
		return "", nil
	}
	parsed, err := metav1.LabelSelectorAsSelector(&selector)
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}
