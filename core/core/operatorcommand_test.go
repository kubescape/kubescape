package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

// newFakeOperatorCommandClient returns a fake dynamic client that knows the
// OperatorCommand list kind and, like the API server, turns generateName into
// a unique name on create (the fake object tracker does not do that itself).
func newFakeOperatorCommandClient(t *testing.T) *dynamicfake.FakeDynamicClient {
	t.Helper()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{operatorCommandGVR: "OperatorCommandList"})
	var counter int64
	dyn.PrependReactor("create", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		obj := action.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured)
		if obj.GetName() == "" && obj.GetGenerateName() != "" {
			obj.SetName(fmt.Sprintf("%s%d", obj.GetGenerateName(), atomic.AddInt64(&counter, 1)))
		}
		return false, nil, nil
	})
	return dyn
}

func setOperatorCommandStatus(t *testing.T, dyn *dynamicfake.FakeDynamicClient, ns, name string, status map[string]interface{}) {
	t.Helper()
	obj, err := dyn.Resource(operatorCommandGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NoError(t, unstructured.SetNestedField(obj.Object, status, "status"))
	_, err = dyn.Resource(operatorCommandGVR).Namespace(ns).Update(context.Background(), obj, metav1.UpdateOptions{})
	require.NoError(t, err)
}

func TestCreateOperatorCommands_ShapeMatchesScheduler(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	cmds := apis.Commands{Commands: []apis.Command{
		{CommandName: apis.TypeRunKubescape, JobTracking: apis.JobTracking{JobID: "job-123"}},
		{CommandName: apis.TypeScanImages},
	}}

	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape", cmds)
	require.NoError(t, err)
	require.Len(t, names, 2)
	assert.NotEqual(t, names[0], names[1])

	for i, name := range names {
		obj, err := dyn.Resource(operatorCommandGVR).Namespace("kubescape").Get(context.Background(), name, metav1.GetOptions{})
		require.NoError(t, err)

		assert.Equal(t, "kubescape.io/v1alpha1", obj.GetAPIVersion())
		assert.Equal(t, "OperatorCommand", obj.GetKind())
		assert.Equal(t, "kubescape", obj.GetNamespace())
		assert.Equal(t, "kubescape-cli-", obj.GetGenerateName())
		assert.Equal(t, map[string]string{"kubescape.io/app-name": "operator"}, obj.GetLabels())

		commandType, _, _ := unstructured.NestedString(obj.Object, "spec", "commandType")
		assert.Equal(t, "OperatorAPI", commandType)

		guid, _, _ := unstructured.NestedString(obj.Object, "spec", "guid")
		if i == 0 {
			assert.Equal(t, "job-123", guid, "jobTracking.jobID must become spec.guid")
		} else {
			assert.NotEmpty(t, guid, "a missing jobID must be replaced by a generated UUID")
			assert.Len(t, guid, 36)
		}

		body, _, _ := unstructured.NestedString(obj.Object, "spec", "body")
		raw, err := base64.StdEncoding.DecodeString(body)
		require.NoError(t, err, "spec.body must be base64")
		wantJSON, err := json.Marshal(cmds.Commands[i])
		require.NoError(t, err)
		assert.JSONEq(t, string(wantJSON), string(raw))
	}
}

func TestWaitForOperatorCommands_CompletesOnStatus(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}, {CommandName: apis.TypeScanImages}}})
	require.NoError(t, err)
	for _, n := range names {
		setOperatorCommandStatus(t, dyn, "kubescape", n, map[string]interface{}{"started": true, "completed": true})
	}

	require.NoError(t, WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second))
}

func TestWaitForOperatorCommandsWithPayloads_DecodesPayload(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)

	expectedJSON := `{"action":"patch","target":{"kind":"Deployment","name":"api"},"dryRun":true}`
	b64Payload := base64.StdEncoding.EncodeToString([]byte(expectedJSON))
	setOperatorCommandStatus(t, dyn, "kubescape", names[0], map[string]interface{}{
		"started":   true,
		"completed": true,
		"payload":   b64Payload,
	})

	payloads, err := WaitForOperatorCommandsWithPayloads(context.Background(), dyn, "kubescape", names, 5*time.Second)
	require.NoError(t, err)
	require.Len(t, payloads, 1)
	assert.Equal(t, expectedJSON, payloads[names[0]])
}

func TestWaitForOperatorCommands_ReportsError(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)
	setOperatorCommandStatus(t, dyn, "kubescape", names[0], map[string]interface{}{
		"started": true,
		"error":   map[string]interface{}{"reason": "Failed", "message": "scan blew up"},
	})

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second)
	require.Error(t, err)
	assert.Equal(t, fmt.Sprintf("operator command %s (%s) failed: scan blew up", apis.TypeRunKubescape, names[0]), err.Error())
}

func TestWaitForOperatorCommands_Timeout(t *testing.T) {
	synctest.Test(t, testWaitForOperatorCommandsTimeout)
}

func testWaitForOperatorCommandsTimeout(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 100*time.Millisecond)
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "timed out after 100ms waiting for operator commands"), err.Error())
	assert.Contains(t, err.Error(), names[0])
	assert.Contains(t, err.Error(), "the operator may be down or too old to execute OperatorAPI commands; check the operator pod in namespace kubescape")
}

func TestWaitForOperatorCommands_TimeoutAfterStarted(t *testing.T) {
	synctest.Test(t, testWaitForOperatorCommandsTimeoutAfterStarted)
}

func testWaitForOperatorCommandsTimeoutAfterStarted(t *testing.T) {
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)
	setOperatorCommandStatus(t, dyn, "kubescape", names[0], map[string]interface{}{"started": true})

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 100*time.Millisecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "still pending: "+names[0])
	assert.Contains(t, err.Error(), "started: "+names[0])
	assert.NotContains(t, err.Error(), "operator may be down")
}

func shortPollInterval(t *testing.T) {
	t.Helper()
	prev := operatorCommandPollInterval
	operatorCommandPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { operatorCommandPollInterval = prev })
}

func TestWaitForOperatorCommands_PendingThenCompleted(t *testing.T) {
	synctest.Test(t, testWaitForOperatorCommandsPendingThenCompleted)
}

func testWaitForOperatorCommandsPendingThenCompleted(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)

	go func() {
		time.Sleep(60 * time.Millisecond)
		obj, err := dyn.Resource(operatorCommandGVR).Namespace("kubescape").Get(context.Background(), names[0], metav1.GetOptions{})
		if err != nil {
			return
		}
		_ = unstructured.SetNestedField(obj.Object, map[string]interface{}{"started": true, "completed": true}, "status")
		_, _ = dyn.Resource(operatorCommandGVR).Namespace("kubescape").Update(context.Background(), obj, metav1.UpdateOptions{})
	}()

	require.NoError(t, WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second))
}

func TestWaitForOperatorCommands_NotFoundMidWait(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)
	require.NoError(t, dyn.Resource(operatorCommandGVR).Namespace("kubescape").Delete(context.Background(), names[0], metav1.DeleteOptions{}))

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second)
	require.Error(t, err)
	assert.Contains(t, err.Error(), names[0])
}

func TestWaitForOperatorCommands_CancelMidWait(t *testing.T) {
	synctest.Test(t, testWaitForOperatorCommandsCancelMidWait)
}

func testWaitForOperatorCommandsCancelMidWait(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	err = WaitForOperatorCommands(ctx, dyn, "kubescape", names, 5*time.Second)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWaitForOperatorCommands_RetriesTransientGetErrors(t *testing.T) {
	synctest.Test(t, testWaitForOperatorCommandsRetriesTransientGetErrors)
}

func testWaitForOperatorCommandsRetriesTransientGetErrors(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)
	setOperatorCommandStatus(t, dyn, "kubescape", names[0], map[string]interface{}{"started": true, "completed": true})

	// Fail the first two reads with transient errors, then let the real object through.
	var calls int32
	dyn.PrependReactor("get", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		switch atomic.AddInt32(&calls, 1) {
		case 1:
			return true, nil, apierrors.NewServerTimeout(operatorCommandGVR.GroupResource(), "get", 1)
		case 2:
			return true, nil, apierrors.NewTooManyRequests("slow down", 1)
		}
		return false, nil, nil
	})

	require.NoError(t, WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second))
	assert.GreaterOrEqual(t, atomic.LoadInt32(&calls), int32(3))
}

func TestWaitForOperatorCommands_FailsOnNonTransientGetError(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)

	dyn.PrependReactor("get", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(operatorCommandGVR.GroupResource(), names[0], fmt.Errorf("no access"))
	})

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 5*time.Second)
	require.Error(t, err)
	assert.True(t, apierrors.IsForbidden(err))
	assert.Contains(t, err.Error(), names[0])
}

// A read that keeps failing with a transient error until the timeout leaves the
// command's status unknown: the timeout says what the error was, and doesn't
// claim that the command never started.
func TestWaitForOperatorCommands_TimeoutReportsAPersistentTransientError(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}}})
	require.NoError(t, err)
	setOperatorCommandStatus(t, dyn, "kubescape", names[0], map[string]interface{}{"started": true})
	dyn.PrependReactor("get", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("etcdserver: leader changed")
	})

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 300*time.Millisecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "etcdserver: leader changed")
	assert.NotContains(t, err.Error(), "none of them started")
}

// A transient error reading one command doesn't hold up the others: a failure
// another command reports is still seen.
func TestWaitForOperatorCommands_TransientErrorDoesNotHideAnotherCommandsFailure(t *testing.T) {
	shortPollInterval(t)
	dyn := newFakeOperatorCommandClient(t)
	names, err := CreateOperatorCommands(context.Background(), dyn, "kubescape",
		apis.Commands{Commands: []apis.Command{{CommandName: apis.TypeRunKubescape}, {CommandName: apis.TypeScanImages}}})
	require.NoError(t, err)
	setOperatorCommandStatus(t, dyn, "kubescape", names[1], map[string]interface{}{
		"started": true, "completed": true, "error": map[string]interface{}{"message": "scan failed: boom"}})
	dyn.PrependReactor("get", "operatorcommands", func(action clienttesting.Action) (bool, runtime.Object, error) {
		if action.(clienttesting.GetAction).GetName() == names[0] {
			return true, nil, apierrors.NewTooManyRequests("slow down", 1)
		}
		return false, nil, nil
	})

	err = WaitForOperatorCommands(context.Background(), dyn, "kubescape", names, 500*time.Millisecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan failed: boom")
}
