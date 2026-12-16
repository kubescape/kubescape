package getter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/armosec/armoapi-go/armotypes"
	v1 "github.com/kubescape/backend/pkg/client/v1"
	utils "github.com/kubescape/backend/pkg/utils"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

var (
	// globalKSCloudAPIConnector is a static global instance of the KS Cloud client,
	// to be initialized with SetKSCloudAPIConnector.
	globalKSCloudAPIConnector      *v1.KSCloudAPI
	globalKSCloudAPIConnectorMutex sync.Mutex

	_ IPolicyGetter         = &v1.KSCloudAPI{}
	_ IExceptionsGetter     = &KSCloudAPIAdapter{}
	_ IAttackTracksGetter   = &v1.KSCloudAPI{}
	_ IControlsInputsGetter = &KSCloudAPIAdapter{}
)

const maxHTTPPostErrorDrainBytes = 64 << 10

// KSCloudAPIAdapter adapts v1.KSCloudAPI to the context-aware getter interfaces.
type KSCloudAPIAdapter struct {
	*v1.KSCloudAPI
}

// GetKSCloudAPIAdapter returns an adapter wrapping the KS Cloud client registered for this package.
func GetKSCloudAPIAdapter() *KSCloudAPIAdapter {
	return &KSCloudAPIAdapter{
		KSCloudAPI: GetKSCloudAPIConnector(),
	}
}

func (a *KSCloudAPIAdapter) GetExceptions(ctx context.Context, clusterName string) ([]armotypes.PostureExceptionPolicy, error) {
	return a.GetExceptionsWithContext(ctx, clusterName)
}

// CacheSource identifies the backend and account whose data this adapter
// reads. It never includes the access key.
func (a *KSCloudAPIAdapter) CacheSource() string {
	if a == nil || a.KSCloudAPI == nil {
		return CacheSourceOf(nil)
	}
	return fmt.Sprintf("kscloud(%q,%q)", a.GetCloudAPIURL(), a.GetAccountID())
}

func (a *KSCloudAPIAdapter) GetControlsInputs(ctx context.Context, clusterName string) (map[string][]string, error) {
	return a.GetControlsInputsWithContext(ctx, clusterName)
}

// SetKSCloudAPIConnector registers a global instance of the KS Cloud client.
//
// Thread-safe.
func SetKSCloudAPIConnector(ksCloudAPI *v1.KSCloudAPI) {
	if ksCloudAPI != nil && ksCloudAPI.GetCloudAPIURL() != "" {
		logger.L().Debug("setting global KS Cloud API connector",
			helpers.String("accountID", ksCloudAPI.GetAccountID()),
			helpers.String("cloudAPIURL", ksCloudAPI.GetCloudAPIURL()),
			helpers.String("cloudReportURL", ksCloudAPI.GetCloudReportURL()))
	}
	globalKSCloudAPIConnectorMutex.Lock()
	globalKSCloudAPIConnector = ksCloudAPI
	globalKSCloudAPIConnectorMutex.Unlock()
}

// GetKSCloudAPIConnector returns a shallow clone of the KS Cloud client registered for this package.
//
// Thread-safe.
func GetKSCloudAPIConnector() *v1.KSCloudAPI {
	globalKSCloudAPIConnectorMutex.Lock()
	defer globalKSCloudAPIConnectorMutex.Unlock()

	if globalKSCloudAPIConnector == nil {
		globalKSCloudAPIConnector = v1.NewEmptyKSCloudAPI()
	}

	// we return a shallow clone that may be freely modified by the caller.
	client := *globalKSCloudAPIConnector
	if globalKSCloudAPIConnector.KsCloudOptions != nil {
		options := *globalKSCloudAPIConnector.KsCloudOptions
		client.KsCloudOptions = &options
	}

	return &client
}

// HTTPPost provides a low-level utility that sends a POST request to a given url
func HTTPPost(client *http.Client, fullURL string, body []byte, headers map[string]string) (io.ReadCloser, int64, error) {
	if client == nil {
		return nil, 0, fmt.Errorf("http client is nil")
	}

	req, err := http.NewRequest(http.MethodPost, fullURL, bytes.NewBuffer(body))
	if err != nil {
		return nil, 0, err
	}
	setHeaders(req, headers)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp == nil {
		return nil, 0, fmt.Errorf("http response is nil")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var bodyBytes []byte
		if resp.Body != nil {
			body := resp.Body

			// Read up to 1024 bytes (the max ErrAPI processes) so it can format the error message.
			var readErr error
			bodyBytes, readErr = io.ReadAll(io.LimitReader(body, 1024))
			if readErr != nil {
				logger.L().Warning("failed to fully read error response body", helpers.Error(readErr))
			}

			// Drain a bounded remainder of the response body so small error responses still reuse
			// the TCP connection while oversized or unbounded error streams cannot stall the client.
			if _, err := io.Copy(io.Discard, io.LimitReader(body, maxHTTPPostErrorDrainBytes)); err != nil {
				logger.L().Debug("failed to drain error response body", helpers.Error(err))
			}
			if err := resp.Body.Close(); err != nil {
				logger.L().Debug("failed to close error response body", helpers.Error(err))
			}
		}

		// Restore the body for utils.ErrAPI so it can format the error message
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		return nil, 0, utils.ErrAPI(resp)
	}

	return resp.Body, resp.ContentLength, nil

}
