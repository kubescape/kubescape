package imagescan

import (
	"context"
	"testing"

	containeranalysis "cloud.google.com/go/containeranalysis/apiv1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newSchemeTestGCPAdaptor(t *testing.T, probe *mockGCPClient, factoryCalled *bool) *GCPAdaptor {
	t.Helper()
	adaptor := NewGCPAdaptor()
	adaptor.projectID = "stale-project"
	adaptor.clientFactory = func(context.Context) (*containeranalysis.Client, error) {
		*factoryCalled = true
		return newFakeContainerAnalysisClient(t), nil
	}
	adaptor.apiFactory = func(*containeranalysis.Client) GCPAPI { return probe }
	t.Cleanup(func() {
		if adaptor.owningClient != nil {
			_ = adaptor.owningClient.Close()
		}
	})
	return adaptor
}

func TestGCPLoginAcceptsRegistryURLForms(t *testing.T) {
	for _, tt := range []struct {
		name      string
		registry  string
		projectID string
	}{
		// Plain forms accepted before URL forms were supported.
		{"artifact registry", "us-docker.pkg.dev/proj/repo", "proj"},
		{"artifact registry trailing slash", "us-docker.pkg.dev/proj/repo/", "proj"},
		{"project only", "us-docker.pkg.dev/proj", "proj"},
		{"gcr", "gcr.io/proj", "proj"},
		{"regional gcr", "eu.gcr.io/proj/image", "proj"},
		{"domain-scoped project", "gcr.io/example.com:proj/image", "example.com:proj"},
		{"surrounding spaces", "  us-docker.pkg.dev/proj/repo \n", "proj"},
		{"spaces around project", "us-docker.pkg.dev/ proj /repo", "proj"},
		{"image digest in path", "gcr.io/proj/image@sha256:abc", "proj"},
		{"host is not validated", "user@us-docker.pkg.dev/proj/repo", "proj"},
		// URL forms: the scheme never reaches the registry, so it is dropped.
		{"https", "https://us-docker.pkg.dev/proj/repo", "proj"},
		{"upper-case https", "HTTPS://us-docker.pkg.dev/proj/repo", "proj"},
		{"http", "http://us-docker.pkg.dev/proj/repo", "proj"},
		{"https trailing slash", "https://us-docker.pkg.dev/proj/repo/", "proj"},
		{"https gcr", "https://gcr.io/proj", "proj"},
		{"https spaces", " https://gcr.io/example.com:proj/image ", "example.com:proj"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			probe := &mockGCPClient{}
			factoryCalled := false
			adaptor := newSchemeTestGCPAdaptor(t, probe, &factoryCalled)

			require.NoError(t, adaptor.Login(context.Background(), tt.registry, RegistryCredentials{}))
			assert.Equal(t, tt.projectID, adaptor.projectID)
			require.NotNil(t, probe.lastReq)
			assert.Equal(t, "projects/"+tt.projectID, probe.lastReq.Parent)
		})
	}
}

func TestGCPLoginRejectsInvalidRegistryURLForms(t *testing.T) {
	for _, registry := range []string{
		"",
		"   ",
		"us-docker.pkg.dev",
		"https://",
		"https://us-docker.pkg.dev",
		"HTTPS://us-docker.pkg.dev/",
		"https:///proj/repo",
		"http://us-docker.pkg.dev//repo",
	} {
		t.Run(registry, func(t *testing.T) {
			factoryCalled := false
			adaptor := newSchemeTestGCPAdaptor(t, &mockGCPClient{}, &factoryCalled)

			err := adaptor.Login(context.Background(), registry, RegistryCredentials{})
			require.Error(t, err)
			assert.Equal(t, "invalid gcp registry format: expected location-docker.pkg.dev/project/repository, got "+registry, err.Error())
			assert.False(t, factoryCalled, "clientFactory must not be called for %q", registry)
			assert.Empty(t, adaptor.projectID, "stale projectID must be cleared on failed login")
		})
	}
}
