package docs

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestServeOpenAPISpec(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, OpenAPIV2Prefix+OpenAPIswaggerJSONEndpoint, nil)

	ServeOpenAPISpec(response, request)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, string(specJSONBytes), response.Body.String())
}

func TestNewOpenAPIUIHandler(t *testing.T) {
	handler := NewOpenAPIUIHandler()

	tests := []struct {
		name     string
		path     string
		uiMarker string
	}{
		{name: "ReDoc", path: OpenAPIV2Prefix + OpenAPIDocsEndpoint, uiMarker: "<redoc"},
		{name: "RapiDoc", path: OpenAPIV2Prefix + OpenAPIRapiEndpoint, uiMarker: "<rapi-doc"},
		{name: "Swagger UI", path: OpenAPIV2Prefix + OpenAPISwaggerUIEndpoint, uiMarker: "swagger-ui"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)

			handler.ServeHTTP(response, request)

			require.Equal(t, http.StatusOK, response.Code)
			assert.Contains(t, response.Body.String(), test.uiMarker)
			assert.Contains(t, response.Body.String(), OpenAPIswaggerJSONEndpoint)
		})
	}
}

func TestServeOpenAPISpec_HeadersAndMethods(t *testing.T) {
	t.Run("GET sets YAML Content-Type", func(t *testing.T) {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, OpenAPIV2Prefix+OpenAPIswaggerJSONEndpoint, nil)

		ServeOpenAPISpec(response, request)

		require.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, "application/yaml; charset=utf-8", response.Header().Get("Content-Type"))
		assert.Equal(t, string(specJSONBytes), response.Body.String())
	})

	t.Run("HEAD sets YAML Content-Type without body", func(t *testing.T) {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodHead, OpenAPIV2Prefix+OpenAPIswaggerJSONEndpoint, nil)

		ServeOpenAPISpec(response, request)

		require.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, "application/yaml; charset=utf-8", response.Header().Get("Content-Type"))
		assert.Empty(t, response.Body.String())
	})

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run("rejects "+method+" with 405", func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(method, OpenAPIV2Prefix+OpenAPIswaggerJSONEndpoint, nil)

			ServeOpenAPISpec(response, request)

			require.Equal(t, http.StatusMethodNotAllowed, response.Code)
			assert.Equal(t, "GET, HEAD", response.Header().Get("Allow"))
			assert.Empty(t, response.Body.String())
		})
	}
}

func TestServeOpenAPISpec_MetricsEndpointContract(t *testing.T) {
	var spec struct {
		Paths map[string]struct {
			Get *struct {
				Parameters []struct {
					Name string `yaml:"name"`
					In   string `yaml:"in"`
					Type string `yaml:"type"`
				} `yaml:"parameters"`
				Produces  []string               `yaml:"produces"`
				Responses map[string]interface{} `yaml:"responses"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(specJSONBytes, &spec))

	metricsPath, ok := spec.Paths["/v1/metrics"]
	require.True(t, ok, "spec must define /v1/metrics")
	require.NotNil(t, metricsPath.Get, "/v1/metrics must define GET")

	paramTypes := make(map[string]string, len(metricsPath.Get.Parameters))
	for _, p := range metricsPath.Get.Parameters {
		if p.In == "query" {
			paramTypes[p.Name] = p.Type
		}
	}
	assert.Equal(t, "string", paramTypes["frameworks"])
	assert.Equal(t, "boolean", paramTypes["skipPersistence"])

	assert.Contains(t, metricsPath.Get.Produces, "text/plain; version=0.0.4; charset=utf-8")
	assert.Contains(t, metricsPath.Get.Responses, "200")
	assert.Contains(t, metricsPath.Get.Responses, "400")
	assert.Contains(t, metricsPath.Get.Responses, "429")
	assert.Contains(t, metricsPath.Get.Responses, "500")
}
