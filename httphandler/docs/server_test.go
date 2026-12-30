package docs

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	assert.Contains(t, metricsPath.Get.Responses, "503")
}

func TestServeOpenAPISpec_ErrorSchemasMatchPayloads(t *testing.T) {
	type schemaProperty struct {
		Type string   `yaml:"type"`
		Enum []string `yaml:"enum"`
	}
	type schemaDef struct {
		Type       string                    `yaml:"type"`
		Required   []string                  `yaml:"required"`
		Properties map[string]schemaProperty `yaml:"properties"`
	}
	type operation struct {
		Responses map[string]struct {
			Headers map[string]schemaProperty `yaml:"headers"`
			Schema  struct {
				Ref string `yaml:"$ref"`
			} `yaml:"schema"`
		} `yaml:"responses"`
	}
	var spec struct {
		Definitions map[string]schemaDef `yaml:"definitions"`
		Paths       map[string]struct {
			Get    operation `yaml:"get"`
			Delete operation `yaml:"delete"`
		} `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(specJSONBytes, &spec))

	// Existing scan payload schema must remain unchanged.
	scanResp, ok := spec.Definitions["Response"]
	require.True(t, ok, "spec must define Response")
	assert.Equal(t, "object", scanResp.Properties["response"].Type)

	deleteError := spec.Paths["/v1/results"].Delete.Responses["500"]
	require.Equal(t, "#/definitions/ErrorResponse", deleteError.Schema.Ref)
	assert.Equal(t, "string", spec.Definitions["ErrorResponse"].Properties["response"].Type)

	representativePayloads := map[string]string{
		"400": `{"id":"","response":"failed to parse query params, reason: schema: invalid path \"bad\"","type":"error"}`,
		"429": `{"id":"","response":"metrics scan already in progress","type":"error"}`,
		"500": `{"id":"d13791eb-19b1-4222-867b-9a7c1799cfac","response":"metrics scan returned empty response","type":"error"}`,
		"503": `{"id":"","response":"server is shutting down","type":"error"}`,
	}

	metricsResponses := spec.Paths["/v1/metrics"].Get.Responses
	for _, status := range []string{"429", "503"} {
		assert.Equal(t, "integer", metricsResponses[status].Headers["Retry-After"].Type, "status %s must document Retry-After", status)
	}
	for status, payload := range representativePayloads {
		t.Run("status_"+status, func(t *testing.T) {
			respSpec, ok := metricsResponses[status]
			require.True(t, ok, "missing response for status %s", status)
			ref := respSpec.Schema.Ref
			require.True(t, strings.HasPrefix(ref, "#/definitions/"), "unexpected $ref %q", ref)

			defName := strings.TrimPrefix(ref, "#/definitions/")
			def, ok := spec.Definitions[defName]
			require.True(t, ok, "missing definition %q", defName)
			assert.Equal(t, "object", def.Type)

			var body map[string]any
			require.NoError(t, json.Unmarshal([]byte(payload), &body))

			for _, reqField := range def.Required {
				assert.Contains(t, body, reqField)
			}
			for field, val := range body {
				prop, ok := def.Properties[field]
				require.True(t, ok, "unexpected field %q not in schema %q", field, defName)
				switch prop.Type {
				case "string":
					strVal, isStr := val.(string)
					assert.True(t, isStr, "field %q must be string, got %T", field, val)
					if len(prop.Enum) > 0 {
						assert.Contains(t, prop.Enum, strVal)
					}
				default:
					t.Fatalf("unexpected property type %q for field %q", prop.Type, field)
				}
			}
		})
	}
}
