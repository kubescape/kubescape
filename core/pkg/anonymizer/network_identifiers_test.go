package anonymizer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every value containing "corp" or starting with "10." identifies the
// environment and must not survive anonymization.
var networkIdentifierObjects = map[string]string{
	"pod": `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"n"},"spec":{
		"nodeName":"worker.corp","hostname":"db.corp","subdomain":"sub.corp",
		"hostAliases":[{"ip":"10.0.0.1","hostnames":["alias.corp","localhost"]}],
		"dnsConfig":{"nameservers":["10.0.0.2"],"searches":["search.corp"]},
		"containers":[{"name":"c","image":"nginx"}]}}`,
	"cronjob": `{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"cj"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{
		"nodeName":"batch.corp","containers":[{"name":"c","image":"nginx"}]}}}}}}`,
	"service": `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{
		"clusterIP":"10.1.0.1","clusterIPs":["10.1.0.1"],"externalIPs":["10.1.0.2"],"loadBalancerIP":"10.1.0.3",
		"loadBalancerSourceRanges":["10.2.0.0/16","0.0.0.0/0"],"externalName":"external.corp"}}`,
	"headless": `{"apiVersion":"v1","kind":"Service","metadata":{"name":"h"},"spec":{"clusterIP":"None","clusterIPs":["None"]}}`,
	"ingress": `{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"i"},"spec":{
		"rules":[{"host":"app.corp"},{"host":"*"}],"tls":[{"hosts":["tls.corp"]}]}}`,
	"networkpolicy": `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"np"},"spec":{
		"ingress":[{"from":[{"ipBlock":{"cidr":"10.3.0.0/16","except":["10.3.1.0/24"]}}]}],
		"egress":[{"to":[{"ipBlock":{"cidr":"::/0"}}]}]}}`,
}

func decodeNetworkObject(t *testing.T, raw string) map[string]any {
	t.Helper()
	var object map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &object))
	return object
}

func encodeNetworkObject(t *testing.T, object map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(object)
	require.NoError(t, err)
	return string(raw)
}

func TestHideRemovesNetworkIdentifiers(t *testing.T) {
	for name, raw := range networkIdentifierObjects {
		t.Run(name, func(t *testing.T) {
			resource := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

			require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(resource, NewMappingTransformer().Transform))

			got := encodeNetworkObject(t, resource.GetObject())
			assert.NotContains(t, got, ".corp")
			assert.NotRegexp(t, `"10\.\d`, got)
		})
	}
}

func TestHideKeepsValuesThatIdentifyNothing(t *testing.T) {
	for name, kept := range map[string]string{
		"pod": `"localhost"`, "service": `"0.0.0.0/0"`, "headless": `"clusterIP":"None"`,
		"ingress": `"host":"*"`, "networkpolicy": `"cidr":"::/0"`,
	} {
		t.Run(name, func(t *testing.T) {
			resource := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, networkIdentifierObjects[name]))

			require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(resource, NewMappingTransformer().Transform))

			assert.Contains(t, encodeNetworkObject(t, resource.GetObject()), kept)
		})
	}
}

func TestEncryptedNetworkIdentifiersAreRestored(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	key, err := reportcrypto.NewReportKey(dek)
	require.NoError(t, err)

	for name, raw := range networkIdentifierObjects {
		t.Run(name, func(t *testing.T) {
			resource := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

			require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(resource, NewEncryptionTransformer(key).Transform))
			assert.NotContains(t, encodeNetworkObject(t, resource.GetObject()), ".corp")
			require.NoError(t, reportcrypto.DecryptNetworkIdentifiers(resource, key))

			assert.JSONEq(t, raw, encodeNetworkObject(t, resource.GetObject()))
		})
	}
}

func TestRelatedObjectNetworkIdentifiersAreHidden(t *testing.T) {
	vector := objectsenvelopes.NewObject(map[string]any{
		"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "u",
		"relatedObjects": []any{decodeNetworkObject(t, networkIdentifierObjects["service"])},
	})
	require.NotNil(t, vector)

	require.NoError(t, transformRegoRelatedObjects(vector, NewMappingTransformer()))

	got := encodeNetworkObject(t, vector.GetObject())
	assert.NotContains(t, got, ".corp")
	assert.NotRegexp(t, `"10\.\d`, got)
}

// A related Pod must carry the same pseudonym as the same Pod in the catalog, so
// the traversal of a response vector may rewrite it only once.
func TestRelatedObjectGetsTheCatalogPseudonym(t *testing.T) {
	transformer := NewMappingTransformer()
	vector := objectsenvelopes.NewObject(map[string]any{
		"apiGroup": "", "kind": "User", "name": "u",
		"relatedObjects": []any{decodeNetworkObject(t, networkIdentifierObjects["pod"])},
	})
	require.NotNil(t, vector)
	pod := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, networkIdentifierObjects["pod"]))

	for _, resource := range []workloadinterface.IMetadata{pod, vector} {
		require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(resource, transformer.Transform))
		require.NoError(t, transformRegoRelatedObjects(resource, transformer))
	}

	related := vector.GetObject()["relatedObjects"].([]any)[0].(map[string]any)
	assert.Equal(t, pod.GetObject()["spec"], related["spec"])
}

func TestHideKeepsOtherSpellingsOfUnrestrictedAddresses(t *testing.T) {
	const raw = `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{
		"externalIPs":["0:0:0:0:0:0:0:0","0:0:0:0:0:0:0:1"],"loadBalancerSourceRanges":["0:0:0:0:0:0:0:0/0"]}}`
	resource := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

	require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(resource, NewMappingTransformer().Transform))

	assert.JSONEq(t, raw, encodeNetworkObject(t, resource.GetObject()))
}

// A Pod's nodeName must resolve to the same pseudonym as its Node's name, both
// in the catalog and in the related objects of a response vector.
func TestNodeNameMatchesTheNodePseudonym(t *testing.T) {
	transformer := NewMappingTransformer()
	node := workloadinterface.NewWorkloadObj(decodeNetworkObject(t,
		`{"apiVersion":"v1","kind":"Node","metadata":{"name":"worker.corp"}}`))
	require.NoError(t, transformResourceMetadata(node, transformer))

	pod := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, networkIdentifierObjects["pod"]))
	require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(pod, transformer.Transform))
	assert.Equal(t, node.GetName(), pod.GetObject()["spec"].(map[string]any)["nodeName"])

	vector := objectsenvelopes.NewObject(map[string]any{
		"apiGroup": "", "kind": "User", "name": "u",
		"relatedObjects": []any{decodeNetworkObject(t, networkIdentifierObjects["pod"])},
	})
	require.NotNil(t, vector)
	require.NoError(t, transformRegoRelatedObjects(vector, transformer))
	related := vector.GetObject()["relatedObjects"].([]any)[0].(map[string]any)
	assert.Equal(t, node.GetName(), related["spec"].(map[string]any)["nodeName"])
}

// The values other fields leave alone name a Node like any other when they are
// a nodeName, because the Node's own name is rewritten whatever it is.
func TestNodeNamedLikeAnExemptValueIsStillRewritten(t *testing.T) {
	const raw = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{
		"nodeName":"localhost","containers":[{"name":"c","image":"nginx"}]}}`

	t.Run("hide", func(t *testing.T) {
		transformer := NewMappingTransformer()
		node := workloadinterface.NewWorkloadObj(decodeNetworkObject(t,
			`{"apiVersion":"v1","kind":"Node","metadata":{"name":"localhost"}}`))
		require.NoError(t, transformResourceMetadata(node, transformer))
		pod := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

		require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(pod, transformer.Transform))

		assert.NotEqual(t, "localhost", node.GetName())
		assert.Equal(t, node.GetName(), pod.GetObject()["spec"].(map[string]any)["nodeName"])
	})

	t.Run("encrypt and decrypt", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		key, err := reportcrypto.NewReportKey(dek)
		require.NoError(t, err)
		pod := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

		require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(pod, NewEncryptionTransformer(key).Transform))
		assert.NotContains(t, encodeNetworkObject(t, pod.GetObject()), "localhost")
		require.NoError(t, reportcrypto.DecryptNetworkIdentifiers(pod, key))

		assert.JSONEq(t, raw, encodeNetworkObject(t, pod.GetObject()))
	})
}

// A reference to another object must not keep the name that object's own
// metadata.name hides, and must still match it.
func TestNameReferencesMatchTheReferencedPseudonym(t *testing.T) {
	const raw = `{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"i",
		"ownerReferences":[{"apiVersion":"v1","kind":"Service","name":"billing","uid":"u"}]},"spec":{
		"defaultBackend":{"service":{"name":"billing","port":{"number":80}}},
		"rules":[{"http":{"paths":[{"backend":{"service":{"name":"billing","port":{"number":80}}}}]}}],
		"tls":[{"secretName":"billing"}]}}`

	t.Run("hide", func(t *testing.T) {
		transformer := NewMappingTransformer()
		target := workloadinterface.NewWorkloadObj(decodeNetworkObject(t,
			`{"apiVersion":"v1","kind":"Service","metadata":{"name":"billing"}}`))
		require.NoError(t, transformResourceMetadata(target, transformer))
		ingress := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

		require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(ingress, transformer.Transform))

		got := encodeNetworkObject(t, ingress.GetObject())
		assert.NotContains(t, got, "billing")
		assert.Equal(t, 4, strings.Count(got, `"`+target.GetName()+`"`))
	})

	t.Run("encrypt and decrypt", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		key, err := reportcrypto.NewReportKey(dek)
		require.NoError(t, err)
		ingress := workloadinterface.NewWorkloadObj(decodeNetworkObject(t, raw))

		require.NoError(t, reportcrypto.RewriteNetworkIdentifiers(ingress, NewEncryptionTransformer(key).Transform))
		assert.NotContains(t, encodeNetworkObject(t, ingress.GetObject()), "billing")
		require.NoError(t, reportcrypto.DecryptNetworkIdentifiers(ingress, key))

		assert.JSONEq(t, raw, encodeNetworkObject(t, ingress.GetObject()))
	})
}
