package reportcrypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/cloudsupport"
	"github.com/kubescape/k8s-interface/cloudsupport/apis"
	cloudsupportv1 "github.com/kubescape/k8s-interface/cloudsupport/v1"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/hostsensor"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
)

// rawObject keeps report fields as raw JSON so decrypting a report does not
// discard fields introduced by a newer Kubescape or backend version.
type rawObject map[string]json.RawMessage

// reportDecryptor owns the data-encryption key and the relationship between
// encrypted resource IDs and the IDs reconstructed from decrypted resources.
// A single instance is used for the complete report so every cross-reference
// is rewritten consistently.
type reportDecryptor struct {
	dek       *ReportKey
	idMapping map[string]string
	masterKey []byte
	report    rawObject
}

// DecryptReport restores all fields encrypted by anonymizer.ApplyEncrypted.
//
// The operation is transactional from the caller's perspective. The input is
// parsed and transformed entirely in memory, and bytes are returned only when
// every encrypted field has been restored successfully. JSON fields unknown to
// this Kubescape version are preserved.
func DecryptReport(data, masterKey []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("report is empty")
	}

	report, err := decodeObject(data, "report")
	if err != nil {
		return nil, err
	}

	decryptor := &reportDecryptor{
		idMapping: make(map[string]string),
		masterKey: masterKey,
		report:    report,
	}
	defer func() {
		decryptor.dek.Zero()
	}()

	if err := decryptor.decryptMetadata(); err != nil {
		return nil, err
	}

	if err := decryptor.decryptStringField(decryptor.report, "clusterName", "clusterName", decryptIfEncrypted); err != nil {
		return nil, err
	}

	if err := decryptor.decryptResources(); err != nil {
		return nil, err
	}

	if err := decryptor.decryptResults(); err != nil {
		return nil, err
	}

	if err := decryptor.remapResources(); err != nil {
		return nil, err
	}

	if err := decryptor.decryptResourceLabels(); err != nil {
		return nil, err
	}

	if err := decryptor.decryptNamespaceSummaries(); err != nil {
		return nil, err
	}

	if err := decryptor.decryptExceptionAudit(); err != nil {
		return nil, err
	}
	if err := decryptor.decryptScanCoverage(); err != nil {
		return nil, err
	}
	if err := decryptor.decryptVulnerabilityImages(); err != nil {
		return nil, err
	}
	if err := decryptor.decryptSummaryControls(); err != nil {
		return nil, err
	}
	if err := decryptor.validateNoEncryptedValues(); err != nil {
		return nil, err
	}

	decrypted, err := json.MarshalIndent(decryptor.report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal decrypted report: %w", err)
	}

	return decrypted, nil
}

// DecryptReportFromEnv restores a report using KUBESCAPE_MASTER_KEY.
func DecryptReportFromEnv(data []byte) ([]byte, error) {
	masterKey, err := GetMasterKeyFromEnv("decryption")
	if err != nil {
		return nil, err
	}

	defer zeroBytes(masterKey)

	return DecryptReport(data, masterKey)
}

// decryptMetadata unwraps the report DEK and restores repository metadata
// while retaining fields that are unknown to this Kubescape version.
func (d *reportDecryptor) decryptMetadata() error {
	metadataRaw, ok := d.report["metadata"]
	if !ok || isJSONNull(metadataRaw) {
		return fmt.Errorf("report metadata not found")
	}

	var metadata reporthandlingv2.Metadata
	if err := json.Unmarshal(metadataRaw, &metadata); err != nil {
		return fmt.Errorf("failed to parse metadata: %w", err)
	}

	dek, err := DEKFromMetadata(&metadata, d.masterKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt report data key: %w", err)
	}
	d.dek = dek

	if err := decryptRepoContextMetadata(&metadata, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt report metadata: %w", err)
	}

	if err := decryptDirectoryContextMetadata(&metadata, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt report metadata: %w", err)
	}

	if err := decryptFileContextMetadata(&metadata, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt report metadata: %w", err)
	}

	if err := decryptClusterMetadata(&metadata, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt report metadata: %w", err)
	}

	if err := decryptScanMetadata(&metadata, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt report metadata: %w", err)
	}

	// Marshal the known metadata shape, then recursively merge it into the
	// original raw object. This updates decrypted values while retaining fields
	// from future report schemas, including unknown fields inside lastCommit.
	knownMetadata, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	original, err := decodeObject(metadataRaw, "metadata")
	if err != nil {
		return err
	}
	known, err := decodeObject(knownMetadata, "metadata")
	if err != nil {
		return err
	}

	merged, err := mergeKnownObject(original, known, "metadata")
	if err != nil {
		return err
	}

	d.report["metadata"], err = json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	return nil
}

// decryptResources restores resource objects and records every resource ID
// mapping that can be derived from a complete Kubernetes object.
func (d *reportDecryptor) decryptResources() error {
	resourcesRaw, ok := d.report["resources"]
	if !ok || isJSONNull(resourcesRaw) {
		return nil
	}

	resources, err := decodeObjectArray(resourcesRaw, "resources")
	if err != nil {
		return err
	}

	for i := range resources {
		context := fmt.Sprintf("resources[%d]", i)
		oldID, newID, err := d.decryptResource(resources[i], context)
		if err != nil {
			return err
		}

		if err := d.recordResourceID(oldID, newID, context); err != nil {
			return err
		}
	}

	d.report["resources"], err = json.Marshal(resources)
	if err != nil {
		return fmt.Errorf("failed to marshal resources: %w", err)
	}

	return nil
}

// decryptResults restores all raw resource copies before remapping result
// references, ensuring mappings discovered later in the section are visible.
func (d *reportDecryptor) decryptResults() error {
	resultsRaw, ok := d.report["results"]
	if !ok || isJSONNull(resultsRaw) {
		return nil
	}

	results, err := decodeObjectArray(resultsRaw, "results")
	if err != nil {
		return err
	}

	// Raw resources may be the only resource copies in reports emitted by the
	// chunked reporter. Decrypt them first so their IDs are available when all
	// result references are remapped in the second pass.
	for i := range results {
		context := fmt.Sprintf("results[%d].rawResource", i)
		rawResource, ok, err := optionalObject(results[i], "rawResource", context)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}

		oldID, newID, err := d.decryptResource(rawResource, context)
		if err != nil {
			return err
		}
		if err := d.recordResourceID(oldID, newID, context); err != nil {
			return err
		}

		results[i]["rawResource"], err = json.Marshal(rawResource)
		if err != nil {
			return fmt.Errorf("failed to marshal %s: %w", context, err)
		}
	}

	for i := range results {
		if err := d.remapResult(results[i], i); err != nil {
			return err
		}
	}

	d.report["results"], err = json.Marshal(results)
	if err != nil {
		return fmt.Errorf("failed to marshal results: %w", err)
	}

	return nil
}

// decryptResource restores one resource copy. Objectless and malformed
// resources keep their original ID until the report-wide remap pass.
func (d *reportDecryptor) decryptResource(resource rawObject, context string) (string, string, error) {
	oldID, _, err := optionalString(resource, "resourceID", context+".resourceID")
	if err != nil {
		return "", "", err
	}

	objectRaw, hasObject := resource["object"]
	if !hasObject || isJSONNull(objectRaw) {
		if err := d.decryptSource(resource, context); err != nil {
			return "", "", err
		}
		return oldID, "", nil
	}

	// The metadata helpers need a mutable map, but decoding it through the
	// workload byte constructor would turn int64 fields into rounded float64s.
	var object map[string]any
	if err := k8sjson.Unmarshal(objectRaw, &object); err != nil {
		return "", "", fmt.Errorf("failed to parse %s.object: %w", context, err)
	}
	workload := resourceEnvelope(object)

	if err := DecryptResourceMetadata(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s metadata: %w", context, err)
	}
	if err := DecryptResourceLabels(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s labels: %w", context, err)
	}
	if err := DecryptResourceAnnotations(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s annotations: %w", context, err)
	}
	if err := DecryptNetworkIdentifiers(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s network identifiers: %w", context, err)
	}
	if err := DecryptResourceObjectSourcePath(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s sourcePath: %w", context, err)
	}
	if err := DecryptContainerMetadata(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s containers: %w", context, err)
	}
	if err := DecryptRBACBindingReferences(workload, d.dek); err != nil {
		return "", "", fmt.Errorf("failed to decrypt %s rbac references: %w", context, err)
	}

	updatedObject, err := json.Marshal(workload.GetWorkload())
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal %s.object: %w", context, err)
	}
	resource["object"] = updatedObject

	// An RBAC User or Group subject has no sourcePath of its own: its ID is made
	// from its related objects', which can start it with "path=".
	// All other local resources whose ID starts with "path=" must have a valid sourcePath.
	if strings.HasPrefix(oldID, "path=") && !isRBACSubject(workload) {
		// File-scan IDs include the restored sourcePath, including its document index.
		if path, ok := workload.GetObject()[localworkload.PathKey].(string); !ok || path == "" {
			return "", "", fmt.Errorf("cannot restore %s.resourceID: local resource has no valid sourcePath", context)
		}
	}

	if !hasUsableWorkloadID(workload) {
		if err := d.decryptSource(resource, context); err != nil {
			return "", "", err
		}
		return oldID, "", nil
	}

	newID := workload.GetID()
	// Ordinary file-manifest IDs must be rebuilt as local workload IDs to include
	// the restored sourcePath and document index. Rego response vectors already
	// produce their composite IDs via workload.GetID().
	if strings.HasPrefix(oldID, "path=") {
		if _, isRego := workload.(*objectsenvelopes.RegoResponseVectorObject); !isRego {
			newID = localworkload.NewLocalWorkload(workload.GetObject()).GetID()
		}
	}

	if oldID != "" || newID != "" {
		resource["resourceID"], err = json.Marshal(newID)
		if err != nil {
			return "", "", fmt.Errorf("failed to marshal %s.resourceID: %w", context, err)
		}
	}

	if err := d.decryptSource(resource, context); err != nil {
		return "", "", err
	}

	return oldID, newID, nil
}

type apiServerInfoEnvelope struct {
	*cloudsupport.ApiServerInfo
}

func newApiServerInfoEnvelope(object map[string]any) (*apiServerInfoEnvelope, error) {
	raw, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	var info cloudsupport.ApiServerInfo
	if err := k8sjson.Unmarshal(raw, &info); err != nil {
		return nil, err
	}
	return &apiServerInfoEnvelope{ApiServerInfo: &info}, nil
}

func (c *apiServerInfoEnvelope) SetObject(object map[string]any) {
	raw, err := json.Marshal(object)
	if err != nil {
		return
	}
	_ = k8sjson.Unmarshal(raw, c.ApiServerInfo)
}

// resourceEnvelope wraps a report resource object in the envelope whose
// SetName and SetNamespace the anonymizer encrypted it through, so the same
// fields and exact resource IDs are restored.
// Typed envelopes (host sensor, cloud provider, API server, and
// Rego response vector) reconstruct their specific resource ID formats; all other
// Kubernetes workloads fall back to standard WorkloadObj so their labels,
// annotations, and containers can be decrypted.
func resourceEnvelope(object map[string]any) workloadinterface.IMetadata {
	if objectsenvelopes.IsTypeRegoResponseVector(object) {
		return objectsenvelopes.NewRegoResponseVectorObject(object)
	}
	if hostsensor.IsTypeTypeHostSensor(object) {
		if env := hostsensor.NewHostSensorDataEnvelope(object); !isNilEnvelope(env) {
			return env
		}
	}
	if apis.IsTypeDescriptiveInfoFromCloudProvider(object) {
		if env := cloudsupportv1.NewDescriptiveInfoFromCloudProvider(object); !isNilEnvelope(env) {
			return env
		}
	}
	if object["kind"] == "APIServerInfo" && object["apiVersion"] == cloudsupport.ApiServerInfoApiVersion {
		if env, err := newApiServerInfoEnvelope(object); err == nil {
			return env
		}
	}
	return workloadinterface.NewWorkloadObj(object)
}

// isNilEnvelope reports whether NewObject returned a nil pointer held in a
// non-nil interface. The host sensor and cloud provider constructors do that
// when an object carries their apiVersion but does not decode into their struct.
func isNilEnvelope(o workloadinterface.IMetadata) bool {
	if o == nil {
		return true
	}
	switch v := reflect.ValueOf(o); v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// decryptSource restores a resource source without discarding unknown fields.
func (d *reportDecryptor) decryptSource(resource rawObject, context string) error {
	sourceRaw, ok := resource["source"]
	if !ok || isJSONNull(sourceRaw) {
		return nil
	}

	var source reporthandling.Source
	if err := json.Unmarshal(sourceRaw, &source); err != nil {
		return fmt.Errorf("failed to parse %s.source: %w", context, err)
	}
	if err := DecryptResourceSource(&source, d.dek); err != nil {
		return fmt.Errorf("failed to decrypt %s.source: %w", context, err)
	}

	knownSource, err := json.Marshal(source)
	if err != nil {
		return fmt.Errorf("failed to marshal %s.source: %w", context, err)
	}
	original, err := decodeObject(sourceRaw, context+".source")
	if err != nil {
		return err
	}
	known, err := decodeObject(knownSource, context+".source")
	if err != nil {
		return err
	}
	merged, err := mergeKnownObject(original, known, context+".source")
	if err != nil {
		return err
	}

	resource["source"], err = json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("failed to marshal %s.source: %w", context, err)
	}

	return nil
}

// recordResourceID adds an observed encrypted-to-plaintext ID relationship and
// rejects contradictory copies of the same resource.
func (d *reportDecryptor) recordResourceID(oldID, newID, context string) error {
	if oldID == "" || newID == "" || oldID == newID {
		return nil
	}

	if existing, ok := d.idMapping[oldID]; ok && existing != newID {
		return fmt.Errorf("%s maps resource ID %q to %q, already mapped to %q", context, oldID, newID, existing)
	}
	d.idMapping[oldID] = newID
	return nil
}

// remapResult rewrites every resource ID reference reachable from one result.
func (d *reportDecryptor) remapResult(result rawObject, resultIndex int) error {
	context := fmt.Sprintf("results[%d]", resultIndex)
	if err := d.remapStringField(result, "resourceID", context+".resourceID"); err != nil {
		return err
	}

	prioritized, ok, err := optionalObject(result, "prioritizedResource", context+".prioritizedResource")
	if err != nil {
		return err
	}
	if ok {
		if err := d.remapStringField(prioritized, "resourceID", context+".prioritizedResource.resourceID"); err != nil {
			return err
		}
		if err := d.decryptPrioritizedControlIDs(prioritized, context+".prioritizedResource"); err != nil {
			return err
		}
		result["prioritizedResource"], err = json.Marshal(prioritized)
		if err != nil {
			return fmt.Errorf("failed to marshal %s.prioritizedResource: %w", context, err)
		}
	}

	rawResource, ok, err := optionalObject(result, "rawResource", context+".rawResource")
	if err != nil {
		return err
	}
	if ok {
		if err := d.remapStringField(rawResource, "resourceID", context+".rawResource.resourceID"); err != nil {
			return err
		}
		result["rawResource"], err = json.Marshal(rawResource)
		if err != nil {
			return fmt.Errorf("failed to marshal %s.rawResource: %w", context, err)
		}
	}

	controlsRaw, ok := result["controls"]
	if !ok || isJSONNull(controlsRaw) {
		return nil
	}
	controls, err := decodeObjectArray(controlsRaw, context+".controls")
	if err != nil {
		return err
	}

	for controlIndex := range controls {
		controlContext := fmt.Sprintf("%s.controls[%d]", context, controlIndex)
		for _, field := range []string{"controlID", "name"} {
			if err := d.decryptStringField(controls[controlIndex], field, controlContext+"."+field, decryptIfEncrypted); err != nil {
				return err
			}
		}
		if err := d.decryptControlEvidence(controls[controlIndex], controlContext); err != nil {
			return err
		}

		rulesRaw, ok := controls[controlIndex]["rules"]
		if !ok || isJSONNull(rulesRaw) {
			continue
		}
		rules, err := decodeObjectArray(rulesRaw, controlContext+".rules")
		if err != nil {
			return err
		}

		for ruleIndex := range rules {
			ruleContext := fmt.Sprintf("%s.rules[%d]", controlContext, ruleIndex)
			if err := d.remapRule(rules[ruleIndex], ruleContext); err != nil {
				return err
			}
		}

		controls[controlIndex]["rules"], err = json.Marshal(rules)
		if err != nil {
			return fmt.Errorf("failed to marshal %s.rules: %w", controlContext, err)
		}
	}

	result["controls"], err = json.Marshal(controls)
	if err != nil {
		return fmt.Errorf("failed to marshal %s.controls: %w", context, err)
	}

	return nil
}

// remapResources gives objectless resource entries a final remap after result
// raw resources have populated the report-wide ID mapping.
func (d *reportDecryptor) remapResources() error {
	resourcesRaw, ok := d.report["resources"]
	if !ok || isJSONNull(resourcesRaw) {
		return nil
	}

	resources, err := decodeObjectArray(resourcesRaw, "resources")
	if err != nil {
		return err
	}
	for i := range resources {
		context := fmt.Sprintf("resources[%d].resourceID", i)
		if err := d.remapStringField(resources[i], "resourceID", context); err != nil {
			return err
		}
	}

	d.report["resources"], err = json.Marshal(resources)
	if err != nil {
		return fmt.Errorf("failed to marshal resources: %w", err)
	}
	return nil
}

// remapRule restores resource IDs in rule paths and related-resource lists,
// and the exception metadata attached to the rule.
func (d *reportDecryptor) remapRule(rule rawObject, context string) error {
	if err := d.decryptRuleExceptions(rule, context); err != nil {
		return err
	}

	pathsRaw, ok := rule["paths"]
	if ok && !isJSONNull(pathsRaw) {
		paths, err := decodeObjectArray(pathsRaw, context+".paths")
		if err != nil {
			return err
		}
		for pathIndex := range paths {
			pathContext := fmt.Sprintf("%s.paths[%d].resourceID", context, pathIndex)
			if err := d.remapStringField(paths[pathIndex], "resourceID", pathContext); err != nil {
				return err
			}
		}
		rule["paths"], err = json.Marshal(paths)
		if err != nil {
			return fmt.Errorf("failed to marshal %s.paths: %w", context, err)
		}
	}

	relatedRaw, ok := rule["relatedResourcesIDs"]
	if !ok || isJSONNull(relatedRaw) {
		return nil
	}
	var related []string
	if err := json.Unmarshal(relatedRaw, &related); err != nil {
		return fmt.Errorf("failed to parse %s.relatedResourcesIDs: %w", context, err)
	}
	for i := range related {
		restored, err := d.remapResourceID(
			related[i],
			fmt.Sprintf("%s.relatedResourcesIDs[%d]", context, i),
		)
		if err != nil {
			return err
		}
		related[i] = restored
	}
	updatedRelated, err := json.Marshal(related)
	if err != nil {
		return fmt.Errorf("failed to marshal %s.relatedResourcesIDs: %w", context, err)
	}
	rule["relatedResourcesIDs"] = updatedRelated

	return nil
}

// decryptControlEvidence restores the value of each evidence entry attached to
// a control. Evidence values are copies of resource fields, so they carry the
// same ciphertext the anonymizer wrote into the resource.
func (d *reportDecryptor) decryptControlEvidence(control rawObject, context string) error {
	evidenceRaw, ok := control["evidence"]
	if !ok || isJSONNull(evidenceRaw) {
		return nil
	}

	evidence, err := decodeObjectArray(evidenceRaw, context+".evidence")
	if err != nil {
		return err
	}

	for i := range evidence {
		valueContext := fmt.Sprintf("%s.evidence[%d].value", context, i)
		value, ok, err := optionalString(evidence[i], "value", valueContext)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}

		restored, err := decryptEmbeddedCiphertexts(value, d.dek)
		if err != nil {
			return fmt.Errorf("failed to restore %s: %w", valueContext, err)
		}
		evidence[i]["value"], err = json.Marshal(restored)
		if err != nil {
			return fmt.Errorf("failed to marshal %s: %w", valueContext, err)
		}
	}

	control["evidence"], err = json.Marshal(evidence)
	if err != nil {
		return fmt.Errorf("failed to marshal %s.evidence: %w", context, err)
	}
	return nil
}

// decryptRuleExceptions restores the name, GUID and reason of the exceptions
// attached to a rule, the fields anonymizer's exceptionTransformer encrypts.
// Other exception fields, including ones unknown to this version, are left as
// they are.
func (d *reportDecryptor) decryptRuleExceptions(rule rawObject, context string) error {
	exceptionsRaw, ok := rule["exception"]
	if !ok || isJSONNull(exceptionsRaw) {
		return nil
	}
	exceptionsContext := context + ".exception"
	exceptions, err := decodeObjectArray(exceptionsRaw, exceptionsContext)
	if err != nil {
		return err
	}
	for i := range exceptions {
		for _, field := range []string{"name", "guid", "reason"} {
			fieldContext := fmt.Sprintf("%s[%d].%s", exceptionsContext, i, field)
			value, ok, err := optionalString(exceptions[i], field, fieldContext)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			restored, err := decryptEmbeddedCiphertexts(value, d.dek)
			if err != nil {
				return fmt.Errorf("failed to restore %s: %w", fieldContext, err)
			}
			exceptions[i][field], err = json.Marshal(restored)
			if err != nil {
				return fmt.Errorf("failed to marshal %s: %w", fieldContext, err)
			}
		}

		policiesRaw, ok := exceptions[i]["posturePolicies"]
		if !ok || isJSONNull(policiesRaw) {
			continue
		}
		policiesContext := fmt.Sprintf("%s[%d].posturePolicies", exceptionsContext, i)
		policies, err := decodeObjectArray(policiesRaw, policiesContext)
		if err != nil {
			return err
		}
		for j := range policies {
			policyContext := fmt.Sprintf("%s[%d]", policiesContext, j)
			for _, field := range []string{"controlID", "controlName"} {
				if err := d.decryptStringField(policies[j], field, policyContext+"."+field, decryptIfEncrypted); err != nil {
					return err
				}
			}
		}
		exceptions[i]["posturePolicies"], err = json.Marshal(policies)
		if err != nil {
			return fmt.Errorf("failed to marshal %s: %w", policiesContext, err)
		}
	}
	rule["exception"], err = json.Marshal(exceptions)
	if err != nil {
		return fmt.Errorf("failed to marshal %s: %w", exceptionsContext, err)
	}
	return nil
}

// decryptExceptionAudit restores the --audit-exceptions report: each item's
// exception name, and the ID, namespace and name of every resource it
// matched. Resource IDs go through the report-wide mapping, so an audited
// resource points at its decrypted result again. Fields unknown to this
// version are kept at every level.
func (d *reportDecryptor) decryptExceptionAudit() error {
	audit, ok, err := optionalObject(d.report, "exceptionAudit", "exceptionAudit")
	if err != nil || !ok {
		return err
	}
	itemsRaw, ok := audit["items"]
	if !ok || isJSONNull(itemsRaw) {
		return nil
	}
	items, err := decodeObjectArray(itemsRaw, "exceptionAudit.items")
	if err != nil {
		return err
	}

	for i := range items {
		itemContext := fmt.Sprintf("exceptionAudit.items[%d]", i)
		if err := d.decryptStringField(items[i], "name", itemContext+".name", decryptEmbeddedCiphertexts); err != nil {
			return err
		}
		for _, field := range []string{"controlIDs", "invalidControls"} {
			if err := d.decryptStringSliceField(items[i], field, itemContext+"."+field, decryptIfEncrypted); err != nil {
				return err
			}
		}

		matchesRaw, ok := items[i]["matchedResources"]
		if !ok || isJSONNull(matchesRaw) {
			continue
		}
		matchesContext := itemContext + ".matchedResources"
		matches, err := decodeObjectArray(matchesRaw, matchesContext)
		if err != nil {
			return err
		}
		for j := range matches {
			matchContext := fmt.Sprintf("%s[%d]", matchesContext, j)
			if err := d.remapStringField(matches[j], "resourceID", matchContext+".resourceID"); err != nil {
				return err
			}
			for _, field := range []string{"namespace", "name", "controlID"} {
				if err := d.decryptStringField(matches[j], field, matchContext+"."+field, decryptIfEncrypted); err != nil {
					return err
				}
			}
		}
		if items[i]["matchedResources"], err = json.Marshal(matches); err != nil {
			return fmt.Errorf("failed to marshal %s: %w", matchesContext, err)
		}
	}

	if audit["items"], err = json.Marshal(items); err != nil {
		return fmt.Errorf("failed to marshal exceptionAudit.items: %w", err)
	}
	if d.report["exceptionAudit"], err = json.Marshal(audit); err != nil {
		return fmt.Errorf("failed to marshal exceptionAudit: %w", err)
	}
	return nil
}

// decryptStringField restores one optional string field of object in place
// with decrypt.
func (d *reportDecryptor) decryptStringField(object rawObject, field, context string, decrypt func(string, *ReportKey) (string, error)) error {
	value, ok, err := optionalString(object, field, context)
	if err != nil || !ok {
		return err
	}
	restored, err := decrypt(value, d.dek)
	if err != nil {
		return fmt.Errorf("failed to decrypt %s: %w", context, err)
	}
	if object[field], err = json.Marshal(restored); err != nil {
		return fmt.Errorf("failed to marshal %s: %w", context, err)
	}
	return nil
}

// decryptCoverageControls restores the control IDs listed on failed GVR pulls
// while retaining unknown fields in each entry.
func (d *reportDecryptor) decryptCoverageControls(coverage rawObject) error {
	raw, ok := coverage["failedGVRPulls"]
	if !ok || isJSONNull(raw) {
		return nil
	}
	entries, err := decodeObjectArray(raw, "scanCoverage.failedGVRPulls")
	if err != nil {
		return err
	}
	for i := range entries {
		context := fmt.Sprintf("scanCoverage.failedGVRPulls[%d].controls", i)
		if err := d.decryptStringSliceField(entries[i], "controls", context, decryptIfEncrypted); err != nil {
			return err
		}
	}
	coverage["failedGVRPulls"], err = json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("failed to marshal scanCoverage.failedGVRPulls: %w", err)
	}
	return nil
}

// decryptScanCoverage restores encrypted identities embedded in scan coverage
// diagnostics while preserving fields unknown to this version.
func (d *reportDecryptor) decryptScanCoverage() error {
	coverage, ok, err := optionalObject(d.report, "scanCoverage", "scanCoverage")
	if err != nil || !ok {
		return err
	}

	// Skipped manifests have a standalone encrypted path as well as
	// ciphertext embedded in their diagnostic reason.
	skippedRaw, ok := coverage["skippedManifests"]
	if ok && !isJSONNull(skippedRaw) {
		skipped, err := decodeObjectArray(skippedRaw, "scanCoverage.skippedManifests")
		if err != nil {
			return err
		}

		for i := range skipped {
			context := fmt.Sprintf("scanCoverage.skippedManifests[%d]", i)

			if err := d.decryptStringField(
				skipped[i], "path", context+".path", decryptIfEncrypted,
			); err != nil {
				return err
			}

			if err := d.decryptStringField(
				skipped[i], "reason", context+".reason", decryptEmbeddedCiphertexts,
			); err != nil {
				return err
			}

			if err := d.decryptStringSliceField(
				skipped[i], "resources", context+".resources", decryptIfEncrypted,
			); err != nil {
				return err
			}
		}

		coverage["skippedManifests"], err = json.Marshal(skipped)
		if err != nil {
			return fmt.Errorf("failed to marshal scanCoverage.skippedManifests: %w", err)
		}
	}

	coverageArrays := []struct {
		field  string
		fields []string
	}{
		{field: "failedGVRPulls", fields: []string{"error"}},
		{field: "partialGVRPulls", fields: []string{"selector", "error"}},
		{field: "policyDegradations", fields: []string{"reason"}},
		{field: "notEvaluatedControls", fields: []string{"controlID", "reason"}},
	}

	for _, item := range coverageArrays {
		if err := d.decryptCoverageStringArray(coverage, item.field, item.fields...); err != nil {
			return err
		}
	}
	if err := d.decryptStringSliceField(coverage, "missingNamespaceControls", "scanCoverage.missingNamespaceControls", decryptIfEncrypted); err != nil {
		return err
	}
	if err := d.decryptCoverageControls(coverage); err != nil {
		return err
	}

	d.report["scanCoverage"], err = json.Marshal(coverage)
	if err != nil {
		return fmt.Errorf("failed to marshal scanCoverage: %w", err)
	}

	return nil
}

// decryptStringSliceField decrypts an optional JSON string array field in place.
func (d *reportDecryptor) decryptStringSliceField(
	object rawObject,
	field string,
	context string,
	decrypt func(string, *ReportKey) (string, error),
) error {
	raw, ok := object[field]
	if !ok || isJSONNull(raw) {
		return nil
	}

	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("failed to parse %s: %w", context, err)
	}

	for i, value := range values {
		decrypted, err := decrypt(value, d.dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt %s[%d]: %w", context, i, err)
		}
		values[i] = decrypted
	}

	updated, err := json.Marshal(values)
	if err != nil {
		return fmt.Errorf("failed to marshal %s: %w", context, err)
	}
	object[field] = updated
	return nil
}

// decryptCoverageStringArray decrypts embedded ciphertexts in selected string
// fields of a scan coverage array while retaining unknown fields in each entry.
func (d *reportDecryptor) decryptCoverageStringArray(
	coverage rawObject,
	field string,
	stringFields ...string,
) error {
	raw, ok := coverage[field]
	if !ok || isJSONNull(raw) {
		return nil
	}

	entries, err := decodeObjectArray(raw, "scanCoverage."+field)
	if err != nil {
		return err
	}

	for i := range entries {
		for _, stringField := range stringFields {
			context := fmt.Sprintf("scanCoverage.%s[%d].%s", field, i, stringField)

			if err := d.decryptStringField(
				entries[i], stringField, context, decryptEmbeddedCiphertexts,
			); err != nil {
				return err
			}
		}
	}

	coverage[field], err = json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("failed to marshal scanCoverage.%s: %w", field, err)
	}

	return nil
}

// decryptNamespaceSummaries restores the namespace each per-namespace rollup
// entry is keyed by. The cluster-scoped entry is never encrypted, so it passes
// through untouched.
func (d *reportDecryptor) decryptNamespaceSummaries() error {
	summariesRaw, ok := d.report["namespaceSummaries"]
	if !ok || isJSONNull(summariesRaw) {
		return nil
	}

	summaries, err := decodeObjectArray(summariesRaw, "namespaceSummaries")
	if err != nil {
		return err
	}

	for i := range summaries {
		context := fmt.Sprintf("namespaceSummaries[%d]", i)
		namespaceRaw, ok := summaries[i]["namespace"]
		if !ok || isJSONNull(namespaceRaw) {
			continue
		}

		var namespace string
		if err := json.Unmarshal(namespaceRaw, &namespace); err != nil {
			return fmt.Errorf("failed to parse %s.namespace: %w", context, err)
		}

		restored, err := decryptIfEncrypted(namespace, d.dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt %s.namespace: %w", context, err)
		}

		summaries[i]["namespace"], err = json.Marshal(restored)
		if err != nil {
			return fmt.Errorf("failed to marshal %s.namespace: %w", context, err)
		}
	}

	d.report["namespaceSummaries"], err = json.Marshal(summaries)
	if err != nil {
		return fmt.Errorf("failed to marshal namespaceSummaries: %w", err)
	}

	return nil
}

// decryptResourceLabels restores copied label values and moves each label set
// under the corresponding plaintext resource ID.
func (d *reportDecryptor) decryptResourceLabels() error {
	labelsRaw, ok := d.report["resourceLabels"]
	if !ok || isJSONNull(labelsRaw) {
		return nil
	}

	labelsByResource, err := decodeObject(labelsRaw, "resourceLabels")
	if err != nil {
		return err
	}
	decryptedLabels := make(rawObject, len(labelsByResource))

	for oldID, rawLabels := range labelsByResource {
		context := fmt.Sprintf("resourceLabels[%q]", oldID)
		labels, err := decodeObject(rawLabels, context)
		if err != nil {
			return err
		}

		for key, rawValue := range labels {
			if isJSONNull(rawValue) {
				continue
			}
			var value string
			if err := json.Unmarshal(rawValue, &value); err != nil {
				return fmt.Errorf("failed to parse %s[%q]: %w", context, key, err)
			}
			value, err = decryptIfEncrypted(value, d.dek)
			if err != nil {
				return fmt.Errorf("failed to decrypt %s[%q]: %w", context, key, err)
			}
			labels[key], err = json.Marshal(value)
			if err != nil {
				return fmt.Errorf("failed to marshal %s[%q]: %w", context, key, err)
			}
		}

		newID, err := d.remapResourceID(oldID, context)
		if err != nil {
			return err
		}
		if existingRaw, exists := decryptedLabels[newID]; exists {
			existing, err := decodeObject(existingRaw, fmt.Sprintf("resourceLabels[%q]", newID))
			if err != nil {
				return err
			}
			for key, value := range labels {
				if existingValue, ok := existing[key]; ok && !bytes.Equal(existingValue, value) {
					return fmt.Errorf("resourceLabels entries restored to resource ID %q with conflicting value for label %q", newID, key)
				}
				existing[key] = value
			}
			labels = existing
		}
		decryptedLabels[newID], err = json.Marshal(labels)
		if err != nil {
			return fmt.Errorf("failed to marshal %s: %w", context, err)
		}
	}

	d.report["resourceLabels"], err = json.Marshal(decryptedLabels)
	if err != nil {
		return fmt.Errorf("failed to marshal resourceLabels: %w", err)
	}

	return nil
}

// remapStringField restores an optional string field containing a resource ID.
func (d *reportDecryptor) remapStringField(object rawObject, field, context string) error {
	value, ok, err := optionalString(object, field, context)
	if err != nil || !ok {
		return err
	}
	value, err = d.remapResourceID(value, context)
	if err != nil {
		return err
	}
	object[field], err = json.Marshal(value)
	if err != nil {
		return fmt.Errorf("failed to marshal %s: %w", context, err)
	}
	return nil
}

// remapResourceID resolves an observed ID mapping or decrypts ciphertext
// envelopes embedded directly in a resource ID.
func (d *reportDecryptor) remapResourceID(id, context string) (string, error) {
	if mapped, ok := d.idMapping[id]; ok {
		return mapped, nil
	}

	restored, err := decryptEmbeddedCiphertexts(id, d.dek)
	if err != nil {
		return "", fmt.Errorf("failed to restore %s: %w", context, err)
	}
	if isIrreversibleResourceID(restored) {
		return "", fmt.Errorf("cannot restore %s: irreversible resource ID pseudonym %q", context, restored)
	}
	return restored, nil
}

// decryptEmbeddedCiphertexts decrypts complete ENC envelopes without splitting
// the surrounding resource ID, since base64 ciphertext may itself contain '/'.
func decryptEmbeddedCiphertexts(value string, dek *ReportKey) (string, error) {
	if !strings.Contains(value, prefix) {
		return value, nil
	}

	var restored strings.Builder
	remainder := value
	for {
		start := strings.Index(remainder, prefix)
		if start < 0 {
			restored.WriteString(remainder)
			break
		}

		restored.WriteString(remainder[:start])
		payloadStart := start + len(prefix)
		endOffset := strings.Index(remainder[payloadStart:], suffix)
		if endOffset < 0 {
			return "", fmt.Errorf("unterminated encrypted resource ID envelope")
		}
		end := payloadStart + endOffset + len(suffix)
		envelope := remainder[start:end]
		plaintext, err := dek.DecryptString(envelope)
		if err != nil {
			return "", fmt.Errorf("failed to decrypt embedded resource ID envelope: %w", err)
		}
		restored.WriteString(plaintext)
		remainder = remainder[end:]
	}

	return restored.String(), nil
}

// isIrreversibleResourceID reports whether an ID uses the legacy one-way
// ref-<hash> fallback that cannot be restored during decryption.
func isIrreversibleResourceID(id string) bool {
	if len(id) != len("ref-")+8 || !strings.HasPrefix(id, "ref-") {
		return false
	}
	for _, character := range id[len("ref-"):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// hasUsableWorkloadID guards against degenerate IDs such as "////" produced by
// malformed or non-Kubernetes JSON objects. A RegoResponseVectorObject (for
// example an RBAC User or Group) may omit apiVersion while still identifying
// itself via kind, name, and relatedObjects. A manifest that has only a
// metadata.generateName is scanned with an empty name, and its ID is still
// rebuilt: it ends in "/" like the ID the scan gave it.
func hasUsableWorkloadID(workload workloadinterface.IMetadata) bool {
	if workload == nil {
		return false
	}
	if _, ok := workload.(*objectsenvelopes.RegoResponseVectorObject); ok {
		return strings.TrimSpace(workload.GetKind()) != "" &&
			strings.TrimSpace(workload.GetName()) != ""
	}
	return strings.TrimSpace(workload.GetApiVersion()) != "" &&
		strings.TrimSpace(workload.GetKind()) != "" &&
		(strings.TrimSpace(workload.GetName()) != "" || hasGenerateName(workload))
}

func hasGenerateName(workload workloadinterface.IMetadata) bool {
	metadata, _ := workload.GetObject()["metadata"].(map[string]any)
	generateName, _ := metadata["generateName"].(string)
	return strings.TrimSpace(generateName) != ""
}

// isRBACSubject reports whether workload represents an RBAC User or Group subject
// with apiGroup "rbac.authorization.k8s.io".
func isRBACSubject(workload workloadinterface.IMetadata) bool {
	rego, ok := workload.(*objectsenvelopes.RegoResponseVectorObject)
	if !ok {
		return false
	}
	kind := rego.GetKind()
	if kind != "User" && kind != "Group" {
		return false
	}
	if apiGroup, ok := rego.GetObject()["apiGroup"].(string); ok && apiGroup != "" {
		return apiGroup == "rbac.authorization.k8s.io"
	}
	group, _, _ := strings.Cut(rego.GetApiVersion(), "/")
	return group == "rbac.authorization.k8s.io"
}

// sopsValueTail matches what follows the prefix in a complete SOPS value.
var sopsValueTail = regexp.MustCompile(`^data:[A-Za-z0-9+/]*={0,2},iv:[A-Za-z0-9+/]+={0,2},tag:[A-Za-z0-9+/]+={0,2},type:[a-z]+\]`)

// hasReportCiphertext fails closed on every occurrence of the envelope prefix,
// unless it is a complete SOPS value or a bare mention in plain text.
func hasReportCiphertext(value string) bool {
	for _, tail := range strings.Split(value, prefix)[1:] {
		if !sopsValueTail.MatchString(tail) && !isBareMarker(tail) {
			return true
		}
	}
	return false
}

var (
	// plainTextStart matches what follows a mention of the prefix in plain text:
	// a space, the end of a quotation or an ellipsis. A report never has any of
	// them right after the prefix.
	plainTextStart = regexp.MustCompile("^(?:\\s|[\"'`)](?:[^A-Za-z0-9+/]|$)|\\.\\.\\.)")
	// envelopeShape matches a 16 character nonce, a comma, and a body with at
	// least 22 base64 characters, the minimum for a 16 byte tag. The body can
	// end with a closing bracket or at the end of a truncated value.
	envelopeShape = regexp.MustCompile(`^[A-Za-z0-9+/]{16},[A-Za-z0-9+/]{22,}={0,2}(?:\]|$)`)
	// cutOffShape matches a nonce, a comma and base64 ending at a closing
	// bracket or at the end of the value.
	cutOffShape = regexp.MustCompile(`^([A-Za-z0-9+/]{16})[ \t]*,[ \t]*([A-Za-z0-9+/]+={0,2})(?:\]|$)`)
	// A nonce of letters only, next to a spaced comma, is read as a word, as in
	// "INTERNATIONALIZE, localize", unless its casing looks random. CamelCase
	// words keep their capital letters at word boundaries, not random places,
	// and a trailing initialism such as ID is allowed. Up to four lower-to-upper
	// transitions stay word-like; more look like random base64.
	lettersOnly   = regexp.MustCompile(`^[A-Za-z]+$`)
	camelCaseWord = regexp.MustCompile(`^[A-Z]?[a-z]+(?:[A-Z]+[a-z]+)*(?:[A-Z]+)?$`)
	spacedComma   = regexp.MustCompile(`[ \t],|,[ \t]`)

	// splitNonceCutOffShape requires an internal space or tab in the nonce,
	// an adjacent comma, and a short base64 body with the same terminators.
	splitNonceCutOffShape = regexp.MustCompile(`^([A-Za-z0-9+/]+(?:[ \t]+[A-Za-z0-9+/]+)+),[A-Za-z0-9+/]{1,21}={0,2}(?:\]|$)`)
	// lineBreaks matches a line break and the indentation around it.
	lineBreaks = regexp.MustCompile(`\s*[\r\n]\s*`)
	// commaSpaces and bracketSpaces match whitespace added around an envelope's
	// separators without touching spaces between ordinary words.
	commaSpaces   = regexp.MustCompile(`[ \t]*,[ \t]*`)
	bracketSpaces = regexp.MustCompile(`[ \t]+\]`)

	// paddedFragmentShape recognizes a padded base64-like token, optionally
	// followed by a comma and a short body.
	paddedFragmentShape = regexp.MustCompile(`^([A-Za-z0-9+/]+)(={1,2})(?:,[A-Za-z0-9+/]+={0,2}\]?)?$`)
)

// looksRandom tells base64 of random bytes from words that are as long. Inside
// words it is rare for a capital to follow a small letter, or for a letter and a
// digit to meet. In random base64 it happens every two or three characters.
func looksLikeRandomNonce(text string) bool {
	changes := randomTransitions(text)
	if changes*10 < len(text) {
		return false
	}
	return !camelCaseWord.MatchString(text) || changes > 4
}

func looksRandom(text string) bool {
	return randomTransitions(text)*10 >= len(text)
}

func looksLikeCiphertextEnvelope(matched string) bool {
	if strings.HasSuffix(matched, "]") {
		return true
	}
	nonce, body, _ := strings.Cut(matched, ",")
	return !lettersOnly.MatchString(nonce) || looksLikeRandomNonce(nonce) || looksRandom(body)
}

func randomTransitions(text string) int {
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	changes := 0
	for i := 1; i < len(text); i++ {
		previous, current := text[i-1], text[i]
		if isLower(previous) && isUpper(current) ||
			isDigit(previous) && (isLower(current) || isUpper(current)) ||
			isDigit(current) && (isLower(previous) || isUpper(previous)) {
			changes++
		}
	}
	return changes
}

// compactReportEnvelope removes line breaks and whitespace around an
// envelope's separators, keeping spaces between words in prose intact.
func compactReportEnvelope(text string) string {
	compact := lineBreaks.ReplaceAllString(text, "")
	compact = commaSpaces.ReplaceAllString(compact, ",")
	return bracketSpaces.ReplaceAllString(compact, "]")
}

// isPaddedFragment distinguishes recognizable damaged base64 fragments
// from ordinary assignment-like text.
func isPaddedFragment(word string) bool {
	match := paddedFragmentShape.FindStringSubmatch(word)
	if match == nil || lettersOnly.MatchString(match[1]) {
		return false
	}

	length := len(match[1]) + len(match[2])

	return length >= 8 &&
		length%4 == 0 &&
		randomTransitions(match[1]) > 1
}

// isBareMarker reports whether the prefix is followed by nothing or by plain
// text, which may have commas and brackets of its own.
//
// Reports do not write whitespace or quotes after the prefix. When the text
// starts like a mention, remove line breaks and spaces around the comma to
// check for a recognizable envelope, even if the closing bracket is missing. A
// value wrapped with spaces between body chunks is still recognized when its
// nonce looks random rather than like a word. A value cut off early is
// recognized when line breaks, or spaces around the comma, were added to it,
// since text has spaces between its words. With a space next to the comma, the
// nonce must either contain a character that is not a letter or use random-like
// casing. A complete wrapped envelope ending in a closing bracket is always
// rejected, even when its nonce and body look like words after whitespace
// normalization. Values with a damaged nonce or body can still look like plain
// text, and an all-letter nonce in a single case or a camelCase-shaped nonce
// with up to four lower-to-upper transitions can still read as a word. A split
// nonce of the exact encoded length can also match when the comma directly
// joins it to a short body.
func isBareMarker(tail string) bool {
	if tail == "" {
		return true
	}
	if !plainTextStart.MatchString(tail) {
		return false
	}

	text := strings.TrimLeft(tail, " \t\r\n\f\"'`).")

	if fields := strings.Fields(text); len(fields) > 0 && isPaddedFragment(fields[0]) {
		return false
	}

	if matched := envelopeShape.FindString(compactReportEnvelope(text)); matched != "" && looksLikeCiphertextEnvelope(matched) {
		return false
	}

	if compact := strings.Join(strings.Fields(text), ""); envelopeShape.MatchString(compact) && looksLikeCiphertextEnvelope(envelopeShape.FindString(compact)) {
		return false
	}

	splitNonce := splitNonceCutOffShape.FindStringSubmatch(strings.TrimSpace(tail))
	if splitNonce != nil && len(strings.Join(strings.Fields(splitNonce[1]), "")) == 16 {
		return false
	}

	cutOff := cutOffShape.FindStringSubmatch(strings.TrimRight(lineBreaks.ReplaceAllString(text, ""), " \t\"'`"))
	if cutOff == nil {
		return true
	}

	beforeClose, _, _ := strings.Cut(text, "]")
	return lettersOnly.MatchString(cutOff[1]) &&
		spacedComma.MatchString(beforeClose) &&
		!looksLikeRandomNonce(cutOff[1])
}

// validateNoEncryptedValues fails closed if any ciphertext remains outside the
// intentionally wrapped DEK after all supported fields have been restored.
// decryptVulnerabilityImages restores the image names a --scan-images report
// lists in summaryDetails.vulnerabilities.images, which the JSON printer copies
// from the encrypted image scan data. Every other field is kept as it is.
func (d *reportDecryptor) decryptVulnerabilityImages() error {
	summaryRaw, ok := d.report["summaryDetails"]
	if !ok || isJSONNull(summaryRaw) {
		return nil
	}
	summary, err := decodeObject(summaryRaw, "summaryDetails")
	if err != nil {
		return err
	}
	vulnerabilitiesRaw, ok := summary["vulnerabilities"]
	if !ok || isJSONNull(vulnerabilitiesRaw) {
		return nil
	}
	vulnerabilities, err := decodeObject(vulnerabilitiesRaw, "summaryDetails.vulnerabilities")
	if err != nil {
		return err
	}
	imagesRaw, ok := vulnerabilities["images"]
	if !ok || isJSONNull(imagesRaw) {
		return nil
	}
	var images []string
	if err := json.Unmarshal(imagesRaw, &images); err != nil {
		return fmt.Errorf("failed to parse summaryDetails.vulnerabilities.images: %w", err)
	}
	for i := range images {
		if images[i], err = decryptIfEncrypted(images[i], d.dek); err != nil {
			return fmt.Errorf("failed to decrypt summaryDetails.vulnerabilities.images: %w", err)
		}
	}
	if vulnerabilities["images"], err = json.Marshal(images); err != nil {
		return fmt.Errorf("failed to marshal summaryDetails.vulnerabilities.images: %w", err)
	}
	if summary["vulnerabilities"], err = json.Marshal(vulnerabilities); err != nil {
		return fmt.Errorf("failed to marshal summaryDetails.vulnerabilities: %w", err)
	}
	if d.report["summaryDetails"], err = json.Marshal(summary); err != nil {
		return fmt.Errorf("failed to marshal summaryDetails: %w", err)
	}
	return nil
}

// decryptSummaryControls restores control IDs and names wherever they appear:
// the summary/framework control map keys, each ControlSummary's controlID and
// name, associated control results, priority vectors, exception policies and
// exception audit entries. Fields unknown to this version are preserved.
func (d *reportDecryptor) decryptSummaryControls() error {
	summaryRaw, ok := d.report["summaryDetails"]
	if !ok || isJSONNull(summaryRaw) {
		return nil
	}
	summary, err := decodeObject(summaryRaw, "summaryDetails")
	if err != nil {
		return err
	}

	changed := false
	if controlsRaw, ok := summary["controls"]; ok && !isJSONNull(controlsRaw) {
		controls, err := d.decryptControlSummaries(controlsRaw, "summaryDetails.controls")
		if err != nil {
			return err
		}
		if summary["controls"], err = json.Marshal(controls); err != nil {
			return fmt.Errorf("failed to marshal summaryDetails.controls: %w", err)
		}
		changed = true
	}

	if frameworksRaw, ok := summary["frameworks"]; ok && !isJSONNull(frameworksRaw) {
		frameworks, err := decodeObjectArray(frameworksRaw, "summaryDetails.frameworks")
		if err != nil {
			return err
		}
		frameworksChanged := false
		for i := range frameworks {
			controlsRaw, ok := frameworks[i]["controls"]
			if !ok || isJSONNull(controlsRaw) {
				continue
			}
			context := fmt.Sprintf("summaryDetails.frameworks[%d].controls", i)
			controls, err := d.decryptControlSummaries(controlsRaw, context)
			if err != nil {
				return err
			}
			if frameworks[i]["controls"], err = json.Marshal(controls); err != nil {
				return fmt.Errorf("failed to marshal %s: %w", context, err)
			}
			frameworksChanged = true
		}
		if frameworksChanged {
			if summary["frameworks"], err = json.Marshal(frameworks); err != nil {
				return fmt.Errorf("failed to marshal summaryDetails.frameworks: %w", err)
			}
			changed = true
		}
	}

	if !changed {
		return nil
	}
	if d.report["summaryDetails"], err = json.Marshal(summary); err != nil {
		return fmt.Errorf("failed to marshal summaryDetails: %w", err)
	}
	return nil
}

func (d *reportDecryptor) decryptControlSummaries(raw json.RawMessage, context string) (rawObject, error) {
	controls, err := decodeObject(raw, context)
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(controls))
	for key := range controls {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	restored := make(rawObject, len(controls))
	for _, key := range keys {
		entryContext := fmt.Sprintf("%s[%q]", context, key)
		entry, err := decodeObject(controls[key], entryContext)
		if err != nil {
			return nil, err
		}
		for _, field := range []string{"controlID", "name"} {
			if err := d.decryptStringField(entry, field, entryContext+"."+field, decryptIfEncrypted); err != nil {
				return nil, err
			}
		}
		if vapRaw, ok := entry["vapEnforcement"]; ok && !isJSONNull(vapRaw) {
			vapContext := entryContext + ".vapEnforcement"
			vapEnforcement, err := decodeObject(vapRaw, vapContext)
			if err != nil {
				return nil, err
			}
			if err := d.decryptStringField(vapEnforcement, "policyName", vapContext+".policyName", decryptIfEncrypted); err != nil {
				return nil, err
			}
			if entry["vapEnforcement"], err = json.Marshal(vapEnforcement); err != nil {
				return nil, fmt.Errorf("failed to marshal %s: %w", vapContext, err)
			}
		}
		newKey, err := decryptIfEncrypted(key, d.dek)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt %s control ID key: %w", context, err)
		}
		if _, exists := restored[newKey]; exists {
			return nil, fmt.Errorf("%s entries restored to duplicate control ID %q", context, newKey)
		}
		restored[newKey], err = json.Marshal(entry)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal %s: %w", entryContext, err)
		}
	}
	return restored, nil
}

func (d *reportDecryptor) decryptPrioritizedControlIDs(prioritized rawObject, context string) error {
	vectorsRaw, ok := prioritized["priorityVector"]
	if !ok || isJSONNull(vectorsRaw) {
		return nil
	}
	vectors, err := decodeObjectArray(vectorsRaw, context+".priorityVector")
	if err != nil {
		return err
	}
	for i := range vectors {
		vectorRaw, ok := vectors[i]["vector"]
		if !ok || isJSONNull(vectorRaw) {
			continue
		}
		vectorContext := fmt.Sprintf("%s.priorityVector[%d].vector", context, i)
		entries, err := decodeObjectArray(vectorRaw, vectorContext)
		if err != nil {
			return err
		}
		for j := range entries {
			entryContext := fmt.Sprintf("%s[%d].controlID", vectorContext, j)
			if err := d.decryptStringField(entries[j], "controlID", entryContext, decryptIfEncrypted); err != nil {
				return err
			}
		}
		if vectors[i]["vector"], err = json.Marshal(entries); err != nil {
			return fmt.Errorf("failed to marshal %s: %w", vectorContext, err)
		}
	}
	if prioritized["priorityVector"], err = json.Marshal(vectors); err != nil {
		return fmt.Errorf("failed to marshal %s.priorityVector: %w", context, err)
	}
	return nil
}

func (d *reportDecryptor) validateNoEncryptedValues() error {
	data, err := json.Marshal(d.report)
	if err != nil {
		return fmt.Errorf("failed to validate decrypted report: %w", err)
	}

	var report any
	if err := json.Unmarshal(data, &report); err != nil {
		return fmt.Errorf("failed to validate decrypted report: %w", err)
	}
	if path, found := findEncryptedValue(report, nil); found {
		return fmt.Errorf("encrypted value remains at %s", path)
	}
	return nil
}

// findEncryptedValue recursively returns the path of the first ciphertext
// envelope while exempting the wrapped DEK required by report metadata.
func findEncryptedValue(value any, path []any) (string, bool) {
	if isWrappedDEKPath(path) {
		return "", false
	}

	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			childPath := append(append([]any(nil), path...), key)
			// A map keyed by encrypted values (namespace counts, for one)
			// keeps its ciphertext in the key.
			if hasReportCiphertext(key) {
				return formatReportPath(childPath), true
			}
			if encryptedPath, found := findEncryptedValue(child, childPath); found {
				return encryptedPath, true
			}
		}
	case []any:
		for i, child := range current {
			childPath := append(append([]any(nil), path...), i)
			if encryptedPath, found := findEncryptedValue(child, childPath); found {
				return encryptedPath, true
			}
		}
	case string:
		if hasReportCiphertext(current) {
			return formatReportPath(path), true
		}
	}

	return "", false
}

// isWrappedDEKPath matches the one allowed ciphertext location by structural
// JSON segments so dotted object keys cannot forge the exemption.
func isWrappedDEKPath(path []any) bool {
	if len(path) != 3 {
		return false
	}
	metadata, metadataOK := path[0].(string)
	encryptionMetadata, encryptionMetadataOK := path[1].(string)
	encryptedDEK, encryptedDEKOK := path[2].(string)
	return metadataOK && encryptionMetadataOK && encryptedDEKOK &&
		metadata == "metadata" &&
		encryptionMetadata == "encryptionMetadata" &&
		encryptedDEK == "encryptedDEK"
}

// formatReportPath renders structural path segments without treating dots in
// JSON keys as nesting separators.
func formatReportPath(path []any) string {
	var formatted strings.Builder
	formatted.WriteString("report")
	for _, segment := range path {
		switch segment := segment.(type) {
		case string:
			fmt.Fprintf(&formatted, "[%q]", segment)
		case int:
			fmt.Fprintf(&formatted, "[%d]", segment)
		}
	}
	return formatted.String()
}

// optionalString decodes a nullable optional string field with path context.
func optionalString(object rawObject, field, context string) (string, bool, error) {
	raw, ok := object[field]
	if !ok || isJSONNull(raw) {
		return "", false, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false, fmt.Errorf("failed to parse %s: %w", context, err)
	}
	return value, true, nil
}

// optionalObject decodes a nullable optional object field with path context.
func optionalObject(parent rawObject, field, context string) (rawObject, bool, error) {
	raw, ok := parent[field]
	if !ok || isJSONNull(raw) {
		return nil, false, nil
	}
	object, err := decodeObject(raw, context)
	if err != nil {
		return nil, false, err
	}
	return object, true, nil
}

// decodeObject parses a JSON object while rejecting null and non-object values.
func decodeObject(data []byte, context string) (rawObject, error) {
	var object rawObject
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", context, err)
	}
	if object == nil {
		return nil, fmt.Errorf("failed to parse %s: expected an object", context)
	}
	return object, nil
}

// decodeObjectArray parses a JSON array whose elements must be objects.
func decodeObjectArray(data []byte, context string) ([]rawObject, error) {
	var objects []rawObject
	if err := json.Unmarshal(data, &objects); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", context, err)
	}
	return objects, nil
}

// mergeKnownObject recursively overlays known object fields onto the original
// object. Arrays and scalars are replaced rather than merged element by
// element, which matches the currently supported string-array metadata and
// source fields. Unknown fields inside future arrays of objects would not be
// preserved by this helper.
// replacedNotMerged lists objects whose keys are themselves encrypted, such as
// the namespace counts in cluster metadata. Merging the decrypted object into
// the original would keep every ciphertext key next to its plaintext one, so
// the decrypted object replaces the original.
var replacedNotMerged = map[string]bool{"namespaceToNumberOfResources": true}

func mergeKnownObject(original, known rawObject, context string) (rawObject, error) {
	for key, knownValue := range known {
		originalValue, exists := original[key]
		if replacedNotMerged[key] || !exists || isJSONNull(originalValue) || isJSONNull(knownValue) {
			original[key] = knownValue
			continue
		}

		var originalObject rawObject
		var knownObject rawObject
		originalObjectErr := json.Unmarshal(originalValue, &originalObject)
		knownObjectErr := json.Unmarshal(knownValue, &knownObject)
		if originalObjectErr != nil || knownObjectErr != nil || originalObject == nil || knownObject == nil {
			original[key] = knownValue
			continue
		}

		merged, err := mergeKnownObject(originalObject, knownObject, context+"."+key)
		if err != nil {
			return nil, err
		}
		original[key], err = json.Marshal(merged)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal %s.%s: %w", context, key, err)
		}
	}

	return original, nil
}

// isJSONNull reports whether raw JSON contains a null value with optional
// surrounding whitespace.
func isJSONNull(data []byte) bool {
	return bytes.Equal(bytes.TrimSpace(data), []byte("null"))
}

// zeroBytes overwrites sensitive key material before its backing slice is
// released.
func zeroBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
