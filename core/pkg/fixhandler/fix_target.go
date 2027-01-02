package fixhandler

import (
	"fmt"
	"strings"
)

// manifestDocument pairs an editor's document with its position in the source.
type manifestDocument struct {
	sourceIndex    int
	identity       manifestIdentity
	object         map[string]any
	unsupportedErr string
}

type manifestIdentity struct {
	apiVersion, kind, namespace, name string
}

func manifestIdentityOf(obj map[string]any) manifestIdentity {
	var id manifestIdentity
	id.apiVersion, _ = obj["apiVersion"].(string)
	id.kind, _ = obj["kind"].(string)
	meta, _ := obj["metadata"].(map[string]any)
	id.name, _ = meta["name"].(string)
	if namespace := meta["namespace"]; namespace != nil {
		var ok bool
		id.namespace, ok = namespace.(string)
		if !ok {
			return manifestIdentity{}
		}
		// Scanned resources carry the namespace trimmed at load; the file keeps the padding.
		id.namespace = strings.TrimSpace(id.namespace)
	}
	return id
}

// verifyFixTargets checks the document indices used by the editor, before
// applying any changes to the file. A moved resource requires a fresh scan, and
// so does a field to remove, or an image a profile was checked against, that is
// no longer the scanned one.
func verifyFixTargets(fixes []ResourceFixInfo, documents []manifestDocument) error {
	counts := make(map[manifestIdentity]int, len(documents))
	for _, doc := range documents {
		counts[doc.identity]++
	}

	for _, fix := range fixes {
		index := fix.DocumentIndex
		var expected manifestIdentity
		if fix.Resource != nil {
			expected = manifestIdentityOf(fix.Resource.GetObject())
		}
		if expected.apiVersion == "" || expected.kind == "" || expected.name == "" {
			return fmt.Errorf("cannot verify resource identity at document index %d from the scan report; re-scan and use the new report", index)
		}
		if index < 0 || index >= len(documents) {
			return fmt.Errorf("document index %d no longer matches the scan report (expected kind %q, name %q, apiVersion %q, namespace %q); re-scan and use the new report",
				index, expected.kind, expected.name, expected.apiVersion, expected.namespace)
		}
		if documents[index].unsupportedErr != "" {
			return fmt.Errorf("%s", documents[index].unsupportedErr)
		}
		if documents[index].identity != expected {
			return fmt.Errorf("document index %d no longer matches the scan report (expected kind %q, name %q, apiVersion %q, namespace %q); re-scan and use the new report",
				index, expected.kind, expected.name, expected.apiVersion, expected.namespace)
		}
		if counts[expected] > 1 {
			return fmt.Errorf("resource %q at document index %d has a duplicate identity in the manifest; remove the duplicate, then re-scan and use the new report", expected.name, index)
		}
		if err := verifyRemovals(fix, documents[index].object); err != nil {
			return err
		}
		if err := verifyProfileImage(fix, documents[index].object); err != nil {
			return err
		}
	}
	return nil
}
