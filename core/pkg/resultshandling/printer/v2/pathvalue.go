package printer

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// pathSegment aliases the shared parser's segment so this package's existing
// spelling keeps working. The grammar lives in pathparse because the location
// resolver needs it too, and it cannot import this package: printer/v2 already
// imports locationresolver, so the dependency only runs one way.
type pathSegment = pathparse.Segment

func anyToString(v any) (string, bool) {
	return pathparse.AnyToString(v)
}

func normalizeForPathExtraction(obj map[string]any) map[string]any {
	return pathparse.NormalizeForPathExtraction(obj)
}

// extractValueAtPath is extractValue for an object that carries its own kind,
// as every scanned Kubernetes object does.
func extractValueAtPath(obj map[string]any, path string) (string, bool) {
	kind, _ := obj["kind"].(string)
	return extractValue(kind, obj, path)
}

// extractValue resolves path against obj and returns the value as text. A value
// the scan scrubbed reads as redactedValue (see maskScrubbed); nothing else is
// changed, so this is the variant for output where --show-secrets is set.
func extractValue(kind string, obj map[string]any, path string) (string, bool) {
	if len(obj) == 0 || path == "" {
		return "", false
	}
	// A malformed path resolves nothing. The nearest well-formed reading of it
	// is a real field, and returning that field's value would present it as
	// the value the rule pointed at.
	segments, err := pathparse.ParsePath(path)
	if err != nil || len(segments) == 0 {
		return "", false
	}
	cur, ok := resolveSegments(obj, segments)
	if !ok {
		return "", false
	}
	masked, _ := maskScrubbed(kind, segments, cur)
	return anyToString(masked)
}

// pathResolves reports whether path selects something in obj, without reading
// the value. It is for callers that only need to know the field exists.
func pathResolves(obj map[string]any, path string) bool {
	if len(obj) == 0 || path == "" {
		return false
	}
	segments, err := pathparse.ParsePath(path)
	if err != nil || len(segments) == 0 {
		return false
	}
	_, ok := resolveSegments(obj, segments)
	return ok
}

// extractRedactedValueAtPath is extractValueAtPath for output that must not
// carry credentials: the path itself is checked with isSensitivePath, and when
// it selects an object or list, every credential-shaped descendant is replaced
// with redactedValue before the value is serialized. Checking only the path a
// rule named is not enough when that path is an ancestor - spec.volumes[0]
// is not sensitive, but a field below it can be.
func extractRedactedValueAtPath(kind string, obj map[string]any, path string) (string, bool) {
	if len(obj) == 0 || path == "" {
		return "", false
	}
	segments, err := pathparse.ParsePath(path)
	if err != nil || len(segments) == 0 {
		return "", false
	}
	sensitive := isSensitiveSegments(kind, segments)
	if sensitive && !terminalReferencePath(kind, segments) {
		return "", false
	}
	cur, ok := resolveSegments(obj, segments)
	if !ok {
		return "", false
	}
	if sensitive && !isSupportedReferenceValue(kind, segments, cur) {
		return "", false
	}
	// A path naming one element of args or command reads a single string, but
	// whether that string is a credential can depend on the element before it
	// ("--token" followed by its value), so it is redacted in the context of its
	// list.
	if last := segments[len(segments)-1]; last.Index >= 0 && isCommandLineSegment(last) {
		parent := slices.Clone(segments)
		parent[len(parent)-1].Index = -1
		if list, found := resolveSegments(obj, parent); found {
			if args, isList := list.([]any); isList && last.Index < len(args) {
				cur = redactCommandLine(args)[last.Index]
			}
		}
	}
	return anyToString(redactSensitiveDescendants(kind, segments, cur))
}

// scrubbedPlaceholder is the text the scan writes over the contents of Secret
// and ConfigMap data and over container environment variable values before any
// output is built. The original is gone by then, so a path that resolves to it
// has no value to show, and printing the placeholder would present it as the
// field's real value. The literal is repeated here, and not imported, so the
// printer does not depend on the scan code that writes it.
const scrubbedPlaceholder = "XXXXXX"

// isScrubbedLocation reports whether the scan writes scrubbedPlaceholder at the
// field that segments select within an object of the given kind. The text alone
// is not enough to call a value scrubbed: an annotation, a label or an image
// can hold it too, and that is a genuine value that must be shown. The places
// are the ones the scan scrubs:
//   - every entry of a Secret's data and stringData;
//   - every entry of a ConfigMap's data and binaryData;
//   - the value of a container, init container or ephemeral container
//     environment variable, at the PodSpec location of the kind: spec for a
//     Pod, spec.template.spec for a Deployment, and so on (podSpecPrefixes).
//
// The environment variable has to sit at that exact location. The scan finds a
// pod's containers by the kind's PodSpec path, so a field that only ends in
// containers[N].env[N].value, such as a custom resource's
// spec.history.containers[0].env[0].value, is not scrubbed and holds a genuine
// value. A kind that podSpecPrefixes does not list is left unmasked.
func isScrubbedLocation(kind string, segments []pathSegment) bool {
	switch kind {
	case "Secret":
		return len(segments) >= 2 && (segments[0].Key == "data" || segments[0].Key == "stringData")
	case "ConfigMap":
		return len(segments) >= 2 && (segments[0].Key == "data" || segments[0].Key == "binaryData")
	}
	prefix, ok := podSpecPrefixes[kind]
	if !ok || len(segments) != len(prefix)+3 || !equalParentPath(segments[:len(prefix)], prefix) {
		return false
	}
	switch containers := segments[len(prefix)]; containers.Key {
	case "containers", "initContainers", "ephemeralContainers":
		return containers.Index >= 0 && isContainerEnvValue(segments)
	}
	return false
}

// maskScrubbed returns v with each scrubbedPlaceholder that the scan wrote
// replaced by redactedValue, so evidence reads "[redacted]" where a value was
// removed, and reports whether it changed anything. segments is where v sits in
// the object of the given kind. It applies with --show-secrets too: that flag
// cannot bring back a value the scan has already removed.
//
// The object belongs to the scan, so it is never modified. A subtree with
// nothing to mask is returned as it is, not copied, so a path that selects a
// large subtree costs a read of it and no allocation unless something changes.
func maskScrubbed(kind string, segments []pathSegment, v any) (any, bool) {
	switch val := v.(type) {
	case string:
		if val == scrubbedPlaceholder && isScrubbedLocation(kind, segments) {
			return redactedValue, true
		}
		return v, false
	case map[string]any:
		var out map[string]any
		for key, child := range val {
			childPath := append(slices.Clone(segments), pathSegment{Key: key, Index: -1})
			masked, changed := maskScrubbed(kind, childPath, child)
			if !changed {
				continue
			}
			if out == nil {
				out = maps.Clone(val)
			}
			out[key] = masked
		}
		if out == nil {
			return v, false
		}
		return out, true
	case []any:
		var out []any
		for i, child := range val {
			childPath := slices.Clone(segments)
			if last := len(childPath) - 1; last >= 0 && childPath[last].Index < 0 {
				childPath[last].Index = i
			} else {
				childPath = append(childPath, pathSegment{Index: i})
			}
			masked, changed := maskScrubbed(kind, childPath, child)
			if !changed {
				continue
			}
			if out == nil {
				out = slices.Clone(val)
			}
			out[i] = masked
		}
		if out == nil {
			return v, false
		}
		return out, true
	default:
		return v, false
	}
}

// isCommandLineSegment reports whether a path segment names a container's args
// or command: the fields that hold a command line, where a credential is
// written into the value ("--<name>=<value>") rather than under a field named
// for it.
func isCommandLineSegment(seg pathSegment) bool {
	return seg.Key == "args" || seg.Key == "command"
}

// credentialFlagName reports whether a command-line flag or KEY=VALUE key
// names a credential. It reads the name the way isSensitiveSegments reads a
// field name: separators and leading dashes are dropped, so --db-url, -token
// and API_KEY all classify like dbUrl, token and apiKey.
func credentialFlagName(flag string) bool {
	name := normalizeFieldName(strings.TrimLeft(flag, "-"))
	if name == "" {
		return false
	}
	for _, pattern := range secretFieldPatterns {
		if strings.Contains(name, pattern) {
			return true
		}
	}
	return false
}

// redactCommandLine returns a copy of an args or command list with credential
// values replaced by redactedValue. Field-name redaction cannot see these: the
// list elements have no names, and the credential is inside the string.
//
// Four spellings are covered:
//   - "--<credential>=<value>" (or KEY=VALUE): the part after the first "="
//     is replaced when the part before it names a credential.
//   - "--<flag>=<name>=<value>", as in "--env=KEY=VALUE" or helm's
//     "--set=a=1,b=2": when the outer flag is not a credential, each
//     assignment in its value is checked the same way, so the credential
//     inside is replaced and the rest of the argument is kept.
//   - "--<credential> <value>" written as one element: the value is replaced.
//   - "--<credential>", "<value>" as two elements: the element after a
//     credential flag with no value of its own is replaced.
//
// A password in a URL ("scheme://user:<password>@host") is replaced wherever it
// appears.
//
// The element after a bare credential flag is masked even when it starts with
// "-", because a value can ("--password", "-secret") and the two readings cannot
// be told apart. That element is then still read as a flag in its own right, so
// the one after it is masked too. The cost is that a credential-named flag
// that takes no value hides the flag that follows it.
//
// It does not parse shell, so a credential inside a larger string such as a
// "sh -c" script is not recognised, and it only knows a credential by its name,
// so an opaque value under a flag that is not named like one is not hidden.
func redactCommandLine(args []any) []any {
	out := make([]any, len(args))
	copy(out, args)
	// masked marks an element already replaced whole as the value of the flag
	// before it. It must not be rewritten from its own text afterwards:
	// "--token", "a=b" would otherwise have its mask overwritten with "a=b".
	masked := make([]bool, len(args))
	for i, arg := range args {
		s, ok := arg.(string)
		if !ok {
			continue
		}
		if !masked[i] {
			out[i] = redactArgument(s)
		}
		if i+1 < len(args) && isBareCredentialFlag(s) {
			if _, isString := args[i+1].(string); isString {
				out[i+1] = redactedValue
				masked[i+1] = true
			}
		}
	}
	return out
}

// isBareCredentialFlag reports whether s is a credential-named flag that has no
// value of its own, so the next element is its value.
func isBareCredentialFlag(s string) bool {
	return strings.HasPrefix(s, "-") &&
		!strings.ContainsAny(s, "= \t") &&
		credentialFlagName(s)
}

// urlPassword matches a URL's "user:password@" up to the last "@" of its
// authority. The password may itself contain "@" ("jane:p@ssword@host"), so it
// is matched greedily and the match ends at the last "@" before the authority
// ends. The authority ends at "/", "?" or "#", which the password therefore
// cannot cross: an "@" in a path or query is not part of the user information.
var urlPassword = regexp.MustCompile(`(://[^/?#\s:@]*:)[^/?#\s]+@`)

// redactArgument masks a credential inside a single argument.
func redactArgument(s string) string {
	s = urlPassword.ReplaceAllString(s, "${1}"+redactedValue+"@")

	// "--flag value" written as one element. The space comes before any "=", so
	// the first "=" belongs to the value, not to the flag.
	if strings.HasPrefix(s, "-") {
		sp := strings.IndexAny(s, " \t")
		eq := strings.Index(s, "=")
		if sp > 0 && (eq < 0 || sp < eq) {
			flag, value := s[:sp], strings.TrimLeft(s[sp:], " \t")
			if credentialFlagName(flag) {
				return flag + " " + redactedValue
			}
			return flag + " " + redactAssignment(value)
		}
	}
	if strings.Index(s, "=") > 0 {
		return redactAssignment(s)
	}
	return s
}

// redactAssignment masks the credential in a "name=value" string. When the
// name is a credential the whole value goes. Otherwise the value may itself
// hold assignments ("--env=KEY=VALUE", "--set=a=1,b=2"), so each comma-separated
// part is checked in turn and only a credential-named one is replaced.
// Every recursive call is on a strictly shorter string, so it terminates.
func redactAssignment(s string) string {
	eq := strings.Index(s, "=")
	if eq <= 0 {
		return s
	}
	name, value := s[:eq], s[eq+1:]
	if credentialFlagName(name) {
		return name + "=" + redactedValue
	}
	if !strings.Contains(value, "=") {
		return s
	}
	parts := strings.Split(value, ",")
	for i, part := range parts {
		parts[i] = redactAssignment(part)
	}
	return name + "=" + strings.Join(parts, ",")
}

// redactSensitiveDescendants returns a copy of v, the value found at segments,
// with each descendant that isSensitiveSegments flags replaced by
// redactedValue. Descendant paths are built as segments, in the same shape
// pathparse produces, so the classifier sees exactly the path a rule would
// have to name to reach that field directly: a list element sets the index of
// the segment that holds the list ("volumes" becomes "volumes[0]"), and a map
// entry appends a new segment. Values that are neither maps nor lists are
// returned as they are.
func redactSensitiveDescendants(kind string, segments []pathSegment, v any) any {
	// A reference field's contents are fully governed by its shape: the
	// sanitizer redacts everything the schema does not cover, and the shape
	// admits no credential-shaped key, so there is nothing below for the
	// descendant walk to redact.
	if shape, ok := referenceShapeFor(kind, segments); ok {
		return sanitizeReferenceValue(shape, v)
	}
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for key, child := range val {
			childPath := append(slices.Clone(segments), pathSegment{Key: key, Index: -1})
			if isSensitiveSegments(kind, childPath) && !isSupportedReferenceValue(kind, childPath, child) {
				out[key] = redactedValue
				continue
			}
			out[key] = redactSensitiveDescendants(kind, childPath, child)
		}
		return out
	case []any:
		if last := len(segments) - 1; last >= 0 && segments[last].Index < 0 && isCommandLineSegment(segments[last]) {
			val = redactCommandLine(val)
		}
		out := make([]any, len(val))
		for i, child := range val {
			childPath := slices.Clone(segments)
			if last := len(childPath) - 1; last >= 0 && childPath[last].Index < 0 {
				childPath[last].Index = i
			} else {
				// A list inside a list has no spelling in the path grammar;
				// its elements are classified by the keys below them.
				childPath = append(childPath, pathSegment{Index: i})
			}
			if isSensitiveSegments(kind, childPath) && !isSupportedReferenceValue(kind, childPath, child) {
				out[i] = redactedValue
				continue
			}
			out[i] = redactSensitiveDescendants(kind, childPath, child)
		}
		return out
	case string:
		// The scrub is applied in this traversal and not in a second one, so a
		// path that selects a large subtree is read and copied once.
		if val == scrubbedPlaceholder && isScrubbedLocation(kind, segments) {
			return redactedValue
		}
		return v
	default:
		return v
	}
}

// resolveSegments walks obj along segments and returns the value found there.
func resolveSegments(obj map[string]any, segments []pathSegment) (any, bool) {
	return pathparse.ResolveSegments(obj, segments)
}

// indexList returns the element at index i of a slice.
func indexList(v any, i int) (any, bool) {
	return pathparse.IndexList(v, i)
}

// secretFieldPatterns lists normalized field-name substrings that mark a
// path's value as secret-shaped regardless of resource kind. This mirrors
// anonymizer.isSensitiveEnvName's pattern list in core/pkg/anonymizer -
// intentionally not imported from there, since anonymizer imports
// resultshandling, which imports this package, and importing anonymizer
// here would create an import cycle.
var secretFieldPatterns = []string{
	"password", "passwd", "pwd",
	"secret",
	"token",
	"apikey",
	"accesskey",
	"privatekey",
	"credential",
	"databaseurl", "dburl",
	"redisurl",
	"mongouri", "mongodburi",
	"dsn",
	"connectionstring",
}

// podSpecPrefixes maps each built-in kind whose schema carries a PodSpec to
// the exact parent segments that precede a PodSpec field on that kind. The
// prefix is spelled out per kind rather than matched as a trailing "spec",
// because this is a redaction boundary: the scanner reads manifests directly,
// without API schema admission, so a document is free to nest an arbitrary
// spec. anywhere and a suffix match would read that as the PodSpec.
var podSpecPrefixes = map[string][]parentSegment{
	"Pod":                   mapPath("spec"),
	"Deployment":            mapPath("spec", "template", "spec"),
	"StatefulSet":           mapPath("spec", "template", "spec"),
	"DaemonSet":             mapPath("spec", "template", "spec"),
	"ReplicaSet":            mapPath("spec", "template", "spec"),
	"ReplicationController": mapPath("spec", "template", "spec"),
	"Job":                   mapPath("spec", "template", "spec"),
	"CronJob":               mapPath("spec", "jobTemplate", "spec", "template", "spec"),
}

// parentSegment is one segment of a safe field's canonical parent path, with
// whether the Kubernetes schema defines that segment as a list.
//
// The shape has to be part of the match, not just the key. pathparse.ParsePath records
// an index only for a bracketed segment, and extractValueAtPath walks an
// unindexed segment straight through a map - so spec.volumes.secret.secretName
// resolves against a manifest that happens to carry an object named "volumes",
// even though PodSpec.volumes is a list and that path is not
// SecretVolumeSource.secretName at all. Matching on keys alone would hand that
// object-shaped path the list-shaped path's exception and let its value out
// through failedPathValues.
type parentSegment struct {
	key string
	// list requires this segment to be indexed ("volumes[0]"). A schema list
	// reached without an index, or a schema map reached with one, is not the
	// documented location and is redacted.
	list bool
}

// mapPath builds a parent path whose segments are all plain maps.
func mapPath(keys ...string) []parentSegment {
	segments := make([]parentSegment, len(keys))
	for i, key := range keys {
		segments[i] = parentSegment{key: key}
	}
	return segments
}

// safeFieldRule scopes a safe-field exception to one documented Kubernetes
// location. A rule matches a field's parent path in full, never as a suffix,
// so the exception covers exactly the canonical location and nothing that
// merely ends the same way.
//
// onPodSpec anchors a rule to every kind in podSpecPrefixes: the canonical
// parent path is that kind's prefix followed by podSpecParents, which is empty
// for a field sitting directly on the PodSpec. Otherwise the rule applies to
// kinds at exactly parents, where an empty parents means the object root.
type safeFieldRule struct {
	onPodSpec      bool
	podSpecParents []parentSegment

	kinds   []string
	parents []parentSegment

	// ancestorOnly marks a reference object or list whose name excuses paths
	// below it. A value stored directly at the field is excused only when its
	// contents match the field's shape: supported reference fields print, and
	// anything else - a scalar, an unexpected field, an off-schema list - stays
	// redacted.
	ancestorOnly bool

	// shape constrains what a value at an ancestorOnly field may contain. Only
	// the listed keys are recognized reference content; anything else - an
	// unexpected field such as "raw", or a list where the schema defines an
	// object - is redacted rather than printed, because a manifest the API
	// schema would reject can still reach the printer after a load error.
	shape referenceShape
}

// referenceShape is the Kubernetes API content allowed at a terminal reference
// field, keyed by normalized field name.
type referenceShape struct {
	// objectKeys are the field names a reference object may carry. A nil
	// objectKeys means the field holds a list, not an object.
	objectKeys []string
	// listKeys are the field names each element of a reference list may carry.
	// A nil listKeys means the field holds an object, not a list.
	listKeys []string
	// hasItems marks the "items" field of a projected or volume secret source
	// as a list of KeyToPath entries (key, path, mode, user).
	hasItems bool
}

// keyToPathKeys are the normalized field names of a KeyToPath entry, the
// items of a SecretProjection or SecretVolumeSource.
var keyToPathKeys = []string{"key", "path", "mode", "user"}

// localObjectReferenceShape is a LocalObjectReference: the secretRef of the
// pod and PersistentVolume volume sources, and the entries of imagePullSecrets.
var localObjectReferenceShape = referenceShape{objectKeys: []string{"name"}}

// secretEnvSourceShape is a SecretEnvSource: the secretRef of an envFrom entry.
var secretEnvSourceShape = referenceShape{objectKeys: []string{"name", "optional"}}

// secretKeySelectorShape is a SecretKeySelector: the secretKeyRef of a container
// env valueFrom.
var secretKeySelectorShape = referenceShape{objectKeys: []string{"name", "key", "optional"}}

// secretReferenceShape is a SecretReference: the secretRef of a CSI volume
// source.
var secretReferenceShape = referenceShape{objectKeys: []string{"name", "namespace"}}

// objectReferenceListShape is the entries of ServiceAccount.secrets, an
// ObjectReference list.
var objectReferenceListShape = referenceShape{listKeys: []string{"name", "namespace", "kind", "uid", "apiversion", "resourceversion", "fieldpath"}}

// secretVolumeSourceShape is a SecretVolumeSource: a pod volume's secret field.
var secretVolumeSourceShape = referenceShape{
	objectKeys: []string{"secretname", "items", "defaultmode", "optional", "defaultuser"},
	hasItems:   true,
}

// secretProjectionShape is a SecretProjection: the secret field of a projected
// volume source.
var secretProjectionShape = referenceShape{
	objectKeys: []string{"name", "items", "optional"},
	hasItems:   true,
}

// localObjectReferenceListShape is the entries of PodSpec.imagePullSecrets and
// ServiceAccount.imagePullSecrets, a LocalObjectReference list.
var localObjectReferenceListShape = referenceShape{listKeys: []string{"name"}}

// safeFieldRules lists Kubernetes API fields whose names match a
// secretFieldPatterns substring but which do not themselves hold a
// credential. Each is keyed by its normalized name and scoped to where that
// field genuinely exists, because the exception is a statement about a
// specific API field and not about a field name: a CRD is free to define
// spec.serviceAccountToken as an actual credential, and excusing it on the
// strength of its name alone would reopen the very kind-blind hole this file
// exists to close. Anything outside these locations - a custom resource, or a
// core kind carrying the name somewhere its schema does not define it - falls
// through to the pattern match below and is redacted. Each location is the
// field's full canonical parent path, so an off-schema path on a built-in kind
// (Pod spec.extension.spec.automountServiceAccountToken, say) fails closed.
//
// A word-boundary-aware match (splitting at camelCase/snake_case/kebab-case
// boundaries and requiring whole-word membership) was considered instead of
// scoping, but it cannot separate these at all: "Token" and "Secret" are
// complete, genuine words in each of them, not substring artifacts spanning
// two unrelated words. The distinction is semantic - a field naming or
// describing a credential versus a field holding one - so it is drawn by
// location, which is where that meaning actually lives.
func podSpecContainerRules(shape referenceShape, tail ...parentSegment) []safeFieldRule {
	rules := make([]safeFieldRule, 0, 3)
	for _, containerField := range []string{"containers", "initContainers", "ephemeralContainers"} {
		parents := make([]parentSegment, 0, 1+len(tail))
		parents = append(parents, parentSegment{key: containerField, list: true})
		parents = append(parents, tail...)
		rules = append(rules, safeFieldRule{onPodSpec: true, podSpecParents: parents, ancestorOnly: true, shape: shape})
	}
	return rules
}

func podSpecVolumeSourceRules(shape referenceShape, sources ...string) []safeFieldRule {
	rules := make([]safeFieldRule, 0, len(sources))
	for _, source := range sources {
		rules = append(rules, safeFieldRule{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: source},
		}, ancestorOnly: true, shape: shape})
	}
	return rules
}

func persistentVolumeSecretRefRules(shape referenceShape, sources ...string) []safeFieldRule {
	rules := make([]safeFieldRule, 0, len(sources))
	for _, source := range sources {
		rules = append(rules, safeFieldRule{
			kinds:        []string{"PersistentVolume"},
			parents:      []parentSegment{{key: "spec"}, {key: source}},
			ancestorOnly: true,
			shape:        shape,
		})
	}
	return rules
}

func secretRefRules() []safeFieldRule {
	sources := []string{"cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos"}
	rules := podSpecContainerRules(secretEnvSourceShape, parentSegment{key: "envFrom", list: true})
	rules = append(rules, podSpecVolumeSourceRules(localObjectReferenceShape, sources...)...)
	return append(rules, persistentVolumeSecretRefRules(localObjectReferenceShape, sources...)...)
}

func persistentVolumeCSISecretRefRule() safeFieldRule {
	return safeFieldRule{
		kinds:        []string{"PersistentVolume"},
		parents:      mapPath("spec", "csi"),
		ancestorOnly: true,
		shape:        secretReferenceShape,
	}
}

var safeFieldRules = map[string][]safeFieldRule{
	// A boolean toggle on PodSpec, and on ServiceAccount as the default for
	// pods using it - not token content either way.
	"automountserviceaccounttoken": {
		{onPodSpec: true},
		{kinds: []string{"ServiceAccount"}},
	},
	// A projected volume source's configuration block
	// (ServiceAccountTokenProjection). It describes a token the kubelet will
	// mint at mount time; the block itself carries no credential.
	"serviceaccounttoken": {
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "projected"}, {key: "sources", list: true},
		}},
	},
	// That block's requested lifetime, a number of seconds.
	"tokenexpirationseconds": {
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "projected"}, {key: "sources", list: true}, {key: "serviceAccountToken"},
		}},
	},
	// A reference to a Secret by name (SecretVolumeSource, and Ingress TLS).
	// The referenced object holds the sensitive value, and that object is
	// redacted separately by kind ("Secret").
	"secretname": {
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "secret"},
		}},
		{kinds: []string{"Ingress"}, parents: []parentSegment{
			{key: "spec"}, {key: "tls", list: true},
		}},
	},
	// Secret reference objects name or select a Secret; the Secret content
	// itself is redacted separately by kind ("Secret").
	"secretkeyref": podSpecContainerRules(
		secretKeySelectorShape,
		parentSegment{key: "env", list: true},
		parentSegment{key: "valueFrom"},
	),
	"secretref": secretRefRules(),
	"secret": {
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true},
		}, ancestorOnly: true, shape: secretVolumeSourceShape},
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "projected"}, {key: "sources", list: true},
		}, ancestorOnly: true, shape: secretProjectionShape},
	},
	"controllerpublishsecretref": {persistentVolumeCSISecretRefRule()},
	"controllerexpandsecretref":  {persistentVolumeCSISecretRefRule()},
	"nodepublishsecretref": {
		{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "csi"},
		}, ancestorOnly: true, shape: secretReferenceShape},
		persistentVolumeCSISecretRefRule(),
	},
	"nodestagesecretref":  {persistentVolumeCSISecretRefRule()},
	"nodeexpandsecretref": {persistentVolumeCSISecretRefRule()},
	"imagepullsecrets": {
		{onPodSpec: true, ancestorOnly: true, shape: localObjectReferenceListShape},
		{kinds: []string{"ServiceAccount"}, ancestorOnly: true, shape: localObjectReferenceListShape},
	},
	"secrets": {
		{kinds: []string{"ServiceAccount"}, ancestorOnly: true, shape: objectReferenceListShape},
	},
}

// normalizeFieldName lowercases a path segment's key and strips separators, so
// API_KEY, api-key, and apiKey all normalize to the same form.
func normalizeFieldName(key string) string {
	name := strings.ToLower(key)
	for _, sep := range []string{"_", "-", ".", " "} {
		name = strings.ReplaceAll(name, sep, "")
	}
	return name
}

// equalParentPath reports whether parents is exactly want, segment for
// segment, in both key and shape. Comparing the whole path rather than its
// tail is what keeps an exception pinned to the schema location it was written
// for; comparing the shape is what stops an object-shaped path from borrowing
// a list-shaped path's exception.
//
// A segment pathparse.ParsePath could not read an index from - "volumes[container_ndx]",
// an unsubstituted rule placeholder - carries index -1 and so reads as
// unindexed, failing a list segment's match. That is the safe direction: an
// unresolvable path is redacted rather than excused.
func equalParentPath(parents []pathSegment, want []parentSegment) bool {
	if len(parents) != len(want) {
		return false
	}
	for i := range want {
		if !strings.EqualFold(parents[i].Key, want[i].key) {
			return false
		}
		if want[i].list != (parents[i].Index >= 0) {
			return false
		}
	}
	return true
}

// ruleMatches reports whether kind and parents place rule at the documented
// location.
func ruleMatches(kind string, parents []pathSegment, rule safeFieldRule) bool {
	if rule.onPodSpec {
		prefix, ok := podSpecPrefixes[kind]
		if !ok {
			return false
		}
		canonical := make([]parentSegment, 0, len(prefix)+len(rule.podSpecParents))
		canonical = append(canonical, prefix...)
		canonical = append(canonical, rule.podSpecParents...)
		return equalParentPath(parents, canonical)
	}
	return slices.Contains(rule.kinds, kind) && equalParentPath(parents, rule.parents)
}

// matchesSafeField reports whether kind, and the parents of a field named
// name, place that field at one of the documented locations in
// safeFieldRules. A kind absent from podSpecPrefixes never matches an
// onPodSpec rule, and a built-in kind matches only on its own canonical path,
// so anything off-schema falls through and is redacted. terminal is true when
// name is the final path segment; ancestorOnly rules then do not match, so a
// value stored directly at a reference field stays redacted.
func matchesSafeField(kind, name string, parents []pathSegment, terminal bool) bool {
	for _, rule := range safeFieldRules[name] {
		if terminal && rule.ancestorOnly {
			continue
		}
		if ruleMatches(kind, parents, rule) {
			return true
		}
	}
	return false
}

// terminalReferencePath reports whether segments select a reference field at
// its own terminal position, governed by an ancestorOnly rule. Such a field
// excuses paths below it, but a scalar stored directly there must stay hidden.
func terminalReferencePath(kind string, segments []pathSegment) bool {
	if len(segments) == 0 {
		return false
	}
	last := len(segments) - 1
	name := normalizeFieldName(segments[last].Key)
	return matchesSafeField(kind, name, segments[:last], false) &&
		!matchesSafeField(kind, name, segments[:last], true)
}

// referenceShapeFor returns the content shape of the reference field at
// segments' terminal position. It reports false when segments do not select a
// terminal reference location.
func referenceShapeFor(kind string, segments []pathSegment) (referenceShape, bool) {
	if !terminalReferencePath(kind, segments) {
		return referenceShape{}, false
	}
	last := len(segments) - 1
	name := normalizeFieldName(segments[last].Key)
	for _, rule := range safeFieldRules[name] {
		if rule.ancestorOnly && ruleMatches(kind, segments[:last], rule) {
			return rule.shape, true
		}
	}
	return referenceShape{}, false
}

// isSupportedReferenceValue reports whether v is a map or list - not a scalar -
// of the kind the reference field at segments holds. What the map or list
// contains is checked separately by sanitizeReferenceValue, which redacts
// whatever the shape does not cover.
func isSupportedReferenceValue(kind string, segments []pathSegment, v any) bool {
	shape, ok := referenceShapeFor(kind, segments)
	if !ok {
		return false
	}
	switch v.(type) {
	case map[string]any:
		return shape.listKeys == nil
	case []any:
		return shape.objectKeys == nil
	default:
		return false
	}
}

// sanitizeReferenceValue returns v with every value that is not supported
// reference content at segments replaced by redactedValue. The scanner reads
// manifests without API schema admission, so a document the schema would reject
// can still reach the printer; an unexpected field - "raw", or a list where
// the schema defines an object - must not print in plaintext.
func sanitizeReferenceValue(shape referenceShape, v any) any {
	switch val := v.(type) {
	case map[string]any:
		if shape.listKeys != nil {
			return redactedValue
		}
		out := make(map[string]any, len(val))
		for key, child := range val {
			name := normalizeFieldName(key)
			switch {
			case shape.hasItems && name == "items":
				out[key] = sanitizeKeyToPathList(child)
			case slices.Contains(shape.objectKeys, name) && isScalarValue(child):
				out[key] = child
			default:
				out[key] = redactedValue
			}
		}
		return out
	case []any:
		if shape.objectKeys != nil {
			return redactedValue
		}
		out := make([]any, len(val))
		for i, element := range val {
			out[i] = sanitizeReferenceElement(shape, element)
		}
		return out
	default:
		return redactedValue
	}
}

// sanitizeReferenceElement redacts the fields of one reference-list element
// that the shape does not cover.
func sanitizeReferenceElement(shape referenceShape, v any) any {
	entry, ok := v.(map[string]any)
	if !ok {
		return redactedValue
	}
	out := make(map[string]any, len(entry))
	for key, child := range entry {
		if slices.Contains(shape.listKeys, normalizeFieldName(key)) && isScalarValue(child) {
			out[key] = child
		} else {
			out[key] = redactedValue
		}
	}
	return out
}

// sanitizeKeyToPathList redacts the entries of a secret source's "items" field
// that are not KeyToPath maps of scalar fields.
func sanitizeKeyToPathList(v any) any {
	list, ok := v.([]any)
	if !ok {
		return redactedValue
	}
	out := make([]any, len(list))
	for i, element := range list {
		entry, ok := element.(map[string]any)
		if !ok {
			out[i] = redactedValue
			continue
		}
		item := make(map[string]any, len(entry))
		for key, child := range entry {
			if slices.Contains(keyToPathKeys, normalizeFieldName(key)) && isScalarValue(child) {
				item[key] = child
			} else {
				item[key] = redactedValue
			}
		}
		out[i] = item
	}
	return out
}

// isScalarValue reports whether v is a JSON scalar: a string, number, boolean
// or null. A map or list stored under a reference field's own name is
// off-schema and is redacted.
func isScalarValue(v any) bool {
	switch v.(type) {
	case nil, bool, string, float64, float32, int, int32, int64, uint, uint32, uint64:
		return true
	default:
		return false
	}
}

// hasSecretShapedFieldName reports whether path's final segment looks like a
// credential field name (e.g. "apiKey", "db_password", "clientSecret"). The
// match itself is kind-independent - a hardcoded secret can live in a plain
// field on any resource - but kind is still consulted, to place a field
// against safeFieldRules before concluding it is credential-shaped. An
// ancestor that names a credential container (e.g. "credentials" in
// "spec.credentials.raw") also makes the path sensitive, unless that ancestor
// itself is a safe field such as a Kubernetes reference object. This only
// looks at the field names in the path itself: it does not correlate a generic
// field (e.g. a container env var's "value") with a sibling field that names
// it (e.g. that same env var's "name"), which is a separate, harder problem
// left out of scope here.
func hasSecretShapedFieldName(kind string, segments []pathSegment) bool {
	if len(segments) == 0 {
		return false
	}
	last := len(segments) - 1
	if matchesSafeField(kind, normalizeFieldName(segments[last].Key), segments[:last], true) {
		return false
	}
	for i := range segments {
		name := normalizeFieldName(segments[i].Key)
		if i < last && matchesSafeField(kind, name, segments[:i], false) {
			continue
		}
		for _, pattern := range secretFieldPatterns {
			if strings.Contains(name, pattern) {
				return true
			}
		}
	}
	return false
}

// isSensitivePath reports whether a path targets a field whose value must
// not be surfaced in scan output unless --show-secrets is set. Three
// separate cases are covered:
//   - Secret data and stringData contain credentials that are base64-encoded
//     (or plaintext) and must never be printed regardless of what the
//     existing redaction in updateResults has done.
//   - Container env[N].value holds the C-0012 plaintext credentials, which
//     live on the workload rather than on a Secret.
//   - Beyond those kind- and shape-specific cases, any path whose field name
//     or ancestor looks like a credential is masked regardless of kind, since
//     a hardcoded secret can live in a plain field on any resource - a
//     ConfigMap entry named apiKey, a CRD's spec.auth.token, or a nested
//     spec.credentials.raw object, and so on.
func isSensitivePath(kind, path string) bool {
	// Sensitivity is decided on the parsed path, the same grammar
	// extractValueAtPath resolves with. Classifying from the raw string instead
	// lets the two disagree about what a path means, and a field the classifier
	// does not recognise but extraction does resolve is a value printed in the
	// clear.
	segments, err := pathparse.ParsePath(path)
	if err != nil {
		// A path that cannot be read cannot be cleared. Extraction refuses it
		// too, so no resource value is at stake here, but a fix path's value
		// comes from the rule rather than the resource and is printed without
		// extraction - so it is hidden rather than shown on a guess.
		return true
	}
	return isSensitiveSegments(kind, segments)
}

// isSensitiveSegments is isSensitivePath on an already parsed path.
func isSensitiveSegments(kind string, segments []pathSegment) bool {
	// Everything under a Secret's data or stringData is sensitive, whatever the
	// individual key happens to be called. Deciding that on the first segment
	// covers a bracketed key: "data[username]" holds Secret content exactly as
	// "data.password" does, but it does not start with "data." and its own name
	// is not credential-shaped, so a prefix test let it through.
	if kind == "Secret" && len(segments) > 0 &&
		(segments[0].Key == "data" || segments[0].Key == "stringData") {
		return true
	}
	// C-0012 plaintext credentials live on container env .value, not Secret.data.
	if isContainerEnvValue(segments) {
		return true
	}
	return hasSecretShapedFieldName(kind, segments)
}

// isContainerEnvValue reports whether segments select the value of a container
// environment variable - the C-0012 plaintext credential, which lives on the
// workload rather than on a Secret. Matching the last two segments covers every
// container list and pod-template nesting without enumerating them.
//
// This reads segments rather than the path string. The same field has several
// spellings - env[0].value, ['env'][0].value, ["env"][0].value - and a string
// search for "env[" recognises only the first, while extraction resolves all
// three. Classifying from the grammar extraction already uses is what stops the
// two from disagreeing, because a path the classifier misses and extraction
// resolves is a credential printed without --show-secrets.
func isContainerEnvValue(segments []pathSegment) bool {
	if len(segments) < 2 {
		return false
	}
	value := segments[len(segments)-1]
	env := segments[len(segments)-2]
	return value.Key == "value" && env.Key == "env" && env.Index >= 0
}

// enrichedPathsForField iterates a control's rule paths, extracts the string
// field selected by getPath, and appends " (current: <value>)" when the value
// can be read from the resource object. Paths that are sensitive (e.g., Secret
// data fields) or whose value is a map, slice, or absent fall back to the bare
// path string so the output is never degraded or a security risk.
func enrichedPathsForField(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, getPath func(armotypes.PosturePaths) string) []string {
	var paths []string
	var obj map[string]any
	var normalized bool
	kind := resource.GetKind()
	for j := range control.ResourceAssociatedRules {
		for k := range control.ResourceAssociatedRules[j].Paths {
			p := getPath(control.ResourceAssociatedRules[j].Paths[k])
			if p == "" {
				continue
			}
			if !isSensitivePath(kind, p) {
				if !normalized {
					obj = normalizeForPathExtraction(resource.GetObject())
					normalized = true
				}
				if val, ok := extractValue(kind, obj, p); ok {
					paths = append(paths, p+" (current: "+val+")")
					continue
				}
			}
			paths = append(paths, p)
		}
	}
	return paths
}

func reviewPathsWithCurrentValues(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata) []string {
	return enrichedPathsForField(control, resource, func(p armotypes.PosturePaths) string { return p.ReviewPath })
}

// redactedValue is substituted for sensitive field values when --show-secrets is not set.
const redactedValue = "[redacted]"

// Index proposed flags by list name and argument position. Compare the
// parsed parent paths so different containers never share flag context.
type credentialFlags map[pathSegment][][]pathSegment

func (flags credentialFlags) contains(key pathSegment, parent []pathSegment) bool {
	for _, candidate := range flags[key] {
		if slices.Equal(parent, candidate) {
			return true
		}
	}
	return false
}

// Collect possible credential flags across all rules before formatting any
// value. A conflicting proposal must never undo another rule's redaction.
func credentialFixPaths(control *resourcesresults.ResourceAssociatedControl) credentialFlags {
	var flags credentialFlags
	for _, rule := range control.ResourceAssociatedRules {
		for _, path := range rule.Paths {
			fix := path.FixPath
			if fix.Path == "" {
				continue
			}
			segments, err := pathparse.ParsePath(fix.Path)
			if err != nil || len(segments) == 0 {
				continue
			}
			last := segments[len(segments)-1]
			// A whole-list replacement leaves the preceding flag unknown.
			if !isCommandLineSegment(last) || (last.Index >= 0 && !isBareCredentialFlag(fix.Value)) {
				continue
			}
			if flags == nil {
				flags = make(credentialFlags)
			}
			flags[last] = append(flags[last], segments[:len(segments)-1])
		}
	}
	return flags
}

func fixPathsToStringFiltered(control *resourcesresults.ResourceAssociatedControl, kind string, resource workloadinterface.IMetadata, showSecrets bool) []string {
	var flags credentialFlags
	if !showSecrets {
		flags = credentialFixPaths(control)
	}
	var paths []string
	var obj map[string]any
	var normalized bool
	// The object is only read for a fix value on args or command, so most
	// controls never normalize it here.
	objectFor := func() map[string]any {
		if !normalized {
			obj = normalizeForPathExtraction(resource.GetObject())
			normalized = true
		}
		return obj
	}
	for j := range control.ResourceAssociatedRules {
		for k := range control.ResourceAssociatedRules[j].Paths {
			p := control.ResourceAssociatedRules[j].Paths[k].FixPath.Path
			if p == "" {
				continue
			}
			v := control.ResourceAssociatedRules[j].Paths[k].FixPath.Value
			if !showSecrets {
				v = redactFixValue(kind, objectFor, flags, p, v)
			}
			paths = append(paths, fmt.Sprintf("%s=%s", p, v))
		}
	}
	return paths
}

func redactFixValue(kind string, objectFor func() map[string]any, flags credentialFlags, p, v string) string {
	segments, err := pathparse.ParsePath(p)
	if err != nil || len(segments) == 0 || isSensitiveSegments(kind, segments) {
		return redactedValue
	}
	last := segments[len(segments)-1]
	if !isCommandLineSegment(last) {
		return v
	}
	if last.Index < 0 {
		return redactedValue
	}
	if last.Index > 0 {
		parent := segments[:len(segments)-1]
		previous := pathSegment{Key: last.Key, Index: last.Index - 1}
		if flags.contains(previous, parent) || flags.contains(pathSegment{Key: last.Key, Index: -1}, parent) {
			return redactedValue
		}
		// Retain the original context too, even if a fix replaces the flag.
		segments[len(segments)-1] = previous
		raw, _ := resolveSegments(objectFor(), segments)
		if flag, ok := raw.(string); !ok || isBareCredentialFlag(flag) {
			return redactedValue
		}
	}
	return redactArgument(v)
}

func firstPreserved(preserved ...map[string]string) map[string]string {
	if len(preserved) > 0 {
		return preserved[0]
	}
	return nil
}

func reviewPathsWithCurrentValuesUnredacted(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, preserved ...map[string]string) []string {
	return enrichedPathsForFieldWithShowSecrets(control, resource, func(p armotypes.PosturePaths) string { return p.ReviewPath }, true, firstPreserved(preserved...))
}

func AssistedRemediationPathsWithCurrentValuesFiltered(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, showSecrets bool, preserved ...map[string]string) []string {
	return assistedRemediationPaths(control, resource, showSecrets, false, firstPreserved(preserved...))
}

// evidencePathsWithCurrentValues is AssistedRemediationPathsWithCurrentValuesFiltered
// for the terminal --show-evidence view, which additionally reports the
// current value of each delete path. A delete path names the field that made
// the control fail, so leaving it bare printed the path an auditor needs to
// check without the value they need to check it against.
//
// It is separate from the exported function on purpose: that one also feeds
// the HTML, SARIF, GitLab SAST and GitHub Actions printers, and changing it
// would change four report formats to improve one table.
func evidencePathsWithCurrentValues(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, showSecrets bool, preserved ...map[string]string) []string {
	return assistedRemediationPaths(control, resource, showSecrets, true, firstPreserved(preserved...))
}

// assistedRemediationPaths renders a control's fix, delete and review paths as
// one deduplicated list. deleteValues is the terminal --show-evidence view: it
// appends the current value to each delete path, and marks any delete or review
// path that does not resolve as unresolved. Review paths carry their value in
// every view.
func assistedRemediationPaths(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, showSecrets, deleteValues bool, preserved map[string]string) []string {
	if control == nil {
		return nil
	}
	if resource == nil {
		if showSecrets {
			return AssistedRemediationPathsToString(control)
		}
		// Without the resource its kind is unknown, so whether a fix value is
		// sensitive cannot be decided: every fix value is hidden.
		paths := append(redactedFixPaths(control), append(deletePathsToString(control), reviewPathsToString(control)...)...)
		return deduplicatePaths(paths)
	}
	kind := resource.GetKind()
	// showSecrets extracts values for all paths including sensitive ones - the
	// caller explicitly opted in.
	fixPaths := fixPathsToStringFiltered(control, kind, resource, showSecrets)
	var deletePaths []string
	var enrichedReview []string
	if deleteValues {
		var obj map[string]any
		var normalized bool
		deletePaths, obj, normalized = evidencePathsForField(control, resource, func(p armotypes.PosturePaths) string { return p.DeletePath }, showSecrets, preserved, obj, normalized)
		enrichedReview, _, _ = evidencePathsForField(control, resource, func(p armotypes.PosturePaths) string { return p.ReviewPath }, showSecrets, preserved, obj, normalized)
	} else {
		deletePaths = deletePathsToString(control)
		if showSecrets {
			enrichedReview = reviewPathsWithCurrentValuesUnredacted(control, resource, preserved)
		} else {
			enrichedReview = reviewPathsWithCurrentValuesRedacted(control, resource)
		}
	}
	paths := append(fixPaths, append(deletePaths, enrichedReview...)...)
	return deduplicatePaths(paths)
}

// redactedFixPaths renders each fix path of control with its value hidden.
func redactedFixPaths(control *resourcesresults.ResourceAssociatedControl) []string {
	var paths []string
	for _, p := range fixPathsToString(control, true) {
		paths = append(paths, p+"="+redactedValue)
	}
	return paths
}

// evidencePathsForField extracts the path selected by getPath for each rule in
// control and appends evidenceSuffix, lazily normalizing resource.GetObject()
// at most once when a non-empty path is encountered.
func evidencePathsForField(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, getPath func(armotypes.PosturePaths) string, showSecrets bool, preserved map[string]string, obj map[string]any, normalized bool) ([]string, map[string]any, bool) {
	var paths []string
	kind := resource.GetKind()
	for j := range control.ResourceAssociatedRules {
		for k := range control.ResourceAssociatedRules[j].Paths {
			p := getPath(control.ResourceAssociatedRules[j].Paths[k])
			if p == "" {
				continue
			}
			if !normalized {
				obj = normalizeForPathExtraction(resource.GetObject())
				normalized = true
			}
			paths = append(paths, p+evidenceSuffix(kind, obj, p, showSecrets, preserved))
		}
	}
	return paths, obj, normalized
}

// currentValueSuffix returns " (current: <value>)" for path, or "" when the
// path does not resolve. When showSecrets is true, any pre-scrub value recorded
// in preserved takes precedence over reading the scrubbed resource.
func currentValueSuffix(kind string, obj map[string]any, path string, showSecrets bool, preserved map[string]string) string {
	if showSecrets {
		if preserved != nil {
			if val, ok := preserved[path]; ok {
				return " (current: " + val + ")"
			}
		}
		if val, ok := extractValue(kind, obj, path); ok {
			return " (current: " + val + ")"
		}
		return ""
	}
	if val, ok := extractRedactedValueAtPath(kind, obj, path); ok {
		return " (current: " + val + ")"
	}
	if isSensitivePath(kind, path) && pathResolves(obj, path) {
		return " (current: " + redactedValue + ")"
	}
	return ""
}

// unresolvedValue is what the terminal evidence view prints for a path that
// selects nothing in the resource. A bare path could not be told apart from one
// that was never looked up, so the output says it was and that nothing was
// there. "[redacted]" would claim a value that is being hidden; this claims none.
const unresolvedValue = "<unresolved>"

// evidenceSuffix is currentValueSuffix for the terminal evidence view: where
// that returns "" because the path does not resolve, this returns the
// unresolved marker. A path that resolves but has no printable value still
// gets no suffix, since it is not unresolved.
func evidenceSuffix(kind string, obj map[string]any, path string, showSecrets bool, preserved map[string]string) string {
	if suffix := currentValueSuffix(kind, obj, path, showSecrets, preserved); suffix != "" {
		return suffix
	}
	if !pathResolves(obj, path) {
		return " (current: " + unresolvedValue + ")"
	}
	return ""
}

// reviewPathsForEvidence is the review paths of a control for the terminal
// evidence view: each with its current value, redacted unless showSecrets is
// set, and marked unresolved when the path selects nothing. The other outputs
// keep reviewPathsWithCurrentValuesRedacted and its Unredacted twin, which
// leave such a path bare.
func reviewPathsForEvidence(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, showSecrets bool, preserved map[string]string) []string {
	paths, _, _ := evidencePathsForField(control, resource, func(p armotypes.PosturePaths) string { return p.ReviewPath }, showSecrets, preserved, nil, false)
	return paths
}

func enrichedPathsForFieldWithShowSecrets(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, getPath func(armotypes.PosturePaths) string, showSecrets bool, preserved map[string]string) []string {
	var paths []string
	var obj map[string]any
	var normalized bool
	kind := resource.GetKind()
	for j := range control.ResourceAssociatedRules {
		for k := range control.ResourceAssociatedRules[j].Paths {
			p := getPath(control.ResourceAssociatedRules[j].Paths[k])
			if p == "" {
				continue
			}
			if !normalized {
				obj = normalizeForPathExtraction(resource.GetObject())
				normalized = true
			}
			paths = append(paths, p+currentValueSuffix(kind, obj, p, showSecrets, preserved))
		}
	}
	return paths
}

func reviewPathsWithCurrentValuesRedacted(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata) []string {
	return enrichedPathsForFieldWithShowSecrets(control, resource, func(p armotypes.PosturePaths) string { return p.ReviewPath }, false, nil)
}

// AssistedRemediationPathsWithCurrentValues is
// AssistedRemediationPathsWithCurrentValuesFiltered without --show-secrets:
// sensitive fix values and current values are redacted, and a nil control or
// resource is handled the same way.
func AssistedRemediationPathsWithCurrentValues(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata) []string {
	return AssistedRemediationPathsWithCurrentValuesFiltered(control, resource, false)
}
