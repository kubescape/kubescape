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
	if isSensitiveSegments(kind, segments) {
		return "", false
	}
	cur, ok := resolveSegments(obj, segments)
	if !ok {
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
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for key, child := range val {
			childPath := append(slices.Clone(segments), pathSegment{Key: key, Index: -1})
			if isSensitiveSegments(kind, childPath) {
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
			if isSensitiveSegments(kind, childPath) {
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
}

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
}

// referenceBlockRule places a block that names a Secret, rather than holding
// its content, at one documented Kubernetes location. list is the shape of the
// block's own segment: a reference list (imagePullSecrets) is reached through
// an element, a reference object (a secret volume source) is not. key, when
// set, is the block's name in the schema: it and its parents then have to be
// spelled exactly like there, since another spelling is not a Kubernetes field.
// fields, when set, are the only fields directly inside the block that the rule
// shows; anything else in it, or below them, stays hidden.
type referenceBlockRule struct {
	safeFieldRule
	list   bool
	key    string
	fields []string
}

// referenceBlockRules lists Kubernetes blocks whose names match a
// secretFieldPatterns substring but which only reference a Secret. They are
// consulted for the segments above a path's final field, never for the field
// itself, so a path that selects one of these blocks is classified exactly as
// before: hasSecretShapedFieldName only ever adds redaction. Without them,
// every field inside a reference, such as volumes[0].secret.defaultMode, would
// be redacted as a descendant of a credential.
//
// Like safeFieldRules, each block is pinned to its full canonical location on
// a built-in kind: a custom resource's spec.envFrom[0].secretRef is not a
// Kubernetes reference, so a credential nested under it stays hidden. A
// reference that is not listed fails closed, at the cost of hiding a Secret's
// name there.
var referenceBlockRules = map[string][]referenceBlockRule{
	// SecretVolumeSource, and a projected volume's SecretProjection.
	"secret": {
		{safeFieldRule: safeFieldRule{onPodSpec: true, podSpecParents: []parentSegment{{key: "volumes", list: true}}}},
		{safeFieldRule: safeFieldRule{onPodSpec: true, podSpecParents: []parentSegment{
			{key: "volumes", list: true}, {key: "projected"}, {key: "sources", list: true},
		}}},
	},
	// LocalObjectReference lists: each entry is a Secret's name.
	"imagepullsecrets": {
		{safeFieldRule: safeFieldRule{onPodSpec: true}, list: true},
		{safeFieldRule: safeFieldRule{kinds: []string{"ServiceAccount"}}, list: true},
	},
	// ServiceAccount.secrets is a list of ObjectReferences to Secrets.
	"secrets": {
		{safeFieldRule: safeFieldRule{kinds: []string{"ServiceAccount"}}, list: true},
	},
	// A container's EnvVarSource.secretKeyRef.
	"secretkeyref": containerReferenceRules(
		parentSegment{key: "env", list: true}, parentSegment{key: "valueFrom"},
	),
	// The secretRef of EnvFromSource, and of the volume sources that have one.
	"secretref": append(
		containerReferenceRules(parentSegment{key: "envFrom", list: true}),
		append(
			podVolumeReferenceRules("secretRef", "cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos"),
			persistentVolumeReferenceRules("secretRef", "cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos")...,
		)...,
	),
	// The references of a CSI volume. Only nodePublishSecretRef also exists on
	// a PodSpec's volume.
	"nodepublishsecretref":       append(podVolumeReferenceRules("nodePublishSecretRef", "csi"), persistentVolumeReferenceRules("nodePublishSecretRef", "csi")...),
	"nodestagesecretref":         persistentVolumeReferenceRules("nodeStageSecretRef", "csi"),
	"nodeexpandsecretref":        persistentVolumeReferenceRules("nodeExpandSecretRef", "csi"),
	"controllerpublishsecretref": persistentVolumeReferenceRules("controllerPublishSecretRef", "csi"),
	"controllerexpandsecretref":  persistentVolumeReferenceRules("controllerExpandSecretRef", "csi"),
}

// containerReferenceRules places a reference block at parents inside each
// container list of a PodSpec: containers, initContainers and
// ephemeralContainers.
func containerReferenceRules(parents ...parentSegment) []referenceBlockRule {
	var rules []referenceBlockRule
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		podSpecParents := append([]parentSegment{{key: list, list: true}}, parents...)
		rules = append(rules, referenceBlockRule{safeFieldRule: safeFieldRule{onPodSpec: true, podSpecParents: podSpecParents}})
	}
	return rules
}

// podVolumeReferenceRules places the reference block key in the given volume
// sources of a PodSpec. It is a LocalObjectReference there, which has only a name.
func podVolumeReferenceRules(key string, sources ...string) []referenceBlockRule {
	var rules []referenceBlockRule
	for _, source := range sources {
		rules = append(rules, referenceBlockRule{
			safeFieldRule: safeFieldRule{onPodSpec: true, podSpecParents: []parentSegment{{key: "volumes", list: true}, {key: source}}},
			key:           key,
			fields:        []string{"name"},
		})
	}
	return rules
}

// persistentVolumeReferenceRules places the reference block key in the given volume
// sources of a PersistentVolume, where it also names the Secret's namespace.
func persistentVolumeReferenceRules(key string, sources ...string) []referenceBlockRule {
	var rules []referenceBlockRule
	for _, source := range sources {
		rules = append(rules, referenceBlockRule{
			safeFieldRule: safeFieldRule{kinds: []string{"PersistentVolume"}, parents: mapPath("spec", source)},
			key:           key,
			fields:        []string{"name", "namespace"},
		})
	}
	return rules
}

// isReferenceBlock reports whether segments[i] is one of referenceBlockRules'
// blocks, in its documented shape and location, and the segments below it are
// ones that the rule shows.
func isReferenceBlock(kind string, segments []pathSegment, i int) bool {
	block := segments[i]
	name := normalizeFieldName(block.Key)
	for _, rule := range referenceBlockRules[name] {
		if rule.list != (block.Index >= 0) || !rule.shows(segments[i+1:]) {
			continue
		}
		want, ok := rule.location(kind)
		if ok && equalParentPath(segments[:i], want) && rule.spells(segments[:i+1], want) {
			return true
		}
	}
	return false
}

// spells reports whether path, a block below the parents that want already
// matched, is spelled the way the rule asks for.
func (r referenceBlockRule) spells(path []pathSegment, want []parentSegment) bool {
	if r.key == "" {
		return true
	}
	for i := range want {
		if path[i].Key != want[i].key {
			return false
		}
	}
	return path[len(want)].Key == r.key
}

// shows reports whether the rule covers the segments below its block.
func (r referenceBlockRule) shows(below []pathSegment) bool {
	if len(r.fields) == 0 {
		return true
	}
	return len(below) == 1 && below[0].Index < 0 && slices.Contains(r.fields, below[0].Key)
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

// matchesSafeField reports whether kind, and the parents of a field named
// name, place that field at one of the documented locations in
// safeFieldRules. A kind absent from podSpecPrefixes never matches an
// onPodSpec rule, and a built-in kind matches only on its own canonical path,
// so anything off-schema falls through and is redacted.
func matchesSafeField(kind, name string, parents []pathSegment) bool {
	for _, rule := range safeFieldRules[name] {
		if matchesSafeFieldRule(rule, kind, parents) {
			return true
		}
	}
	return false
}

// matchesSafeFieldRule reports whether kind and parents place a field at
// rule's documented location.
func matchesSafeFieldRule(rule safeFieldRule, kind string, parents []pathSegment) bool {
	want, ok := rule.location(kind)
	return ok && equalParentPath(parents, want)
}

// location returns the parents that the rule documents on kind, or false if it
// has none there.
func (r safeFieldRule) location(kind string) ([]parentSegment, bool) {
	if !r.onPodSpec {
		return r.parents, slices.Contains(r.kinds, kind)
	}
	prefix, ok := podSpecPrefixes[kind]
	if !ok {
		return nil, false
	}
	return slices.Concat(prefix, r.podSpecParents), true
}

// hasSecretShapedFieldName reports whether path's final segment, or any
// segment above it, looks like a credential field name (e.g. "apiKey",
// "db_password", "clientSecret"). Checking the ancestors covers a value nested
// under a credential-shaped key, such as spec.credentials.raw or
// spec.auth.token.value: the leaf name says nothing, but the object it sits in
// is the credential. A safe field (see safeFieldRules) at its documented
// location does not make its descendants sensitive, and neither does a block
// that only references a Secret (referenceBlockRules).
// Those exceptions apply to ancestors only, so the final field is classified
// as it always was and this check can only add redaction. The
// match itself is kind-independent - a hardcoded secret can live in a plain
// field on any resource - but kind is still consulted, to place a field
// against safeFieldRules before concluding it is credential-shaped. This only
// looks at the field name in the path itself: it does not correlate a generic
// field (e.g. a container env var's "value") with a sibling field that names
// it (e.g. that same env var's "name"), which is a separate, harder problem
// left out of scope here.
func hasSecretShapedFieldName(kind string, segments []pathSegment) bool {
	if len(segments) == 0 {
		return false
	}
	last := len(segments) - 1
	if isSecretShapedSegment(kind, segments) {
		return true
	}
	for i := range last {
		if isReferenceBlock(kind, segments, i) {
			continue
		}
		if isSecretShapedSegment(kind, segments[:i+1]) {
			return true
		}
	}
	return false
}

// isSecretShapedSegment reports whether the last of segments has a
// credential-shaped name and is not one of safeFieldRules' fields at its
// documented location.
func isSecretShapedSegment(kind string, segments []pathSegment) bool {
	name := normalizeFieldName(segments[len(segments)-1].Key)
	if matchesSafeField(kind, name, segments[:len(segments)-1]) {
		return false
	}
	for _, pattern := range secretFieldPatterns {
		if strings.Contains(name, pattern) {
			return true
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
//   - Beyond those kind- and shape-specific cases, any path whose final
//     field name, or the name of a field above it, looks like a credential
//     is masked regardless of kind, since
//     a hardcoded secret can live in a plain field on any resource - a
//     ConfigMap entry named apiKey, a CRD's spec.auth.token, and so on.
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
	if isSensitivePath(kind, path) {
		if pathResolves(obj, path) {
			return " (current: " + redactedValue + ")"
		}
		return ""
	}
	if val, ok := extractRedactedValueAtPath(kind, obj, path); ok {
		return " (current: " + val + ")"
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
