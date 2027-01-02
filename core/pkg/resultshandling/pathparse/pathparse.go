package pathparse

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Path parsing for the paths regolibrary rules emit.
//
// A rule reports a finding against a field by its path through the resource:
// "spec.template.spec.containers[0].image". Splitting that on "." is right up
// until a key contains a "." of its own, which Kubernetes label and annotation
// keys routinely do - "metadata.labels[pod-security.kubernetes.io/enforce]"
// splits into six meaningless fragments. Surveying every path the rules emit
// (their test fixtures, so the substituted output rather than the sprintf
// templates) found ten such paths, in two shapes:
//
//   - keys carrying dots, which a "."-split shatters:
//     metadata.labels[pod-security.kubernetes.io/enforce]
//     spec.template.metadata.labels[app.kubernetes.io/name]
//     metadata.annotations['service.beta.kubernetes.io/aws-load-balancer-ssl-cert']
//
//   - plain keys, where the bracket is dropped instead:
//     metadata.labels[app]
//     spec.template.metadata.labels[YOUR_LABEL]
//
// The second shape is the more dangerous of the two. Nothing shatters, so the
// path still resolves - but to the whole labels map rather than the one key
// asked for, which reads as a successful lookup of the wrong thing.
//
// ParsePath scans the string instead of splitting it, so a bracket or a quoted
// key is read as a unit and its contents never reach the "." rule.

// ErrMalformedPath reports a path outside the grammar ParsePath accepts.
var ErrMalformedPath = errors.New("malformed path")

// Segment is one step of a parsed path: a map key, optionally indexed when
// the path selects an element of a list at that key. Index is -1 when the
// segment names a map entry rather than a list element.
//
// An index belongs to the segment it indexes rather than standing alone as its
// own segment: "containers[0]" is one step, not two. Callers depend on that.
// The printer compares a field's parent segments positionally against the
// canonical location its Kubernetes schema defines, so splitting an index into
// a separate segment would shift every parent path by one and quietly unmatch
// every safe-field rule guarding redaction.
type Segment struct {
	Key   string
	Index int
}

// ParsePath splits a path into its segments, or reports ErrMalformedPath.
//
// The grammar is deliberately narrow:
//
//	path     = key { "." key | "[" bracket "]" }
//	key      = bare | '"' text '"' | "'" text "'"
//	bracket  = digits | bare-bracket | '"' text '"' | "'" text "'"
//
// An unquoted key holds only letters, digits, "_", "-" and "/" - plus "." when
// bracketed - which covers every path regolibrary emits. A quoted key -
// dot-quoted as in metadata.annotations."foo.bar/baz", or bracketed as in
// ['foo.bar/baz'] - runs to its closing quote and may hold anything else. Unquoted all-digit bracket
// contents are a list index and attach to the segment before them; anything
// else in a bracket is a map key and becomes its own segment. Quoting is how a
// rule says "key, not index", so data['0'] names the entry "0".
//
// Anything else is rejected rather than approximated: a character outside the
// key alphabet in an unquoted key (an unmatched "[", a space, a "*" wildcard),
// an unclosed bracket or quote, a stray "]", an empty or doubled ".", an empty
// bracket, an index with nothing to qualify, a second index on one segment, or
// text straight after a closing bracket or quote. Each of those used to be
// read as the nearest well-formed path, and that path is a real field: a
// location resolved for it points at a line of YAML the rule never named,
// with nothing to say it is a guess. A caller told the path is malformed can
// show no location instead.
//
// Assisted-remediation strings arrive as "<path>=<value>", so everything from
// the first "=" outside a bracket or quote is dropped first, along with one
// leading ".". An empty path yields no segments and no error.
func ParsePath(path string) ([]Segment, error) {
	original := path
	path = TruncateAtValueSeparator(path)
	if path == "" {
		return nil, nil
	}

	malformed := func(reason string) ([]Segment, error) {
		return nil, fmt.Errorf("%w %q: %s", ErrMalformedPath, original, reason)
	}

	var segments []Segment
	expectKey := true // at the start, or just past a "."
	afterDot := false

	for i := 0; i < len(path); {
		c := path[i]

		if expectKey {
			switch c {
			case '.':
				return malformed("empty segment")
			case ']':
				return malformed("unmatched ']'")
			case '[':
				if afterDot {
					return malformed("'[' directly after '.'")
				}
				contents, quoted, end, reason := readBracket(path, i)
				if reason != "" {
					return malformed(reason)
				}
				if !quoted {
					if _, isIndex, reason := digitIndex(contents); isIndex {
						if reason != "" {
							return malformed(reason)
						}
						return malformed("index with no key to qualify")
					}
				}
				segments = append(segments, Segment{Key: contents, Index: -1})
				i = end + 1
			case '"', '\'':
				key, end, reason := readQuoted(path, i)
				if reason != "" {
					return malformed(reason)
				}
				segments = append(segments, Segment{Key: key, Index: -1})
				i = end + 1
			default:
				end := i
				for end < len(path) && isKeyChar(path[end]) {
					end++
				}
				if end == i {
					return malformed(fmt.Sprintf("unexpected %q", c))
				}
				segments = append(segments, Segment{Key: path[i:end], Index: -1})
				i = end
			}
			expectKey = false
			afterDot = false
			continue
		}

		switch c {
		case '.':
			if i == len(path)-1 {
				return malformed("trailing '.'")
			}
			expectKey = true
			afterDot = true
			i++
		case '[':
			contents, quoted, end, reason := readBracket(path, i)
			if reason != "" {
				return malformed(reason)
			}
			if quoted {
				segments = append(segments, Segment{Key: contents, Index: -1})
			} else {
				index, isIndex, reason := digitIndex(contents)
				if reason != "" {
					return malformed(reason)
				}
				if isIndex {
					last := &segments[len(segments)-1]
					if last.Index >= 0 {
						return malformed("second index on one segment")
					}
					last.Index = index
				} else {
					segments = append(segments, Segment{Key: contents, Index: -1})
				}
			}
			i = end + 1
		default:
			return malformed(fmt.Sprintf("unexpected %q after a key", c))
		}
	}

	return segments, nil
}

// isKeyChar reports whether c may appear in an unquoted key: the characters
// Kubernetes field names and label, annotation and data keys are built from.
// A bracketed key may also hold "."; a bare one cannot, since "." separates.
//
// The set is closed on purpose. Every character outside it - a space, "[",
// "|", "=" - is one no real key contains, so a path carrying one unquoted is
// malformed. Accepting it as a key would let it miss, walk up, and report an
// ancestor's line as the finding's. A key that genuinely holds such a
// character can still be written quoted.
func isKeyChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '_', c == '-', c == '/':
		return true
	}
	return false
}

// readBracket reads the bracket opening at open. It returns the contents with
// any quotes stripped, whether they were quoted, and the index of the closing
// bracket; or a reason the bracket is malformed.
//
// Whether the contents were quoted is reported separately because stripping the
// quotes discards the one signal that says a run of digits is a key. A quoted
// key is read to its closing quote first, so a "]" inside the quotes belongs to
// the key rather than closing the bracket.
func readBracket(path string, open int) (contents string, quoted bool, closing int, reason string) {
	start := open + 1
	if start < len(path) && (path[start] == '"' || path[start] == '\'') {
		key, end, reason := readQuoted(path, start)
		if reason != "" {
			return "", false, 0, reason
		}
		if end+1 >= len(path) || path[end+1] != ']' {
			return "", false, 0, "quoted key not followed by ']'"
		}
		return key, true, end + 1, ""
	}

	end := strings.IndexByte(path[start:], ']')
	if end < 0 {
		return "", false, 0, "unclosed '['"
	}
	contents = path[start : start+end]
	switch contents {
	case "":
		return "", false, 0, "empty '[]'"
	case "*":
		// yq reads "[*]" as an operator, not a key, and the resolver's evaluator
		// rejects it outright. Accepting it as a key named "*" would turn a
		// lookup that fails into a walk up to whatever encloses it.
		return "", false, 0, "unsupported '[*]'"
	}
	// The bracket ends at the first "]", so anything the key alphabet does not
	// allow is rejected here - including an unmatched "[", which would
	// otherwise make metadata.labels[app[foo] the key "app[foo", miss, and
	// walk up to the labels block. A key that really holds such a character
	// uses the quoted form, ['app[foo'].
	for i := 0; i < len(contents); i++ {
		if c := contents[i]; c != '.' && !isKeyChar(c) {
			return "", false, 0, fmt.Sprintf("unexpected %q inside '[]'", c)
		}
	}
	return contents, false, start + end, ""
}

// readQuoted reads a quoted key whose opening quote is at open, returning the
// key and the index of its closing quote, or a reason it is malformed. Keys
// are read verbatim: Kubernetes label and annotation keys cannot contain a
// quote, so there is no escape syntax to honour.
func readQuoted(path string, open int) (key string, closing int, reason string) {
	quote := path[open]
	end := strings.IndexByte(path[open+1:], quote)
	if end < 0 {
		return "", 0, "unclosed quote"
	}
	key = path[open+1 : open+1+end]
	if key == "" {
		return "", 0, "empty quoted key"
	}
	return key, open + 1 + end, ""
}

// digitIndex reports the list index a bracket's contents name, if the contents
// are a plain run of digits, plus a reason when those digits overflow an int.
//
// The digits are checked explicitly rather than left to strconv.Atoi, which
// also accepts a sign: "[+0]" is not a list index any rule would write, and
// reading it as one would silently resolve the path to an element. This matches
// how isContainerEnvValue reads env[N] in pathvalue.go.
//
// A run of digits that does not fit in an int is reported as a reason rather
// than falling back to "not an index": unquoted all-digit brackets are list
// indexes by grammar, so treating an overflow as a map key would silently
// resolve the path to an unrelated literal key. A key of that spelling must
// be quoted.
func digitIndex(contents string) (int, bool, string) {
	if contents == "" {
		return 0, false, ""
	}
	for i := 0; i < len(contents); i++ {
		if contents[i] < '0' || contents[i] > '9' {
			return 0, false, ""
		}
	}
	index, err := strconv.Atoi(contents)
	if err != nil {
		return 0, true, "numeric index out of range"
	}
	return index, true, ""
}

// QuoteOverflowingDigits rewrites unquoted all-digit brackets whose value
// overflows int ("data[12345678901234567890]") into quoted map keys
// ("data['12345678901234567890']"), leaving the rest of the string unchanged.
//
// ParsePath rejects unquoted overflowing digits because an unquoted digit run
// in brackets is a list index by grammar, and an index that does not fit in int
// cannot address a list. Rules that format map keys without quoting -
// sprintf("data[%v]", [map_key]) in regolibrary's rule-credentials-configmap is
// one - emit such brackets when a map key itself is a long run of digits, such
// as a 20-digit ConfigMap key. Quoting those brackets where rule output enters
// the report keeps the key the rule named and yields the exact segments
// ParsePath produced for it before overflow became an error, without loosening
// ParsePath for callers that pass an unquoted path directly.
//
// Brackets that already carry quotes, brackets that fit in int (which remain
// list indexes, as they did before), and any "=<value>" suffix are left as they
// are. A string that ParsePath would reject as malformed is returned unchanged
// so ParsePath reports it verbatim.
func QuoteOverflowingDigits(path string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '"', '\'':
			_, closing, reason := readQuoted(path, i)
			if reason != "" {
				return path
			}
			i = closing
		case '[':
			contents, quoted, closing, reason := readBracket(path, i)
			if reason != "" {
				return path
			}
			if !quoted {
				if _, isIndex, overflow := digitIndex(contents); isIndex && overflow != "" {
					b.WriteString(path[last:i])
					b.WriteString("['")
					b.WriteString(contents)
					b.WriteString("']")
					last = closing + 1
				}
			}
			i = closing
		case '=':
			// Everything from an unquoted "=" outside brackets on is a value
			// suffix ("spec.foo=bar=baz"), never path segments.
			i = len(path)
		}
	}
	if last == 0 {
		return path
	}
	b.WriteString(path[last:])
	return b.String()
}

// TruncateAtValueSeparator drops the "=<value>" half of an assisted-remediation
// string, along with any leading ".".
//
// The split has to be on the first "=" that is not inside a bracket or a quoted
// key. Fix values routinely contain "=" themselves - the CIS control-plane
// rules emit "--anonymous-auth=false" - so a later separator must not be
// mistaken for the first, and a key holding an "=" must not be cut in half.
func TruncateAtValueSeparator(path string) string {
	depth := 0
	var quote byte
	for i := 0; i < len(path); i++ {
		c := path[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				return strings.TrimPrefix(path[:i], ".")
			}
		}
	}
	return strings.TrimPrefix(path, ".")
}

// PathKind represents the category of a path for evidence and anonymization.
type PathKind int

const (
	PathKindOther PathKind = iota
	PathKindResourceName
	PathKindNamespace
	PathKindLabels
	PathKindAnnotations
	PathKindMetadataParent
)

// ClassifyMetadataPath inspects path's parsed segments and classifies whether it
// targets a Kubernetes ObjectMeta identifier (name, namespace, labels, annotations)
// or the metadata parent object itself. It restricts classification to actual
// metadata locations (resource root, pod template or job template), avoiding false
// matches on ConfigMap or Secret data keys such as data["metadata"].
func ClassifyMetadataPath(path string) PathKind {
	segments, err := ParsePath(path)
	if err != nil || len(segments) == 0 {
		return PathKindOther
	}
	// Payload data in ConfigMaps/Secrets is never a Kubernetes ObjectMeta.
	if segments[0].Key == "data" || segments[0].Key == "stringData" || segments[0].Key == "binaryData" {
		return PathKindOther
	}
	for i, seg := range segments {
		if seg.Key == "metadata" {
			// A metadata segment is only an ObjectMeta if at the resource root
			// (metadata...) or under a pod or job template (...template.metadata...).
			if i != 0 && segments[i-1].Key != "template" && segments[i-1].Key != "jobTemplate" {
				continue
			}
			if i == len(segments)-1 {
				return PathKindMetadataParent
			}
			child := segments[i+1]
			switch child.Key {
			case "name":
				return PathKindResourceName
			case "namespace":
				return PathKindNamespace
			case "labels":
				return PathKindLabels
			case "annotations":
				return PathKindAnnotations
			default:
				return PathKindMetadataParent
			}
		}
	}
	return PathKindOther
}

// IsPayloadPath reports whether path begins with a Secret or ConfigMap payload key
// ("data", "stringData", "binaryData") or targets a container environment variable value
// (ending with .value under an env segment) whose contents are user payload data
// rather than Kubernetes ObjectMeta identifiers or manifest structural objects.
func IsPayloadPath(path string) bool {
	segments, err := ParsePath(path)
	if err != nil || len(segments) == 0 {
		return false
	}
	first := segments[0].Key
	if first == "data" || first == "stringData" || first == "binaryData" {
		return true
	}
	if len(segments) >= 2 {
		last := segments[len(segments)-1]
		prev := segments[len(segments)-2]
		if last.Key == "value" && prev.Key == "env" {
			return true
		}
	}
	return false
}

// IsEnvVarNamePath reports whether path targets an environment variable's name
// (e.g. ...env[*].name). Env var names are not secret credentials scrubbed to XXXXXX
// and must not be preserved as evidence under --show-secrets so they receive proper
// anonymization under --hide or --encrypt.
func IsEnvVarNamePath(path string) bool {
	segments, err := ParsePath(path)
	if err != nil || len(segments) < 2 {
		return false
	}
	last := segments[len(segments)-1]
	prev := segments[len(segments)-2]
	return last.Key == "name" && prev.Key == "env"
}

// HasObjectMetaIdentifiers reports whether val is a JSON-encoded object or array
// containing Kubernetes ObjectMeta identifier fields (such as metadata.name,
// namespace, labels, or annotations).
func HasObjectMetaIdentifiers(val string) bool {
	trimmed := strings.TrimSpace(val)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return false
	}
	return containsObjectMetaIdentifiers(parsed)
}

func containsObjectMetaIdentifiers(v any) bool {
	switch val := v.(type) {
	case map[string]any:
		if meta, ok := val["metadata"]; ok {
			if metaMap, isMap := meta.(map[string]any); isMap {
				for _, idKey := range []string{"name", "namespace", "labels", "annotations"} {
					if _, has := metaMap[idKey]; has {
						return true
					}
				}
			}
		}
		hasIdentifier := false
		for _, idKey := range []string{"name", "namespace", "labels", "annotations"} {
			if _, has := val[idKey]; has {
				hasIdentifier = true
				break
			}
		}
		if hasIdentifier {
			if _, hasCreation := val["creationTimestamp"]; hasCreation {
				return true
			}
			if _, hasUID := val["uid"]; hasUID {
				return true
			}
			if _, hasResourceVersion := val["resourceVersion"]; hasResourceVersion {
				return true
			}
			if _, hasNamespace := val["namespace"]; hasNamespace {
				return true
			}
			if _, hasLabels := val["labels"]; hasLabels {
				return true
			}
		}
		for _, child := range val {
			if containsObjectMetaIdentifiers(child) {
				return true
			}
		}
	case []any:
		for _, elem := range val {
			if containsObjectMetaIdentifiers(elem) {
				return true
			}
		}
	}
	return false
}
