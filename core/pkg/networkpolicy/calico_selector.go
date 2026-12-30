package networkpolicy

import (
	"fmt"
	"slices"
	"strings"
)

// calicoSelector is a Calico selector restricted to a conjunction of simple
// terms. The empty selector and all() match every endpoint. Calico's full
// grammar also has ||, parentheses and negation of whole expressions; a
// selector that uses them is rejected rather than approximated.
type calicoSelector struct {
	terms []calicoTerm
}

type calicoOp int

const (
	opHas calicoOp = iota
	opNotHas
	opEq
	opNe
	opIn
	opNotIn
)

type calicoTerm struct {
	key    string
	op     calicoOp
	values []string
}

const (
	calicoNamespaceLabel    = "projectcalico.org/namespace"
	calicoOrchestratorLabel = "projectcalico.org/orchestrator"
	calicoNameLabel         = "projectcalico.org/name"
	calicoReservedPrefix    = "projectcalico.org/"
	calicoNamespacePrefix   = "pcns."
	// calicoServiceAccountPrefix is how Calico labels a workload endpoint with the
	// labels of its service account (libcalico-go conversion.ServiceAccountLabelPrefix).
	// A pod label set does not show them.
	calicoServiceAccountPrefix = "pcsa."
)

// parseCalicoSelector parses s. For an endpoint selector (endpoint true) the
// labels Calico derives itself and a pod label set cannot show (service
// account labels pcsa., namespace labels pcns.) are rejected; a namespace
// selector reads plain namespace labels.
func parseCalicoSelector(s string, endpoint bool) (*calicoSelector, error) {
	s = strings.TrimSpace(s)
	sel := &calicoSelector{}
	if s == "" || s == "all()" {
		return sel, nil
	}
	p := &selParser{s: s}
	for {
		t, err := p.term()
		if err != nil {
			return nil, err
		}
		if endpoint && ((strings.HasPrefix(t.key, calicoReservedPrefix) && t.key != calicoNamespaceLabel && t.key != calicoOrchestratorLabel) || strings.HasPrefix(t.key, calicoNamespacePrefix) || strings.HasPrefix(t.key, calicoServiceAccountPrefix)) {
			return nil, fmt.Errorf("label %q is not modelled", t.key)
		}
		sel.terms = append(sel.terms, t)
		p.space()
		if p.eof() {
			return sel, nil
		}
		if !p.eat("&&") {
			return nil, fmt.Errorf("unsupported syntax at %q (only && is modelled)", p.s[p.i:])
		}
	}
}

type selParser struct {
	s string
	i int
}

func (p *selParser) eof() bool { return p.i >= len(p.s) }

func (p *selParser) space() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *selParser) eat(tok string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

// eatWord consumes the keyword w when it ends at a word boundary, as Calico's
// tokenizer requires (libcalico-go/lib/selector/tokenizer, cutPrefixCheckBreak).
func (p *selParser) eatWord(w string) bool {
	save := p.i
	if p.eat(w) && (p.eof() || !isLabelChar(p.s[p.i])) {
		return true
	}
	p.i = save
	return false
}

// eatNotIn consumes "not in" with any run of spaces or tabs between the words,
// which Calico's tokenizer skips between the words of a multi-word operator. Only
// whitespace outside quoted values is touched. "notin", which Calico also
// accepts, is not modelled and stays an unsupported expression.
func (p *selParser) eatNotIn() bool {
	save := p.i
	if p.eat("not") && !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') && p.eatWord("in") {
		return true
	}
	p.i = save
	return false
}

func isLabelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/'
}

func (p *selParser) label() (string, error) {
	p.space()
	start := p.i
	for !p.eof() && isLabelChar(p.s[p.i]) {
		p.i++
	}
	if start == p.i {
		return "", fmt.Errorf("expected a label name at %q", p.s[start:])
	}
	return p.s[start:p.i], nil
}

func (p *selParser) str() (string, error) {
	p.space()
	if p.eof() || (p.s[p.i] != '"' && p.s[p.i] != '\'') {
		return "", fmt.Errorf("expected a quoted string at %q", p.s[p.i:])
	}
	q := p.s[p.i]
	end := strings.IndexByte(p.s[p.i+1:], q)
	if end < 0 {
		return "", fmt.Errorf("unterminated string")
	}
	v := p.s[p.i+1 : p.i+1+end]
	p.i += end + 2
	return v, nil
}

func (p *selParser) term() (calicoTerm, error) {
	negated := p.eat("!")
	if p.eat("has(") {
		key, err := p.label()
		if err != nil {
			return calicoTerm{}, err
		}
		if !p.eat(")") {
			return calicoTerm{}, fmt.Errorf("expected ) after has(%s", key)
		}
		if negated {
			return calicoTerm{key: key, op: opNotHas}, nil
		}
		return calicoTerm{key: key, op: opHas}, nil
	}
	if negated {
		return calicoTerm{}, fmt.Errorf("negation is only modelled as !has(label)")
	}
	key, err := p.label()
	if err != nil {
		return calicoTerm{}, err
	}
	switch {
	case p.eat("=="):
		v, err := p.str()
		return calicoTerm{key: key, op: opEq, values: []string{v}}, err
	case p.eat("!="):
		v, err := p.str()
		return calicoTerm{key: key, op: opNe, values: []string{v}}, err
	case p.eatNotIn():
		vs, err := p.set()
		return calicoTerm{key: key, op: opNotIn, values: vs}, err
	case p.eatWord("in"):
		vs, err := p.set()
		return calicoTerm{key: key, op: opIn, values: vs}, err
	}
	return calicoTerm{}, fmt.Errorf("unsupported expression after label %q", key)
}

func (p *selParser) set() ([]string, error) {
	if !p.eat("{") {
		return nil, fmt.Errorf("expected { after in")
	}
	var vs []string
	for {
		v, err := p.str()
		if err != nil {
			return nil, err
		}
		vs = append(vs, v)
		if p.eat("}") {
			return vs, nil
		}
		if !p.eat(",") {
			return nil, fmt.Errorf("expected , or } in a set")
		}
	}
}

// labelLookup answers a label query: its value, whether it is present, and
// whether that is known at all.
type labelLookup func(key string) (value string, present, known bool)

// match evaluates the selector. determinable is false when a label it needs is
// not known; matched is then meaningless. A term that is false is final even
// when another is unknown, since the terms are ANDed.
func (s *calicoSelector) match(get labelLookup) (matched, determinable bool) {
	unknown := false
	for _, t := range s.terms {
		v, present, known := get(t.key)
		if !known {
			unknown = true
			continue
		}
		var ok bool
		switch t.op {
		case opHas:
			ok = present
		case opNotHas:
			ok = !present
		case opEq:
			ok = present && v == t.values[0]
		case opNe:
			ok = !present || v != t.values[0]
		case opIn:
			ok = present && slices.Contains(t.values, v)
		case opNotIn:
			ok = !present || !slices.Contains(t.values, v)
		}
		if !ok {
			return false, true
		}
	}
	return !unknown, !unknown
}
