package opaprocessor

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Bash joins a continued heredoc operator before tokenizing it. The shell
// parser instead sees an input redirection with a missing filename.
var continuedHeredoc = regexp.MustCompile(`<(?:\\\n)+<(?:-|<)?`)

// mapLftpInput passes literal stdin scripts to the same redactor as lftp -c.
// Use shell syntax for the plumbing only: never evaluate expansions or run a
// command. If the text isn't shell syntax the normal redactor still runs.
func mapLftpInput(script string, mask func(string) []lftpEdit) string {
	// A line continuation can split the two '<' characters of a heredoc.
	// Leave operator recognition to the parser so source offsets stay intact.
	if !strings.ContainsAny(script, "|<") {
		return script
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(script), "")
	if err != nil && continuedHeredoc.MatchString(script) {
		// Pad after the operator so the file descriptor and <<- keep their
		// meaning and every word still indexes the original script.
		normalized := continuedHeredoc.ReplaceAllStringFunc(script, func(op string) string {
			joined := strings.ReplaceAll(op, "\\\n", "")
			return joined + strings.Repeat(" ", len(op)-len(joined))
		})
		file, err = syntax.NewParser().Parse(strings.NewReader(normalized), "")
	}
	if err != nil {
		return script
	}

	var inputs []lftpEdit
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			if name, _ := shellCall(script, n); name == "lftp" {
				if r := lftpRedirect(n, "0"); r != nil && r.Hdoc != nil {
					inputs = append(inputs, lftpHeredocEdits(script, r, mask)...)
				}
			}
		case *syntax.BinaryCmd:
			if r, rendered := lftpPipeInput(script, n); r != nil {
				inputs = append(inputs, lftpHeredocEdits(script, r, mask)...)
			} else if rendered != nil {
				inputs = append(inputs, rendered.edits(script, mask)...)
			}
		}
		return true
	})
	return applyLftpEdits(script, inputs)
}

// lftpHeredocEdits applies only literal shell transformations. Quoting any
// part of the delimiter disables backslash processing, but <<- still strips
// leading tabs. Never expand variables or execute substitutions.
func lftpHeredocEdits(script string, r *syntax.Redirect, mask func(string) []lftpEdit) []lftpEdit {
	start := int(r.Hdoc.Pos().Offset())
	body := lftpWordSource(script, r.Hdoc)
	// The parser's source span includes the closing delimiter.
	body = body[:strings.LastIndexByte(body, '\n')+1]
	// A backslash-newline joins delimiter lines without quoting the word.
	delimiter := strings.ReplaceAll(lftpWordSource(script, r.Word), "\\\n", "")
	quoted := strings.ContainsAny(delimiter, "'\"\\")
	stripTabs := r.Op == syntax.DashHdoc

	var offsets []int
	if stripTabs || !quoted && strings.Contains(body, "\\") {
		// Each emitted byte points to its first source byte, including
		// the backslash of an escape. One extra offset maps the end.
		var text strings.Builder
		offsets = make([]int, 0, len(body))
		lineStart := true
		for i := 0; i < len(body); i++ {
			if stripTabs && lineStart && body[i] == '\t' {
				continue
			}
			pos := i
			if !quoted && body[i] == '\\' && i+1 < len(body) {
				switch body[i+1] {
				case '\n':
					i++
					continue
				case '\\', '$', '`':
					i++
				}
			}
			offsets = append(offsets, pos)
			text.WriteByte(body[i])
			lineStart = body[i] == '\n'
		}
		offsets = append(offsets, len(body))
		body = text.String()
	}

	edits := mask(body)
	for i, edit := range edits {
		if offsets != nil {
			edit.start, edit.end = offsets[edit.start], offsets[edit.end]
		}
		edits[i] = lftpEdit{start + edit.start, start + edit.end, edit.value}
	}
	return edits
}

func applyLftpEdits(script string, inputs []lftpEdit) string {
	if len(inputs) == 0 {
		return script
	}
	// Heredoc bodies can occur after later commands on the same line.
	slices.SortFunc(inputs, func(a, b lftpEdit) int { return cmp.Compare(a.start, b.start) })
	var out strings.Builder
	last := 0
	for _, in := range inputs {
		if in.start < last || in.end > len(script) || in.start >= in.end {
			continue
		}
		out.WriteString(script[last:in.start])
		out.WriteString(in.value)
		last = in.end
	}
	if last == 0 {
		return script
	}
	out.WriteString(script[last:])
	return out.String()
}

type lftpEdit struct {
	start, end int
	value      string
}

type lftpOutputSpan struct {
	start, end int // byte range in emitted stdin
	word       *syntax.Word
}

type lftpOutput struct {
	text   strings.Builder
	spans  []lftpOutputSpan
	opaque []*syntax.Word
}

func (o *lftpOutput) write(value string, word *syntax.Word) {
	start := o.text.Len()
	o.text.WriteString(value)
	if start != o.text.Len() {
		o.spans = append(o.spans, lftpOutputSpan{start, o.text.Len(), word})
	}
}

// lftpScriptEdits uses actual token positions, not a diff of the rendered
// and redacted strings. Protect URL matches before finding shell boundaries,
// while keeping offsets unchanged for the mapping back to source.
func lftpScriptEdits(input string, depth int) []lftpEdit {
	var urlEdits []lftpEdit
	protected := []byte(input)
	for _, pattern := range []*regexp.Regexp{urlPasswordPattern, urlTokenPattern} {
		for _, match := range pattern.FindAllSubmatchIndex(protected, -1) {
			start, end := match[3], match[1]-1
			if end <= start {
				continue
			}
			urlEdits = append(urlEdits, lftpEdit{start, end, redactedValue})
			copy(protected[start:end], strings.Repeat("X", end-start))
		}
	}
	tokens := redactShellWords(string(protected), argState{lftpScript: true, depth: depth})
	// A token edit supersedes a contained URL edit: only project each
	// original byte range once.
	result := slices.Clone(tokens)
	for _, edit := range urlEdits {
		if !slices.ContainsFunc(tokens, func(tok lftpEdit) bool { return edit.start >= tok.start && edit.end <= tok.end }) {
			result = append(result, edit)
		}
	}
	slices.SortFunc(result, func(a, b lftpEdit) int { return cmp.Compare(a.start, b.start) })
	return result
}

// Map each independent edit to its source word. If rendering changed the
// bytes within that word, mask the whole word rather than slicing escapes.
func (o *lftpOutput) edits(script string, mask func(string) []lftpEdit) []lftpEdit {
	var edits []lftpEdit
	if len(o.opaque) > 0 {
		for _, word := range o.opaque {
			edits = append(edits, lftpEdit{int(word.Pos().Offset()), int(word.End().Offset()), redactedValue})
		}
		return edits
	}
	before := o.text.String()
	precise := map[*syntax.Word][]lftpEdit{}
	atomics := map[*syntax.Word]lftpEdit{}
	first := 0
	for _, change := range mask(before) {
		for first < len(o.spans) && o.spans[first].end <= change.start {
			first++
		}
		for _, span := range o.spans[first:] {
			if span.start >= change.end {
				break
			}
			start, stop := int(span.word.Pos().Offset()), int(span.word.End().Offset())
			raw := script[start:stop]
			if len(raw) > 1 && isQuoted(raw) && raw[0] == raw[len(raw)-1] && len(shellWords(raw)) == 1 {
				start++
				stop--
			}
			if change.start >= span.start && change.end <= span.end && script[start:stop] == before[span.start:span.end] {
				precise[span.word] = append(precise[span.word], lftpEdit{start + change.start - span.start, start + change.end - span.start, change.value})
			} else {
				atomics[span.word] = lftpEdit{start, stop, redactedValue}
			}
		}
	}
	for word, projected := range precise {
		if _, opaque := atomics[word]; !opaque {
			edits = append(edits, projected...)
		}
	}
	for _, edit := range atomics {
		edits = append(edits, edit)
	}
	return edits
}

// lftpPipeInput considers only the immediate producer, not earlier stages.
func lftpPipeInput(script string, n *syntax.BinaryCmd) (*syntax.Redirect, *lftpOutput) {
	if n.Op != syntax.Pipe && n.Op != syntax.PipeAll {
		return nil, nil
	}
	name, _ := shellCall(script, n.Y)
	if name != "lftp" || lftpRedirect(n.Y, "0") != nil {
		return nil, nil
	}
	src := n.X
	for {
		prev, ok := src.Cmd.(*syntax.BinaryCmd)
		if !ok || prev.Op != syntax.Pipe && prev.Op != syntax.PipeAll {
			break
		}
		src = prev.Y
	}
	if lftpRedirect(src, "1") != nil {
		return nil, nil
	}
	producer, args := shellCall(script, src)
	if producer == "cat" && (len(args) == 0 || len(args) == 1 && args[0].Lit() == "-") {
		if r := lftpRedirect(src, "0"); r != nil && r.Hdoc != nil {
			return r, nil
		}
	}
	if producer != "echo" && producer != "printf" || len(args) == 0 {
		return nil, nil
	}
	words := make([]string, len(args))
	for i, w := range args {
		// No expansion, command execution, globbing, or dynamic values.
		if !literalShellWord(w.Parts) {
			return nil, nil
		}
		value, err := expand.Literal(nil, w)
		if err != nil {
			return nil, nil
		}
		words[i] = value
	}
	if producer == "printf" {
		if words[0] == "--" {
			words, args = words[1:], args[1:]
			if len(words) == 0 {
				return nil, nil
			}
		}
		out := formatLftpInput(args, words)
		if out == nil {
			// An unsupported format can still produce a login command.
			out = &lftpOutput{opaque: args}
		}
		return nil, out
	}
	out := new(lftpOutput)
	escapes := false
	for len(words) > 0 && len(words[0]) > 1 && words[0][0] == '-' && strings.Trim(words[0][1:], "neE") == "" {
		for _, option := range words[0][1:] {
			if option != 'n' {
				escapes = option == 'e'
			}
		}
		words, args = words[1:], args[1:]
	}
	for i, word := range words {
		if i > 0 {
			out.text.WriteByte(' ')
		}
		stop := false
		if escapes {
			word, stop = decodeLftpEscapes(word, true)
		}
		out.write(word, args[i])
		if stop {
			break
		}
	}
	return nil, out
}

// decodeLftpEscapes distinguishes printf format escapes from echo -e.
// Only echo requires a zero prefix for octal and stops at \c.
func decodeLftpEscapes(word string, echo bool) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(word); i++ {
		if word[i] != '\\' || i+1 == len(word) {
			out.WriteByte(word[i])
			continue
		}
		i++
		escape := word[i]
		switch {
		case echo && escape == 'c':
			return out.String(), true
		case escape == '0' || !echo && escape >= '1' && escape <= '7':
			// printf counts the first digit. Both builtins emit the low byte.
			if !echo {
				i--
			}
			var octal byte
			for n := 0; n < 3 && i+1 < len(word) && word[i+1] >= '0' && word[i+1] <= '7'; n++ {
				i++
				octal = octal*8 + word[i] - '0'
			}
			out.WriteByte(octal)
		case !echo || strings.IndexByte("abeEfnrtv\\xuU", escape) >= 0:
			start := i - 1
			var digits int
			switch escape {
			case 'x':
				digits = 2
			case 'u':
				digits = 4
			case 'U':
				digits = 8
			}
			for ; digits > 0 && i+1 < len(word) && strings.IndexByte("0123456789abcdefABCDEF", word[i+1]) >= 0; digits-- {
				i++
			}
			value, _, _ := expand.Format(nil, word[start:i+1], nil)
			out.WriteString(value)
		default:
			out.WriteByte('\\')
			out.WriteByte(word[i])
		}
	}
	return out.String(), false
}

func literalShellWord(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if !literalShellWord(p.Parts) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Limit numeric arguments to ordinary shell integers. ParseInt with base 0
// alone would also accept Go-only syntax such as underscores and 0o prefixes.
var lftpInteger = regexp.MustCompile("^[+-]?(0[xX][[:xdigit:]]+|[0-9]+)$")

func formatLftpInteger(verb byte, arg string) (string, bool) {
	if !lftpInteger.MatchString(arg) {
		return "", false
	}
	if verb == 'd' || verb == 'i' {
		n, err := strconv.ParseInt(arg, 0, 64)
		return strconv.FormatInt(n, 10), err == nil
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(arg, "+"), 0, 64)
	if err != nil {
		return "", false
	}
	switch verb {
	case 'u':
		return strconv.FormatUint(n, 10), true
	case 'o':
		return strconv.FormatUint(n, 8), true
	case 'x':
		return strconv.FormatUint(n, 16), true
	case 'X':
		return strings.ToUpper(strconv.FormatUint(n, 16)), true
	}
	return "", false
}

// Support literal format bytes, %%, %s and plain integer conversions.
// Leave widths, precision and shell-dependent directives to the opaque fallback.
func formatLftpInput(args []*syntax.Word, words []string) *lftpOutput {
	out := new(lftpOutput)
	format := words[0]
	// Reusing a long format once per argument can amplify a small command.
	// If rendering would exceed the budget, mask the producer's arguments
	// without materializing the rest of its emitted text.
	budget := 4096 + 4*int(args[len(args)-1].End().Offset()-args[0].Pos().Offset())
	idx := 1
	for {
		for len(format) > 0 {
			if out.text.Len() > budget {
				return &lftpOutput{opaque: args}
			}
			split := strings.IndexByte(format, '%')
			if split < 0 {
				split = len(format)
			}
			if split > 0 {
				value, _ := decodeLftpEscapes(format[:split], false)
				out.write(value, args[0])
			}
			format = format[split:]
			if len(format) == 0 {
				break
			}
			if len(format) < 2 {
				return nil
			}
			switch format[1] {
			case '%':
				out.write("%", args[0])
			case 's':
				if idx < len(args) {
					out.write(words[idx], args[idx])
					idx++
				}
			case 'd', 'i', 'u', 'o', 'x', 'X':
				if idx == len(args) {
					// printf supplies zero for missing numeric arguments.
					out.write("0", args[0])
					break
				}
				value, ok := formatLftpInteger(format[1], words[idx])
				if !ok {
					return nil
				}
				out.write(value, args[idx])
				idx++
			default:
				return nil
			}
			format = format[2:]
		}
		if idx == 1 || idx == len(args) {
			break
		}
		format = words[0]
	}
	return out
}

func lftpWordSource(script string, w *syntax.Word) string {
	return script[w.Pos().Offset():w.End().Offset()]
}

func shellCall(script string, stmt *syntax.Stmt) (string, []*syntax.Word) {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return "", nil
	}
	return path.Base(shellUnquote(lftpWordSource(script, call.Args[0]))), call.Args[1:]
}

// The last redirect for a given descriptor wins. A bare input redirect
// targets stdin; a bare output redirect targets stdout.
func lftpRedirect(stmt *syntax.Stmt, fd string) *syntax.Redirect {
	for _, r := range slices.Backward(stmt.Redirs) {
		target := "1"
		switch r.Op {
		case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			target = "0"
		}
		if r.N != nil {
			target = r.N.Value
		}
		if target == fd {
			return r
		}
	}
	return nil
}
