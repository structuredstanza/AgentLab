package intercept

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// bashDecodeState says what bashDecodedInput could do with a tool call.
type bashDecodeState int

const (
	bashNotDecoded bashDecodeState = iota // not a Bash call, or no command to decode
	bashDecoded                           // the command parsed; the decoded text is usable
	bashUnparsable                        // a Bash call whose command the shell parser rejected
)

// bashDecodedInput returns the input of a Bash call with its command replaced
// by the commands the shell runs, joined by "; ", each word decoded as Bash
// decodes it (backslash escapes, line continuations, single and double quotes,
// $'...'), so a text rule written for "rm -rf" also meets r\m -rf. A word that
// holds an expansion is kept as written.
//
// A command the parser rejects is reported as bashUnparsable: a deny or ask
// rule must not be cleared by input nobody could decode.
func bashDecodedInput(toolName string, input []byte) (string, bashDecodeState) {
	if toolName != "Bash" {
		return "", bashNotDecoded
	}
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil {
		return "", bashUnparsable
	}
	var command string
	if json.Unmarshal(in["command"], &command) != nil || strings.TrimSpace(command) == "" {
		return "", bashNotDecoded
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return "", bashUnparsable
	}
	printer := syntax.NewPrinter()
	var cmds []string
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			if value, literal := decodedWord(w); literal {
				words[i] = value
				continue
			}
			var sb strings.Builder
			_ = printer.Print(&sb, w)
			words[i] = sb.String()
		}
		cmds = append(cmds, strings.Join(words, " "))
		return true
	})
	if len(cmds) == 0 {
		return "", bashNotDecoded
	}
	// "; " and not a newline: JSON writes a newline as \n, and its "n" would
	// glue to the next word (no word boundary before "rm" in "\nrm"). No HTML
	// escaping, so < > & read as they do in the input as written.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(strings.Join(cmds, "; ")) != nil {
		return "", bashUnparsable
	}
	in["command"] = bytes.Clone(bytes.TrimSpace(buf.Bytes()))
	buf.Reset()
	if enc.Encode(in) != nil {
		return "", bashUnparsable
	}
	return string(bytes.TrimSpace(buf.Bytes())), bashDecoded
}

// decodedWord returns a word's text when the shell fixes it before running it
// (quotes and backslash escapes removed). A word holding an expansion, glob or
// brace expansion is not fixed and is reported as not literal.
func decodedWord(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				return "", false
			}
			sb.WriteString(s)
		case *syntax.SglQuoted:
			// $'...' is fixed text too, once its escapes are decoded.
			if p.Dollar {
				sb.WriteString(unescapeANSIC(p.Value))
				continue
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", false
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					return "", false
				}
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			return "", false
		}
	}
	return sb.String(), true
}

func unescapeBareLit(s string) (string, bool) {
	var sb strings.Builder
	sb.Grow(len(s))
	hasOpenBrace := false
	hasCloseBrace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			i++
			if s[i] == '\n' {
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
		sb.WriteByte(c)
	}
	if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
		return "", false
	}
	return sb.String(), true
}

func unescapeDblQuotedLit(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '"', '$', '`', '\\':
				i++
				sb.WriteByte(s[i])
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// unescapeANSIC decodes the body of a $'...' string as Bash does. An unknown
// escape is kept as written, backslash included.
func unescapeANSIC(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'e', 'E':
			sb.WriteByte(0x1b)
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case '\\', '\'', '"', '?':
			sb.WriteByte(e)
		case 'c':
			if i+1 < len(s) {
				i++
				sb.WriteByte(s[i] & 0x1f)
			} else {
				sb.WriteString(`\c`)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 16)
			sb.WriteByte(byte(v))
			i = j - 1
		case 'x', 'u', 'U':
			digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(s) && j <= i+digits && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				sb.WriteByte('\\')
				sb.WriteByte(e)
				continue
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			if e == 'x' {
				sb.WriteByte(byte(v))
			} else {
				sb.WriteRune(rune(v))
			}
			i = j - 1
		default:
			sb.WriteByte('\\')
			sb.WriteByte(e)
		}
	}
	return sb.String()
}
