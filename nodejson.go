package varnir

import (
	"encoding/json"
	"errors"
	"unicode/utf8"
	"unsafe"
)

// parseNodeJSON parses a node's reply the way JSON.parse reads it, which the
// standard decoder does not (spec "Hostile replies", rules 6 and 7):
//
//   - a lone surrogate escape ("\ud800") is KEPT, as the three WTF-8 bytes of
//     that code unit, so "\ud800" and "\ud801" stay different strings
//     (encoding/json folds both into U+FFFD, which would make two nodes that
//     disagree appear to agree). jsQuote writes such a unit back as the escape.
//   - a key that appears twice: the last one wins.
//   - the whole text must be one JSON value: trailing text is an error.
//   - numbers keep their text (json.Number); numbersToFloat converts them.
//
// Nesting beyond maxParseDepth is an error (whole reply unparseable) so an
// endless "[[[[" cannot exhaust the stack; the spec's 512 limit is applied
// per id later, by numbersToFloat.
const maxParseDepth = 10000

var errNodeJSON = errors.New("not a JSON text")

// maxNodeValues bounds the parsed tree (spec "Hostile replies", rule 8): the
// 8 MB byte cap alone allows 4 million "1," values, each costing tens of bytes
// once parsed. Scalars, containers and object keys all count, as they are
// parsed, so the tree never grows past the budget.
const maxNodeValues = 1_000_000

var errNodeValues = errors.New("reply holds more than 1000000 values")

type nodeParser struct {
	b []byte
	i int
	n int
}

func (p *nodeParser) count() error {
	p.n++
	if p.n > maxNodeValues {
		return errNodeValues
	}
	return nil
}

func parseNodeJSON(b []byte) (any, error) {
	p := &nodeParser{b: b}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, errNodeJSON
	}
	return v, nil
}

func (p *nodeParser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *nodeParser) lit(s string, v any) (any, error) {
	if len(p.b)-p.i < len(s) || string(p.b[p.i:p.i+len(s)]) != s {
		return nil, errNodeJSON
	}
	p.i += len(s)
	return v, nil
}

func (p *nodeParser) value(depth int) (any, error) {
	if depth > maxParseDepth || p.i >= len(p.b) {
		return nil, errNodeJSON
	}
	if err := p.count(); err != nil {
		return nil, err
	}
	switch c := p.b[p.i]; {
	case c == '{':
		p.i++
		m := map[string]any{}
		p.ws()
		if p.i < len(p.b) && p.b[p.i] == '}' {
			p.i++
			return m, nil
		}
		for {
			p.ws()
			if p.i >= len(p.b) || p.b[p.i] != '"' {
				return nil, errNodeJSON
			}
			if err := p.count(); err != nil {
				return nil, err
			}
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			p.ws()
			if p.i >= len(p.b) || p.b[p.i] != ':' {
				return nil, errNodeJSON
			}
			p.i++
			p.ws()
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v // last one wins
			p.ws()
			if p.i >= len(p.b) {
				return nil, errNodeJSON
			}
			if p.b[p.i] == ',' {
				p.i++
				continue
			}
			if p.b[p.i] == '}' {
				p.i++
				return m, nil
			}
			return nil, errNodeJSON
		}
	case c == '[':
		p.i++
		a := []any{}
		p.ws()
		if p.i < len(p.b) && p.b[p.i] == ']' {
			p.i++
			return a, nil
		}
		for {
			p.ws()
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
			p.ws()
			if p.i >= len(p.b) {
				return nil, errNodeJSON
			}
			if p.b[p.i] == ',' {
				p.i++
				continue
			}
			if p.b[p.i] == ']' {
				p.i++
				return a, nil
			}
			return nil, errNodeJSON
		}
	case c == '"':
		return p.str()
	case c == 't':
		return p.lit("true", true)
	case c == 'f':
		return p.lit("false", false)
	case c == 'n':
		return p.lit("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.num()
	}
	return nil, errNodeJSON
}

func (p *nodeParser) num() (any, error) {
	s := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	digits := func() int {
		n := 0
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.i >= len(p.b) {
		return nil, errNodeJSON
	}
	if p.b[p.i] == '0' {
		p.i++
	} else if digits() == 0 {
		return nil, errNodeJSON
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return nil, errNodeJSON
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, errNodeJSON
		}
	}
	// A view into the reply body (never mutated), not a copy per number.
	return json.Number(unsafe.String(&p.b[s], p.i-s)), nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}

// wtf8 writes a code unit in the surrogate range as its three-byte form.
func wtf8(out []byte, u rune) []byte {
	return append(out, 0xE0|byte(u>>12), 0x80|byte(u>>6)&0x3F, 0x80|byte(u)&0x3F)
}

func (p *nodeParser) str() (string, error) {
	p.i++ // opening quote
	// Fast path: plain ASCII with no escape is one string, with no scratch buffer.
	for j := p.i; j < len(p.b); j++ {
		c := p.b[j]
		if c == '"' {
			s := string(p.b[p.i:j])
			p.i = j + 1
			return s, nil
		}
		if c < 0x20 || c == '\\' || c >= 0x80 {
			break
		}
	}
	var out []byte
	for {
		if p.i >= len(p.b) {
			return "", errNodeJSON
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), nil
		case c < 0x20:
			return "", errNodeJSON
		case c == '\\':
			p.i++
			if p.i >= len(p.b) {
				return "", errNodeJSON
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				u, ok := hex4(p.b[p.i:])
				if !ok {
					return "", errNodeJSON
				}
				p.i += 4
				switch {
				case u >= 0xD800 && u <= 0xDBFF:
					// A high surrogate pairs only with an immediately following low one.
					if p.i+1 < len(p.b) && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
						if lo, ok := hex4(p.b[p.i+2:]); ok && lo >= 0xDC00 && lo <= 0xDFFF {
							p.i += 6
							out = utf8.AppendRune(out, 0x10000+(u-0xD800)<<10+(lo-0xDC00))
							continue
						}
					}
					out = wtf8(out, u)
				case u >= 0xDC00 && u <= 0xDFFF:
					out = wtf8(out, u)
				default:
					out = utf8.AppendRune(out, u)
				}
			default:
				return "", errNodeJSON
			}
		default:
			// Raw bytes: valid UTF-8 as is, an invalid byte as U+FFFD (what the
			// reference's text decoding gives).
			r, size := utf8.DecodeRune(p.b[p.i:])
			if r == utf8.RuneError && size == 1 {
				out = utf8.AppendRune(out, utf8.RuneError)
			} else {
				out = append(out, p.b[p.i:p.i+size]...)
			}
			p.i += size
		}
	}
}
