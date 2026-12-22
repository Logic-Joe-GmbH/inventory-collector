package main

import (
	"encoding/json/jsontext"
	"io"
)

// jsontext checks syntax, UTF-8 and duplicate names (including escaped
// aliases). Unwind to the response boundary without exposing parser errors.
type parser struct{ *jsontext.Decoder }

func require(ok bool) {
	if !ok {
		panic("invalid")
	}
}

func parse(r io.Reader, read func(*parser)) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	p := parser{jsontext.NewDecoder(r)}
	read(&p)
	_, err := p.ReadToken()
	return err == io.EOF
}

func (p *parser) token(kind jsontext.Kind) jsontext.Token {
	t, err := p.ReadToken()
	require(err == nil && t.Kind() == kind && p.StackDepth() <= 32)
	return t
}

func (p *parser) value() string {
	s := p.token('"').String()
	require(len(s) <= 255)
	return s
}

func (p *parser) array(item func()) {
	p.token('[')
	for p.PeekKind() != ']' {
		item()
	}
	p.token(']')
}

func (p *parser) object(field func(string)) {
	p.token('{')
	for p.PeekKind() != '}' {
		field(p.token('"').String())
	}
	p.token('}')
}

// Skip scalars without decoding them. Walk delimiters even in unknown
// objects to enforce the same depth limit everywhere.
func (p *parser) skip() {
	switch p.PeekKind() {
	case '{':
		p.token('{')
		for p.PeekKind() != '}' {
			p.token('"')
			p.skip()
		}
		p.token('}')
	case '[':
		p.array(p.skip)
	default:
		require(p.SkipValue() == nil)
	}
}
