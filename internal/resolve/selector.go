// Package resolve evaluates group selectors against the prefixes in an
// intent. A selector such as "tag:prod AND tag:app-tier" names the prefixes a
// group covers; a selector that matches nothing is an error, because an empty
// group silently widens or narrows a policy.
package resolve

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

// ErrEmptySelection reports that a selector parsed but matched no prefix.
var ErrEmptySelection = errors.New("selector matched no prefixes")

// Selector is a parsed selector expression.
type Selector struct {
	raw  string
	root node
}

// ParseSelector compiles a selector expression.
//
// Grammar, tightest binding first:
//
//	primary := ("tag:" | "site:") value | "(" expression ")"
//	not     := "NOT" not | primary
//	and     := not { "AND" not }
//	or      := and { "OR" and }
//
// Keywords are case insensitive.
func ParseSelector(expr string) (*Selector, error) {
	terms := lex(expr)
	if len(terms) == 0 {
		return nil, errors.New("selector is empty")
	}
	p := &parser{tokens: terms}
	root, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("selector %q: %w", expr, err)
	}
	if tok, ok := p.peek(); ok {
		return nil, fmt.Errorf("selector %q: unexpected %q", expr, tok)
	}
	return &Selector{raw: strings.TrimSpace(expr), root: root}, nil
}

// String returns the selector as written.
func (s *Selector) String() string { return s.raw }

// Match reports whether p is selected.
func (s *Selector) Match(p intent.Prefix) bool { return s.root.match(p) }

// Select returns the prefixes matched by the selector, ordered by network.
// Matching nothing is an error.
func (s *Selector) Select(prefixes []intent.Prefix) ([]intent.Prefix, error) {
	selected := make([]intent.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if s.root.match(p) {
			selected = append(selected, p)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrEmptySelection, s.raw)
	}
	sortPrefixes(selected)
	return selected, nil
}

// node is one expression tree node.
type node interface {
	match(intent.Prefix) bool
}

type termNode struct {
	key   string // "tag" or "site"
	value string
}

func (n termNode) match(p intent.Prefix) bool {
	switch n.key {
	case "site":
		return strings.EqualFold(p.Site, n.value)
	case "tag":
		for _, tag := range p.Tags {
			if strings.EqualFold(tag, n.value) {
				return true
			}
		}
	}
	return false
}

type notNode struct{ child node }

func (n notNode) match(p intent.Prefix) bool { return !n.child.match(p) }

type andNode struct{ left, right node }

func (n andNode) match(p intent.Prefix) bool {
	return n.left.match(p) && n.right.match(p)
}

type orNode struct{ left, right node }

func (n orNode) match(p intent.Prefix) bool {
	return n.left.match(p) || n.right.match(p)
}

// lex splits an expression into words and parentheses.
func lex(expr string) []string {
	var tokens []string
	var word strings.Builder

	flush := func() {
		if word.Len() > 0 {
			tokens = append(tokens, word.String())
			word.Reset()
		}
	}

	for _, r := range expr {
		switch {
		case r == '(' || r == ')':
			flush()
			tokens = append(tokens, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			word.WriteRune(r)
		}
	}
	flush()
	return tokens
}

type parser struct {
	tokens []string
	pos    int
}

func (p *parser) peek() (string, bool) {
	if p.pos >= len(p.tokens) {
		return "", false
	}
	return p.tokens[p.pos], true
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || !strings.EqualFold(tok, "OR") {
			return left, nil
		}
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orNode{left: left, right: right}
	}
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || !strings.EqualFold(tok, "AND") {
			return left, nil
		}
		p.pos++
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = andNode{left: left, right: right}
	}
}

func (p *parser) parseNot() (node, error) {
	if tok, ok := p.peek(); ok && strings.EqualFold(tok, "NOT") {
		p.pos++
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	tok, ok := p.peek()
	if !ok {
		return nil, errors.New("expression ends early")
	}
	p.pos++

	if tok == "(" {
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		closing, ok := p.peek()
		if !ok || closing != ")" {
			return nil, errors.New("missing closing parenthesis")
		}
		p.pos++
		return inner, nil
	}
	if tok == ")" {
		return nil, errors.New("unexpected closing parenthesis")
	}
	return parseTerm(tok)
}

func parseTerm(tok string) (node, error) {
	key, value, found := strings.Cut(tok, ":")
	if !found {
		return nil, fmt.Errorf("term %q must look like tag:<value> or site:<value>", tok)
	}
	key = strings.ToLower(key)
	if key != "tag" && key != "site" {
		return nil, fmt.Errorf("term %q uses unknown prefix %q, use tag: or site:", tok, key)
	}
	if value == "" {
		return nil, fmt.Errorf("term %q needs a value after the colon", tok)
	}
	for _, r := range value {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' && r != '.' {
			return nil, fmt.Errorf("term %q has unsupported character %q", tok, r)
		}
	}
	return termNode{key: key, value: value}, nil
}
