package sanitizer

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// Go's regexp matcher spends roughly the same time per character on every pattern,
// so running forty patterns over three views of a long output is slow. Most of
// them need words that the text does not contain. requiredLiterals reads, from a
// pattern's syntax tree, a condition on literal substrings that every match
// satisfies; scan skips the pattern when the condition fails. The condition is
// derived, never written by hand, so skipping never changes a result. The browser
// engine runs every pattern and needs no prefilter.

type literalNeed struct {
	op   byte // 't' always true, 'l' literal, '&' all of kids, '|' any of kids
	lit  string
	kids []literalNeed
}

var always = literalNeed{op: 't'}

func requiredLiterals(re *regexp.Regexp) literalNeed {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return always
	}
	return needOf(tree.Simplify())
}

func needOf(re *syntax.Regexp) literalNeed {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 {
			return always
		}
		return literalNeed{op: 'l', lit: string(re.Rune)}
	case syntax.OpCapture:
		return needOf(re.Sub[0])
	case syntax.OpPlus:
		return needOf(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return needOf(re.Sub[0])
		}
		return always
	case syntax.OpConcat:
		var kids []literalNeed
		for _, sub := range re.Sub {
			if n := needOf(sub); n.op != 't' {
				kids = append(kids, n)
			}
		}
		switch len(kids) {
		case 0:
			return always
		case 1:
			return kids[0]
		}
		return literalNeed{op: '&', kids: kids}
	case syntax.OpAlternate:
		kids := make([]literalNeed, 0, len(re.Sub))
		for _, sub := range re.Sub {
			n := needOf(sub)
			if n.op == 't' {
				return always
			}
			kids = append(kids, n)
		}
		return literalNeed{op: '|', kids: kids}
	}
	return always // character classes, optional parts, anchors and word boundaries
}

type literalCache struct {
	view string
	seen map[string]bool
}

func (n literalNeed) holds(c *literalCache) bool {
	switch n.op {
	case 'l':
		v, ok := c.seen[n.lit]
		if !ok {
			v = strings.Contains(c.view, n.lit)
			c.seen[n.lit] = v
		}
		return v
	case '&':
		for _, k := range n.kids {
			if !k.holds(c) {
				return false
			}
		}
		return true
	case '|':
		for _, k := range n.kids {
			if k.holds(c) {
				return true
			}
		}
		return false
	}
	return true
}
