package terraform

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// The HCL parser and evaluator are recursive. Go cannot recover from a stack
// overflow, so a hostile file could end the whole process. The tokenizer is not
// recursive, so these limits are checked on tokens before anything is parsed.
// Real files stay far below them.
const (
	maxNesting    = 100  // open brackets and templates
	maxOperators  = 2000 // operators in one file
	maxDirectives = 200  // template directives such as %{ if } in one file
)

// unsafe says why a file must not be parsed, or returns "".
func unsafe(name string, data []byte) string {
	if !strings.HasSuffix(name, ".json") {
		// The parser finds the same errors again and reports them.
		tokens, _ := hclsyntax.LexConfig(data, name, hcl.InitialPos) //nolint:errcheck // See above.
		c := &counter{}
		c.count(tokens)
		return c.problem()
	}
	if loopText.Match(data) {
		return "contains loops"
	}
	if jsonNesting(data) > maxNesting {
		return nestsTooDeeply
	}
	// Expressions in JSON files are templates inside strings.
	c := &counter{}
	for _, text := range jsonString.FindAll(data, -1) {
		if strings.Contains(string(text), "${") || strings.Contains(string(text), "%{") {
			tokens, _ := hclsyntax.LexTemplate(text, name, hcl.InitialPos) //nolint:errcheck // The parser reports the errors.
			c.count(tokens)
		}
	}
	return c.problem()
}

var (
	// loopText finds for expressions in JSON files, whose expressions cannot
	// be walked.
	loopText   = regexp.MustCompile(`[\[{]\s*for\s`)
	jsonString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
)

const nestsTooDeeply = "nests too deeply"

type counter struct {
	depth, deepest, operators, directives int
}

func (c *counter) problem() string {
	switch {
	case c.deepest > maxNesting:
		return nestsTooDeeply
	case c.operators > maxOperators:
		return fmt.Sprintf("has more than %d operators", maxOperators)
	case c.directives > maxDirectives:
		return fmt.Sprintf("has more than %d template directives", maxDirectives)
	}
	return ""
}

func (c *counter) count(tokens hclsyntax.Tokens) {
	for _, t := range tokens {
		switch t.Type { //nolint:exhaustive // Other tokens do not nest.
		case hclsyntax.TokenOBrace, hclsyntax.TokenOBrack, hclsyntax.TokenOParen, hclsyntax.TokenOQuote,
			hclsyntax.TokenOHeredoc, hclsyntax.TokenTemplateInterp:
			c.depth++
		case hclsyntax.TokenTemplateControl:
			c.depth++
			c.directives++
		case hclsyntax.TokenCBrace, hclsyntax.TokenCBrack, hclsyntax.TokenCParen, hclsyntax.TokenCQuote,
			hclsyntax.TokenCHeredoc, hclsyntax.TokenTemplateSeqEnd:
			if c.depth > 0 {
				c.depth--
			}
		case hclsyntax.TokenBang, hclsyntax.TokenMinus, hclsyntax.TokenPlus, hclsyntax.TokenStar,
			hclsyntax.TokenSlash, hclsyntax.TokenPercent, hclsyntax.TokenAnd, hclsyntax.TokenOr,
			hclsyntax.TokenEqualOp, hclsyntax.TokenNotEqual, hclsyntax.TokenLessThan, hclsyntax.TokenLessThanEq,
			hclsyntax.TokenGreaterThan, hclsyntax.TokenGreaterThanEq, hclsyntax.TokenQuestion:
			c.operators++
		}
		c.deepest = max(c.deepest, c.depth)
	}
}

// jsonNesting returns how deeply a JSON document nests.
func jsonNesting(data []byte) int {
	depth, deepest := 0, 0
	inside, escaped := false, false
	for _, b := range data {
		switch {
		case escaped:
			escaped = false
		case inside && b == '\\':
			escaped = true
		case b == '"':
			inside = !inside
		case inside:
		case b == '{' || b == '[':
			depth++
			deepest = max(deepest, depth)
		case b == '}' || b == ']':
			depth--
		}
	}
	return deepest
}
