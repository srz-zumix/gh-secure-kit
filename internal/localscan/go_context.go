package localscan

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
)

type sourceSpan struct {
	start int
	end   int
}

type goSourceContext struct {
	expressions      []sourceSpan
	rangeStatements  []sourceSpan
	rangeKeywords    []sourceSpan
	formatDirectives []sourceSpan
	tokens           []goSourceToken
	source           string
}

type goSourceToken struct {
	start int
	end   int
	kind  token.Token
}

var goFormatDirective = regexp.MustCompile(`^%(?:\[[0-9]+\])?[#0 +\-]*[0-9*]*(?:\.[0-9*]*)?[bcdoOxXUeEfFgGstTvqpw]`)

func newGoSourceContext(path, source string) *goSourceContext {
	if filepath.Ext(path) != ".go" || source == "" || !containsAnyKeyword(source, genericKeywords) {
		return nil
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, source, parser.ParseComments)
	if err != nil {
		return nil
	}

	context := &goSourceContext{source: source}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.RangeStmt:
			start := fset.Position(node.TokPos).Offset
			context.rangeStatements = append(context.rangeStatements, sourceSpan{
				start: start,
				end:   fset.Position(node.X.Pos()).Offset,
			})
		case *ast.CallExpr:
			context.expressions = append(context.expressions, sourceSpan{
				start: fset.Position(node.Pos()).Offset,
				end:   fset.Position(node.End()).Offset,
			})
			context.addFormatDirectives(fset, source, node)
		case ast.Expr:
			context.expressions = append(context.expressions, sourceSpan{
				start: fset.Position(node.Pos()).Offset,
				end:   fset.Position(node.End()).Offset,
			})
		}
		return true
	})

	fileToken := fset.File(file.Pos())
	if fileToken == nil {
		return nil
	}
	var sourceScanner scanner.Scanner
	sourceScanner.Init(fileToken, []byte(source), nil, scanner.ScanComments)
	for {
		pos, kind, literal := sourceScanner.Scan()
		if kind == token.EOF {
			break
		}
		start := fileToken.Offset(pos)
		length := len(literal)
		if length == 0 {
			length = len(kind.String())
		}
		context.tokens = append(context.tokens, goSourceToken{
			start: start,
			end:   start + length,
			kind:  kind,
		})
		if kind == token.RANGE {
			for _, statement := range context.rangeStatements {
				if statement.start <= start && start < statement.end {
					context.rangeKeywords = append(context.rangeKeywords, sourceSpan{
						start: start,
						end:   start + len("range"),
					})
				}
			}
		}
	}
	return context
}

func (c *goSourceContext) addFormatDirectives(fset *token.FileSet, source string, call *ast.CallExpr) {
	formatIndex, ok := goFormatArgument(call)
	if !ok || formatIndex >= len(call.Args) {
		return
	}
	literal, ok := call.Args[formatIndex].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return
	}
	start := fset.Position(literal.Pos()).Offset
	end := fset.Position(literal.End()).Offset
	if start < 0 || end > len(source) || start >= end {
		return
	}
	raw := source[start:end]
	if len(raw) < 2 {
		return
	}
	contentStart, contentEnd := start+1, end-1
	if raw[0] == '`' {
		contentStart, contentEnd = start+1, end-1
	}
	for i := contentStart; i < contentEnd; i++ {
		if source[i] != '%' || escapedPercent(source, i, contentStart) {
			continue
		}
		match := goFormatDirective.FindStringIndex(source[i:contentEnd])
		if match != nil && match[0] == 0 {
			c.formatDirectives = append(c.formatDirectives, sourceSpan{start: i, end: i + match[1]})
			i += match[1] - 1
		}
	}
}

func goFormatArgument(call *ast.CallExpr) (int, bool) {
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return 0, false
	}
	receiver, isPackage := fn.X.(*ast.Ident)
	if isPackage && receiver.Name == "fmt" {
		switch fn.Sel.Name {
		case "Errorf", "Printf", "Sprintf":
			return 0, true
		case "Fprintf":
			return 1, true
		default:
			return 0, false
		}
	}
	switch fn.Sel.Name {
	case "Errorf", "Fatalf", "Logf", "Skipf":
		return 0, true
	default:
		return 0, false
	}
}

func escapedPercent(source string, index, lowerBound int) bool {
	count := 0
	for i := index - 1; i >= lowerBound && source[i] == '%'; i-- {
		count++
	}
	return count%2 == 1
}

func (c *goSourceContext) excludes(start, end int) bool {
	if c == nil || start < 0 || end <= start {
		return false
	}
	if c.isFormatCandidate(start, end) || containsSourceSpan(c.rangeKeywords, start, end) {
		return true
	}
	first, last, found := -1, -1, false
	for i, sourceToken := range c.tokens {
		if sourceToken.end <= start {
			continue
		}
		if sourceToken.start >= end {
			break
		}
		if sourceToken.start < start || sourceToken.end > end || !goExpressionToken(sourceToken.kind) {
			return false
		}
		if !found {
			first = i
			found = true
		}
		last = i
	}
	if !found || c.tokens[first].start != start || c.tokens[last].end != end {
		return false
	}
	for _, expression := range c.expressions {
		if expression.start <= start && end <= expression.end {
			return true
		}
	}
	return false
}

func (c *goSourceContext) isFormatCandidate(start, end int) bool {
	for _, directive := range c.formatDirectives {
		if directive.start != start || directive.end > end {
			continue
		}
		if strings.Trim(c.source[directive.end:end], " \t,:;)]}") == "" {
			return true
		}
	}
	return false
}

func containsSourceSpan(spans []sourceSpan, start, end int) bool {
	for _, span := range spans {
		if span.start == start && span.end == end {
			return true
		}
	}
	return false
}

func goExpressionToken(kind token.Token) bool {
	switch kind {
	case token.IDENT, token.PERIOD, token.LPAREN, token.RPAREN, token.LBRACK, token.RBRACK,
		token.COMMA, token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.AND, token.OR,
		token.XOR, token.SHL, token.SHR, token.AND_NOT, token.LAND, token.LOR, token.ARROW,
		token.EQL, token.LSS, token.GTR, token.ASSIGN, token.NOT, token.NEQ, token.LEQ, token.GEQ:
		return true
	default:
		return false
	}
}
