package localscan

import (
	goparser "go/parser"
	"go/scanner"
	"go/token"
	"path/filepath"
	"slices"
	"strings"

	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	yamltoken "github.com/goccy/go-yaml/token"
	"github.com/pelletier/go-toml/v2"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
	"mvdan.cc/sh/v3/syntax"
)

const (
	nativeAllowMarker   = "secure-kit:allow"
	gitleaksAllowMarker = "gitleaks:allow"
)

// commentSyntax identifies a source format whose line comments can carry
// allow directives.
type commentSyntax int

const (
	commentSyntaxNone commentSyntax = iota
	commentSyntaxGo
	commentSyntaxJSONC
	commentSyntaxYAML
	commentSyntaxPython
	commentSyntaxShell
	commentSyntaxTOML
)

// lineDirective holds the allow directives found in the line comment of one
// physical source line.
type lineDirective struct {
	gitleaks bool
	rule     string
}

// commentSyntaxFor returns the comment syntax of a supported file, or
// commentSyntaxNone when directives cannot be recognized in it.
func commentSyntaxFor(path, content string) commentSyntax {
	base := filepath.Base(path)
	switch strings.ToLower(filepath.Ext(base)) {
	case ".go":
		return commentSyntaxGo
	case ".jsonc":
		return commentSyntaxJSONC
	case ".yml", ".yaml":
		return commentSyntaxYAML
	case ".py":
		return commentSyntaxPython
	case ".sh", ".bash":
		return commentSyntaxShell
	case ".toml":
		return commentSyntaxTOML
	case "":
		if isShellShebang(content) {
			return commentSyntaxShell
		}
	}
	return commentSyntaxNone
}

// isShellShebang reports whether content starts with a shebang running a
// POSIX shell or Bash, directly or through env.
func isShellShebang(content string) bool {
	line, _, _ := strings.Cut(content, "\n")
	line = strings.TrimSuffix(line, "\r")
	if !strings.HasPrefix(line, "#!") {
		return false
	}
	fields := strings.Fields(line[2:])
	if len(fields) == 0 {
		return false
	}
	interpreter := filepath.Base(fields[0])
	if interpreter == "env" {
		interpreter = ""
		for _, field := range fields[1:] {
			if !strings.HasPrefix(field, "-") && !strings.Contains(field, "=") {
				interpreter = filepath.Base(field)
				break
			}
		}
	}
	return slices.Contains([]string{"sh", "bash", "dash", "ash"}, interpreter)
}

// parseAllowDirective parses the body of a line comment (the text after its
// comment marker). A directive must start the body, after optional
// whitespace, and be followed by whitespace or the end of the comment.
func parseAllowDirective(body string, native, gitleaks bool) (lineDirective, bool) {
	body = strings.TrimLeft(strings.TrimRight(body, "\r"), " \t")
	if gitleaks {
		if rest, ok := strings.CutPrefix(body, gitleaksAllowMarker); ok && (rest == "" || isDirectiveSpace(rest[0])) {
			return lineDirective{gitleaks: true}, true
		}
	}
	if native {
		if rest, ok := strings.CutPrefix(body, nativeAllowMarker); ok && rest != "" && isDirectiveSpace(rest[0]) {
			rest = strings.TrimLeft(rest, " \t")
			end := strings.IndexFunc(rest, func(r rune) bool { return r == ' ' || r == '\t' })
			if end < 0 {
				end = len(rest)
			}
			if rule := rest[:end]; validDirectiveRule(rule) {
				return lineDirective{rule: rule}, true
			}
		}
	}
	return lineDirective{}, false
}

func isDirectiveSpace(c byte) bool { return c == ' ' || c == '\t' }

// validDirectiveRule accepts any non-empty pattern ID; custom pattern IDs are
// unrestricted, so the exact PatternID comparison decides whether it applies.
func validDirectiveRule(rule string) bool {
	return rule != ""
}

// commentDirectives extracts the allow directives of every physical line of a
// complete source file. It reports false when the format is unsupported or
// its comments cannot be located reliably, in which case no finding may be
// suppressed.
func commentDirectives(path, content string, native, gitleaks bool) (map[int]lineDirective, bool) {
	kind := commentSyntaxFor(path, content)
	if kind == commentSyntaxNone {
		return nil, false
	}
	directives := make(map[int]lineDirective)
	add := func(line int, body string) {
		if directive, ok := parseAllowDirective(body, native, gitleaks); ok {
			directives[line] = directive
		}
	}
	var ok bool
	switch kind {
	case commentSyntaxGo:
		ok = goLineComments(content, add)
	case commentSyntaxJSONC:
		ok = jsoncLineComments(content, add)
	case commentSyntaxYAML:
		ok = yamlLineComments(content, add)
	case commentSyntaxPython:
		ok = pythonLineComments(content, add)
	case commentSyntaxShell:
		ok = shellLineComments(content, add)
	case commentSyntaxTOML:
		ok = tomlLineComments(content, add)
	}
	if !ok {
		logger.Debug("allow comments ignored because source comments could not be located", "file", path)
		return nil, false
	}
	return directives, true
}

// goLineComments reports the // comments of Go source with their physical
// lines, ignoring //line directives.
func goLineComments(content string, add func(int, string)) bool {
	if _, err := goparser.ParseFile(token.NewFileSet(), "", content, goparser.SkipObjectResolution); err != nil {
		return false
	}
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(content))
	var s scanner.Scanner
	failed := false
	s.Init(file, []byte(content), func(token.Position, string) { failed = true }, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT && strings.HasPrefix(lit, "//") {
			add(fset.PositionFor(pos, false).Line, lit[2:])
		}
	}
	return !failed
}

// jsoncLineComments reports the // comments of JSON with comments.
func jsoncLineComments(content string, add func(int, string)) bool {
	line := 1
	for i := 0; i < len(content); i++ {
		switch c := content[i]; {
		case c == '\n':
			line++
		case c == '"':
			for i++; i < len(content) && content[i] != '"'; i++ {
				switch content[i] {
				case '\\':
					// JSON strings cannot span lines, even after a backslash.
					if i+1 < len(content) && (content[i+1] == '\n' || content[i+1] == '\r') {
						return false
					}
					i++
				case '\n':
					return false
				}
			}
			if i >= len(content) {
				return false
			}
		case c == '/' && i+1 < len(content) && content[i+1] == '/':
			end := strings.IndexByte(content[i:], '\n')
			if end < 0 {
				end = len(content) - i
			}
			add(line, content[i+2:i+end])
			i += end - 1
		case c == '/' && i+1 < len(content) && content[i+1] == '*':
			end := strings.Index(content[i+2:], "*/")
			if end < 0 {
				return false
			}
			line += strings.Count(content[i:i+2+end], "\n")
			i += end + 3
		}
	}
	return true
}

// yamlLineComments reports the # comments of a YAML stream.
func yamlLineComments(content string, add func(int, string)) bool {
	if _, err := parser.ParseBytes([]byte(content), parser.ParseComments); err != nil {
		return false
	}
	for _, tk := range lexer.Tokenize(content) {
		if tk.Type == yamltoken.InvalidType {
			return false
		}
		if tk.Type == yamltoken.CommentType && tk.Position != nil {
			add(tk.Position.Line, tk.Value)
		}
	}
	return true
}

// shellLineComments reports the # comments of a POSIX shell or Bash script.
func shellLineComments(content string, add func(int, string)) bool {
	file, err := syntax.NewParser(syntax.KeepComments(true), syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(content), "")
	if err != nil {
		return false
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if comment, ok := node.(*syntax.Comment); ok && comment.Hash.IsValid() {
			add(int(comment.Hash.Line()), comment.Text)
		}
		return true
	})
	return true
}

// tomlLineComments reports the # comments of a valid TOML document.
func tomlLineComments(content string, add func(int, string)) bool {
	var document map[string]any
	if err := toml.Unmarshal([]byte(content), &document); err != nil {
		return false
	}
	line := 1
	for i := 0; i < len(content); i++ {
		switch c := content[i]; c {
		case '\n':
			line++
		case '#':
			end := strings.IndexByte(content[i:], '\n')
			if end < 0 {
				end = len(content) - i
			}
			add(line, content[i+1:i+end])
			i += end - 1
		case '"', '\'':
			quote := content[i : i+1]
			if strings.HasPrefix(content[i:], strings.Repeat(quote, 3)) {
				end := i + 3
				for {
					next := strings.Index(content[end:], strings.Repeat(quote, 3))
					if next < 0 {
						return false
					}
					if c == '"' && escapedAt(content, end+next) {
						end += next + 1
						continue
					}
					end += next + 3
					break
				}
				// A multi-line string may end with up to two extra quotes.
				for n := 0; n < 2 && end < len(content) && content[end] == c; n++ {
					end++
				}
				line += strings.Count(content[i:end], "\n")
				i = end - 1
				continue
			}
			for i++; i < len(content) && content[i] != c; i++ {
				if content[i] == '\n' {
					return false
				}
				if c == '"' && content[i] == '\\' {
					i++
				}
			}
			if i >= len(content) {
				return false
			}
		}
	}
	return true
}

// escapedAt reports whether the byte at index is preceded by an odd number of backslashes.
func escapedAt(content string, index int) bool {
	n := 0
	for j := index - 1; j >= 0 && content[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// pythonLineComments reports the # comments of Python source, skipping string
// literals including triple-quoted strings and f-string replacement fields.
func pythonLineComments(content string, add func(int, string)) bool {
	p := pythonLexer{content: content, line: 1, add: add}
	return p.code(0, false)
}

type pythonLexer struct {
	content string
	i       int
	line    int
	add     func(int, string)
}

// code lexes Python code until the end of the content or, inside an f-string
// replacement field, the closing brace at bracket depth zero.
func (p *pythonLexer) code(depth int, field bool) bool {
	for p.i < len(p.content) {
		c := p.content[p.i]
		switch {
		case c == '\n':
			p.line++
			p.i++
		case c == '#':
			end := strings.IndexByte(p.content[p.i:], '\n')
			if end < 0 {
				end = len(p.content) - p.i
			}
			if !field {
				p.add(p.line, p.content[p.i+1:p.i+end])
			}
			p.i += end
		case c == '\\':
			p.i += 2
			if p.i <= len(p.content) && p.content[p.i-1] == '\n' {
				p.line++
			}
		case c == '"' || c == '\'':
			if !p.str("") {
				return false
			}
		case isPythonIdentByte(c):
			start := p.i
			for p.i < len(p.content) && isPythonIdentByte(p.content[p.i]) {
				p.i++
			}
			if p.i < len(p.content) && (p.content[p.i] == '"' || p.content[p.i] == '\'') && isPythonStringPrefix(p.content[start:p.i]) {
				if !p.str(strings.ToLower(p.content[start:p.i])) {
					return false
				}
			}
		case c == '(' || c == '[' || c == '{':
			depth++
			p.i++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				if field && c == '}' {
					p.i++
					return true
				}
				return false
			}
			depth--
			p.i++
		case field && depth == 0 && (c == ':' || c == '!') && !strings.HasPrefix(p.content[p.i:], "!="):
			// A conversion or format spec ends the expression (a walrus at
			// depth zero must be parenthesized, so ":=" starts a spec); the spec is
			// literal text with optional nested replacement fields.
			for p.i++; p.i < len(p.content); p.i++ {
				switch p.content[p.i] {
				case '\n':
					p.line++
				case '{':
					p.i++
					if !p.code(0, true) {
						return false
					}
					p.i--
				case '}':
					p.i++
					return true
				}
			}
			return false
		default:
			p.i++
		}
	}
	return !field && depth == 0
}

// str lexes a string literal starting at a quote with the given lowercase prefix.
func (p *pythonLexer) str(prefix string) bool {
	quote := p.content[p.i]
	delimiter := string(quote)
	if strings.HasPrefix(p.content[p.i:], strings.Repeat(delimiter, 3)) {
		delimiter = strings.Repeat(delimiter, 3)
	}
	formatted := strings.ContainsAny(prefix, "ft")
	p.i += len(delimiter)
	for p.i < len(p.content) {
		c := p.content[p.i]
		switch {
		case strings.HasPrefix(p.content[p.i:], delimiter):
			p.i += len(delimiter)
			return true
		case formatted && (c == '{' || c == '}') && p.i+1 < len(p.content) && p.content[p.i+1] == c:
			p.i += 2
		case formatted && c == '{':
			p.i++
			if !p.code(0, true) {
				return false
			}
		case c == '\\':
			if strings.HasPrefix(p.content[p.i+1:], "\r\n") {
				p.line++
				p.i += 3
				continue
			}
			if p.i+1 < len(p.content) && p.content[p.i+1] == '\n' {
				p.line++
			}
			// A backslash never escapes the braces of a replacement field.
			if formatted && p.i+1 < len(p.content) && (p.content[p.i+1] == '{' || p.content[p.i+1] == '}') {
				p.i++
			} else {
				p.i += 2
			}
		case c == '\n':
			if len(delimiter) == 1 {
				return false
			}
			p.line++
			p.i++
		default:
			p.i++
		}
	}
	return false
}

func isPythonIdentByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// isPythonStringPrefix reports whether ident is a valid string literal prefix.
func isPythonStringPrefix(ident string) bool {
	switch strings.ToLower(ident) {
	case "r", "u", "b", "f", "t", "br", "rb", "fr", "rf", "tr", "rt":
		return true
	}
	return false
}

// allowProbe returns a detached copy of the first line of match when allow
// comments are enabled, so findings never pin the scanned source buffer.
func (s *Scanner) allowProbe(match string) string {
	if !s.options.AllowComments && !s.options.AllowGitleaksComments {
		return ""
	}
	return strings.Clone(firstLine(match))
}

// firstLine returns s up to its first line break, without a trailing '\r'.
func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSuffix(line, "\r")
}

// filterAllowComments removes findings whose physical start line carries a
// matching allow directive in the complete source of frag.
func (s *Scanner) filterAllowComments(frag Fragment, findings []Finding) []Finding {
	native, gitleaks := s.options.AllowComments, s.options.AllowGitleaksComments
	if !native && !gitleaks || len(findings) == 0 || frag.partialSource || frag.BaseLine != 0 || frag.Line != 0 {
		return findings
	}
	if (!native || !strings.Contains(frag.Content, nativeAllowMarker)) && (!gitleaks || !strings.Contains(frag.Content, gitleaksAllowMarker)) {
		return findings
	}
	directives, ok := commentDirectives(frag.FilePath, frag.Content, native, gitleaks)
	if !ok || len(directives) == 0 {
		return findings
	}
	before := len(findings)
	var lines []string
	findings = slices.DeleteFunc(findings, func(f Finding) bool {
		directive, found := directives[f.StartLine]
		if !found || !directive.gitleaks && directive.rule != f.PatternID {
			return false
		}
		// Findings attributed to a line by structure (e.g. a YAML scalar
		// starting at an anchor) or decoded from another representation must
		// still physically appear on the annotated line.
		if lines == nil {
			lines = strings.Split(frag.Content, "\n")
		}
		return f.allowProbe != "" && f.StartLine <= len(lines) && strings.Contains(lines[f.StartLine-1], f.allowProbe)
	})
	if removed := before - len(findings); removed > 0 {
		logger.Debug("suppressed findings by allow comments", "file", frag.FilePath, "findings", removed)
	}
	return findings
}
