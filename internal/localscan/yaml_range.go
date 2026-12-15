package localscan

import (
	"sort"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// yaml.v3 exposes start positions only. The next syntax node bounds the scan
// for a scalar's end; aliases are references, not source children.
func yamlScalarEnds(doc *yaml.Node, lines []string) map[*yaml.Node]int {
	ends := make(map[*yaml.Node]int)
	var previous *yaml.Node
	var visit func(*yaml.Node)
	visit = func(node *yaml.Node) {
		if previous != nil {
			if end := yamlScalarEnd(previous, lines, node.Line); end > previous.Line {
				ends[previous] = end
			}
			previous = nil
		}
		if node.Kind == yaml.ScalarNode && node.Value != "" {
			previous = node
		}
		for _, child := range node.Content {
			visit(child)
		}
	}
	visit(doc)
	if previous != nil {
		ends[previous] = yamlScalarEnd(previous, lines, len(lines)+1)
	}
	return ends
}

// Folding changes YAML whitespace, but not the ordered non-whitespace bytes.
// Store contiguous source runs rather than one position per byte.
func yamlBlockPosition(node *yaml.Node, lines []string, base int) func(int) (int, int) {
	header, _ := yamlScalarStart(lines, node.Line, len(lines), node.Column)
	type run struct{ start, end, line, column int }
	var runs []run
	value := node.Value
	offset, column := 0, 0
	line := header + 1
	for offset < len(value) {
		if yamlSpace(value[offset]) {
			offset++
			continue
		}
		for line <= len(lines) {
			if column == len(lines[line-1]) {
				line, column = line+1, 0
			} else if yamlSpace(lines[line-1][column]) {
				column++
			} else {
				break
			}
		}
		if line > len(lines) {
			return nil
		}
		raw, start, startColumn := lines[line-1], offset, column
		for offset < len(value) && !yamlSpace(value[offset]) && column < len(raw) && value[offset] == raw[column] {
			offset, column = offset+1, column+1
		}
		if offset == start {
			return nil
		}
		runs = append(runs, run{start, offset, base + line - 1, startColumn + 1})
	}
	if len(runs) == 0 {
		return nil
	}
	return func(offset int) (int, int) {
		i := sort.Search(len(runs), func(i int) bool { return runs[i].end > offset })
		if i == len(runs) {
			i--
		}
		r := runs[i]
		return r.line, r.column + max(0, min(offset, r.end-1)-r.start)
	}
}

func yamlSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func blockPositionWithoutBOM(position func(int) (int, int), bom, size int) func(int) (int, int) {
	return func(offset int) (int, int) {
		if offset >= bom {
			offset += size
		}
		return position(offset)
	}
}

func jsonBlockPosition(position func(int) (int, int), str jsonString, text string) func(int) (int, int) {
	start := str.offset
	project := func(offset int) (int, int) { return position(start + max(0, offset)) }
	if str.column > 0 && !str.plain {
		for i := start; i < len(text); i++ {
			switch text[i] {
			case '\\':
				i++
			case '"':
				return unescapedBlockPosition(project, text[start:i])
			}
		}
	}
	return project
}

func unescapedBlockPosition(position func(int) (int, int), before string) func(int) (int, int) {
	type replacement struct{ start, end, original, delta int }
	var replacements []replacement
	delta := 0
	for _, loc := range jsonEscape.FindAllStringIndex(before, -1) {
		size := len(unescapeLayer(before[loc[0]:loc[1]]))
		start := loc[0] - delta
		delta += loc[1] - loc[0] - size
		replacements = append(replacements, replacement{start, start + size, loc[0], delta})
	}
	return func(offset int) (int, int) {
		i := sort.Search(len(replacements), func(i int) bool { return replacements[i].end > offset })
		if i < len(replacements) && offset >= replacements[i].start {
			return position(replacements[i].original)
		}
		if i > 0 {
			offset += replacements[i-1].delta
		}
		return position(offset)
	}
}
func yamlScalarEnd(node *yaml.Node, lines []string, nextLine int) int {
	start := node.Line
	if start < 1 || start >= nextLine || start > len(lines) {
		return start
	}
	style := node.Style & (yaml.SingleQuotedStyle | yaml.DoubleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle)
	last := min(nextLine, len(lines))
	body, column := yamlScalarStart(lines, start, last, node.Column)
	if style == yaml.SingleQuotedStyle || style == yaml.DoubleQuotedStyle {
		quote := byte('"')
		if style == yaml.SingleQuotedStyle {
			quote = '\''
		}
		if end := quotedYAMLEnd(lines, body, last, column, quote); end != 0 {
			return end
		}
		return start
	}
	block := style == yaml.LiteralStyle || style == yaml.FoldedStyle
	if block {
		body, column = body+1, 0
	}
	// Plain and block styles preserve all non-whitespace bytes. Folding,
	// indentation and chomping do not change where the last such byte occurs.
	remaining := len(node.Value) - strings.Count(node.Value, " ") - strings.Count(node.Value, "\t") -
		strings.Count(node.Value, "\r") - strings.Count(node.Value, "\n")
	if remaining == 0 {
		return start
	}
	for line := body; line <= last; line++ {
		text := lines[line-1]
		if line == body {
			text = text[column:]
		}
		for i := 0; i < len(text); i++ {
			if text[i] == ' ' || text[i] == '\t' || text[i] == '\r' {
				continue
			}
			remaining--
			if remaining == 0 {
				if block {
					suffix := node.Value[len(strings.TrimRight(node.Value, " \t\r\n")):]
					trailing := strings.Count(suffix, "\n")
					for trailing > 1 && line < last && strings.TrimSpace(lines[line]) == "" {
						line++
						trailing--
					}
				}
				return line
			}
		}
	}
	return start
}

func yamlScalarStart(lines []string, start, last, column int) (line, offset int) {
	for i := 1; i < column && offset < len(lines[start-1]); i++ {
		_, size := utf8.DecodeRuneInString(lines[start-1][offset:])
		offset += size
	}
	for line := start; line <= last; line++ {
		text := lines[line-1]
		for offset < len(text) {
			switch text[offset] {
			case ' ', '\t', '\r':
				offset++
			case '#':
				offset = len(text)
			case '&', '!':
				for offset < len(text) && !strings.ContainsRune(" \t\r", rune(text[offset])) {
					offset++
				}
			default:
				return line, offset
			}
		}
		offset = 0
	}
	return last, len(lines[last-1])
}

func quotedYAMLEnd(lines []string, start, last, offset int, quote byte) int {
	if offset >= len(lines[start-1]) || lines[start-1][offset] != quote {
		return 0
	}
	offset++
	for line := start; line <= last; line++ {
		text := lines[line-1]
		for i := offset; i < len(text); i++ {
			switch {
			case quote == '"' && text[i] == '\\':
				i++
			case text[i] == quote:
				if quote == '\'' && i+1 < len(text) && text[i+1] == quote {
					i++
				} else {
					return line
				}
			}
		}
		offset = 0
	}
	return 0
}
