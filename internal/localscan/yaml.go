package localscan

import (
	"bytes"
	"encoding/base64"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

var (
	yamlDocStart = regexp.MustCompile(`(?m)^(?:%[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\r?\n)*)*---(?:[ \t][^\r\n]*|\r?$)`)
	unityTag     = regexp.MustCompile(`(?m)^(---[ \t]+)!u![0-9]+([ \t]+&[^ \t\r\n]+)(?:[ \t]+stripped)?[ \t]*\r?$`)
)

const (
	unityProjectSettingsPath = "ProjectSettings/ProjectSettings.asset"
	unityPlayerSettingsKey   = "PlayerSettings"
	unityPackagePasswordKey  = "psp2PackagePassword"
)

// unityGenericExemptions returns the psp2PackagePassword scalars directly under
// PlayerSettings in a Unity ProjectSettings.asset document. Their values are not
// credentials, so only generic detection skips them.
func unityGenericExemptions(path string, root *yaml.Node) map[*yaml.Node]bool {
	path = filepath.ToSlash(path)
	if path != unityProjectSettingsPath && !strings.HasSuffix(path, "/"+unityProjectSettingsPath) ||
		root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	var exempt map[*yaml.Node]bool
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, settings := root.Content[i], root.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Value != unityPlayerSettingsKey || settings.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(settings.Content); j += 2 {
			name, value := settings.Content[j], settings.Content[j+1]
			if name.Kind == yaml.ScalarNode && name.Value == unityPackagePasswordKey && value.Kind == yaml.ScalarNode {
				if exempt == nil {
					exempt = make(map[*yaml.Node]bool)
				}
				exempt[value] = true
			}
		}
	}
	return exempt
}

func yamlFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml", ".asset", ".prefab", ".unity":
		return true
	}
	return false
}

func (s *contentScan) yaml(frag Fragment, text string) string {
	documents := yamlDocStart.FindAllStringIndex(text, -1)
	base, start := max(frag.BaseLine, 1), 0
	status := StructuredDecoded
	scanDocument := func(end int) {
		doc := text[start:end]
		child := frag
		child.BaseLine, child.Content, child.scalarStart = base, doc, 0
		if !s.yamlDocument(child) {
			frag.issues.malformedYAML = true
			status = StructuredMalformed
			s.rawSelectedFragments(child, func(part Fragment, _ int) {
				findings := s.scanner.ScanFragment(part)
				for i := range findings {
					f := &findings[i]
					f.verificationPattern, f.rawSecret = "", ""
					if !rawYAMLValueBounded(part.Content, *f) {
						f.noFingerprint = true
						f.Detail = "secret value boundaries could not be established in malformed YAML"
					}
				}
				s.results = append(s.results, findings...)
			})
		}
		base += strings.Count(doc, "\n")
		start = end
	}
	for _, doc := range documents {
		if doc[0] > start {
			scanDocument(doc[0])
		}
	}
	scanDocument(len(text))
	return status
}

func (s *contentScan) yamlDocument(frag Fragment) bool {
	text := frag.Content
	switch strings.ToLower(filepath.Ext(frag.FilePath)) {
	case ".asset", ".prefab", ".unity":
		// Unity declares !u! once for the stream, but applies it to later documents too.
		text = unityTag.ReplaceAllString(text, `$1$2`)
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if err := decoder.Decode(&document); err == io.EOF {
		// Comment-only documents (including a preamble before the first
		// "---") decode to nothing, so scan their source text directly.
		s.rawSelected(frag)
		return true
	} else if err != nil {
		// Parser errors may contain source values. Report only the category.
		return false
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); err != io.EOF {
		return false
	}
	for _, node := range document.Content {
		source := strings.Split(text, "\n")
		frag.DecodePath = decodeStep(frag.DecodePath, "yaml")
		var ends map[*yaml.Node]int
		lastLine := frag.BaseLine + strings.Count(text, "\n")
		if len(s.lines) > 0 && !slices.ContainsFunc(s.lines, func(r LineRange) bool {
			return r.Start <= frag.BaseLine && r.End >= lastLine
		}) {
			ends = yamlScalarEnds(node, source)
		}
		frag.literalBase64 = true
		s.genericExempt = unityGenericExemptions(frag.FilePath, node)
		s.yamlNode(frag, node, source, ends, "", false, false, 0)
		s.yamlUnscanned(frag, node, source, newYAMLCommentIndex(source))
	}
	return true
}

func (s *contentScan) yamlNode(frag Fragment, node *yaml.Node, source []string, ends map[*yaml.Node]int, key string, secretData, encoded bool, depth int) {
	if depth > 0 && !s.take(1+len(key)+len(node.Value)) {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		isSecret := false
		for i := 0; i < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Kind == yaml.ScalarNode && k.Value == "kind" {
				isSecret = v.Kind == yaml.ScalarNode && v.Value == "Secret"
			}
		}
		for i := 0; i < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			name := ""
			if k.Kind == yaml.ScalarNode {
				name = k.Value
			}
			s.yamlNode(frag, v, source, ends, name, isSecret && name == "data", secretData || encoded, depth)
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			s.yamlNode(frag, child, source, ends, key, false, encoded || secretData, depth)
		}
	case yaml.AliasNode:
		line := fragmentLine(frag, node.Line)
		if depth < s.scanner.options.DecodeDepth && s.includes(line) {
			frag.Line = line
			if frag.sourceColumn == 0 {
				frag.sourceColumn = node.Column
			}
			frag.DecodePath = decodeStep(frag.DecodePath, "alias")
			if frag.sourceLine == "" && node.Line > 0 && node.Line <= len(source) {
				frag.sourceLine = source[node.Line-1]
			}
			s.yamlNode(frag, node.Alias, nil, nil, key, secretData, encoded, depth+1)
		}
	case yaml.ScalarNode:
		line := fragmentLine(frag, node.Line)
		end := fragmentLine(frag, max(ends[node], node.Line))
		if !s.overlaps(line, end) {
			return
		}
		child := frag
		child.Line, child.columnOffset = line, -1
		child.scalarSelected = true
		if child.sourceLine == "" && node.Line > 0 && node.Line <= len(source) {
			child.sourceLine = source[node.Line-1]
		}
		child.structuredLiteral = credentialKey(key)
		// Aliases are visited at a greater depth, so only the field itself is exempt.
		if depth == 0 && s.genericExempt[node] {
			child.genericExemptKey = key
		}
		if child.sourceColumn == 0 {
			child.sourceColumn = node.Column
		}
		value := node.Value
		child.Content, child.scalarStart = keyedValue(key, value), keyedValueStart(key, value)
		if source != nil && frag.Line == 0 && node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			child.blockPosition = yamlBlockPosition(node, source, frag.BaseLine)
			child.blockValue = child.blockPosition != nil
			if !child.blockValue && !s.includes(line) {
				return
			}
			if child.Content != value {
				child.blockShift = len(key) + len(`"": "`) - (len(value) - len(strings.TrimLeftFunc(value, unicode.IsSpace)))
			}
		}
		if encoded {
			if depth >= s.scanner.options.DecodeDepth {
				return
			}
			data, err := base64.StdEncoding.Strict().DecodeString(value)
			if err != nil || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				frag.issues.invalidBase64 = true
				return
			}
			if !s.take(len(data)) {
				return
			}
			value = string(data)
			depth++
			child.DecodePath = decodeStep(child.DecodePath, "base64")
			if child.blockPosition != nil {
				child.Line, child.sourceColumn = child.blockPosition(0)
				child.blockPosition = nil
				if !s.includes(child.Line) {
					return
				}
			}
			child.Content, child.scalarStart = keyedValue(key, value), keyedValueStart(key, value)
		}
		s.value(child, value, key, depth)
	}
}

func rawYAMLValueBounded(text string, finding Finding) bool {
	if finding.urlQueryValue {
		return true
	}
	if finding.pemMatch {
		canonical, _ := completePEM(text[finding.startOffset:])
		return canonical != ""
	}
	// A fixed-length regex may match only a prefix of a longer token.
	return (finding.startOffset == 0 || strings.ContainsRune(" \t\r\n\"'=:,[{", rune(text[finding.startOffset-1]))) &&
		(finding.endOffset == len(text) || strings.ContainsRune(" \t\r\n\"',;]}", rune(text[finding.endOffset])))
}

// yamlUnscanned scans source regions that decoded values do not cover: comments
// and the keys of mappings whose values are containers.
// yamlCommentIndex groups source lines by the length of each suffix that
// starts at '#' (trailing whitespace removed), so locating a comment only
// compares lines that can end with it. Keys are integers, keeping indexing
// linear even for lines made of many '#' characters.
type yamlCommentIndex struct {
	trimmed []string
	lines   map[int][]int
	seen    map[int]bool
}

func newYAMLCommentIndex(source []string) *yamlCommentIndex {
	index := &yamlCommentIndex{trimmed: make([]string, len(source)), lines: make(map[int][]int), seen: make(map[int]bool)}
	for i, line := range source {
		trimmed := strings.TrimRight(line, " \t\r")
		index.trimmed[i] = trimmed
		for offset, c := range []byte(trimmed) {
			if c == '#' {
				length := len(trimmed) - offset
				index.lines[length] = append(index.lines[length], i)
			}
		}
	}
	return index
}

func (s *contentScan) yamlUnscanned(frag Fragment, node *yaml.Node, source []string, comments *yamlCommentIndex) {
	if node == nil || node.Kind == yaml.AliasNode {
		return
	}
	for _, comment := range []string{node.HeadComment, node.LineComment, node.FootComment} {
		for text := range strings.SplitSeq(comment, "\n") {
			text = strings.TrimSpace(text)
			if text == "" {
				continue
			}
			if !strings.HasPrefix(text, "#") {
				continue
			}
			// A comment runs to the end of its line; an earlier occurrence
			// inside a quoted scalar is followed by its closing quote.
			for _, index := range comments.lines[len(text)] {
				if comments.seen[index] || !strings.HasSuffix(comments.trimmed[index], text) {
					continue
				}
				comments.seen[index] = true
				column := len(strings.TrimRight(source[index], " \t\r")) - len(text)
				s.yamlRaw(frag, text, index+1, column+1)
				break
			}
		}
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Kind == yaml.ScalarNode && !yamlKeyScannedWithValue(k, v) {
				s.yamlRaw(frag, k.Value, k.Line, k.Column)
			}
		}
	}
	for _, child := range node.Content {
		s.yamlUnscanned(frag, child, source, comments)
	}
}

// yamlKeyScannedWithValue reports whether yamlNode includes the key in the
// synthesized text of its scalar value, so the key needs no separate scan.
func yamlKeyScannedWithValue(k, v *yaml.Node) bool {
	if v.Kind == yaml.AliasNode {
		v = v.Alias
	}
	if v == nil || v.Kind != yaml.ScalarNode || k.Value == "" {
		return false
	}
	return keyedValue(k.Value, v.Value) != v.Value
}

func (s *contentScan) yamlRaw(frag Fragment, text string, line, column int) {
	line = fragmentLine(frag, line)
	if text == "" || !s.includes(line) {
		return
	}
	child := frag
	child.Content, child.Line = text, line
	child.sourceColumn, child.columnOffset = column, -1
	child.blockPosition, child.blockValue = nil, false
	child.literalBase64 = false
	s.results = append(s.results, s.scanner.ScanFragment(child)...)
}
