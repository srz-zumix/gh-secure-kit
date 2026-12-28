package localscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/srz-zumix/go-gh-extension/pkg/logger"
	"go.yaml.in/yaml/v3"
)

const (
	StructuredDecoded   = "decoded"
	StructuredMalformed = "malformed_raw_fallback"
)

type contentScan struct {
	scanner *Scanner
	lines   []LineRange
	budget  int
	limited bool
	results []Finding
	// genericExempt holds YAML scalars of the current document excluded from generic detection.
	genericExempt map[*yaml.Node]bool
}

type contentIssues struct {
	oversizedGeneric bool
	oversizedLiteral bool
	invalidBase64    bool
	malformedYAML    bool
}

// ScanContent scans a file or hunk, optionally restricting findings to source lines.
func (s *Scanner) ScanContent(frag Fragment, lines []LineRange) ([]Finding, string) {
	results, status, _ := s.ScanContentWithDetail(frag, lines)
	return results, status
}

// ScanContentWithDetail also returns a value-free description of skipped content.
func (s *Scanner) ScanContentWithDetail(frag Fragment, lines []LineRange) ([]Finding, string, string) {
	if frag.keyFormat != "" {
		return s.ScanKeyFile(frag, []byte(frag.Content), frag.keyFormat), "", ""
	}
	// Reserve the original file's share for baseline scanning; recursive
	// decoding must not prevent later plaintext values from being scanned.
	scan := contentScan{scanner: s, lines: lines, budget: 3 * len(frag.Content)}
	var issues contentIssues
	frag.issues = &issues
	content := stripJSONBOM(frag.Content)
	known, jsonl := jsonFileType(frag.FilePath)
	isYAML := yamlFile(frag.FilePath)
	if known || !isYAML && looksLikeJSON(content) {
		// Each synthesized member can add a space; its source uses at least six bytes.
		scan.budget -= len(frag.Content) / 6
	}
	status := ""
	switch {
	case jsonl:
		status = StructuredDecoded
		line := fragmentLine(frag, 1)
		for text := range strings.SplitSeq(content, "\n") {
			if scan.includes(line) && strings.TrimSpace(text) != "" {
				record := frag
				record.Line, record.Content = line, text
				if !scan.json(record, text, 0) {
					status = StructuredMalformed
					scan.raw(record)
				}
			}
			line++
		}
	case isYAML:
		status = scan.yaml(frag, content)
	case known || looksLikeJSON(content):
		if scan.json(frag, content, 0) {
			status = StructuredDecoded
		} else {
			if known {
				status = StructuredMalformed
			}
			scan.rawSelected(frag)
		}
	default:
		scan.rawSelected(frag)
	}
	if scan.limited {
		logger.Debug("decoded fragment byte budget exhausted", "file_bytes", len(frag.Content))
	}
	// Filter before any deduplication so an annotated occurrence never hides
	// an unannotated occurrence of the same value.
	scan.results = s.filterAllowComments(frag, scan.results)
	for i := range scan.results {
		scan.results[i].allowProbe = ""
	}
	type accountPosition struct {
		hash         [32]byte
		line, column int
	}
	var accounts map[accountPosition]struct{}
	scan.results = slices.DeleteFunc(scan.results, func(f Finding) bool {
		if f.PatternID != gcpServiceAccount || f.Metadata == nil {
			return false
		}
		if accounts == nil {
			accounts = make(map[accountPosition]struct{})
		}
		key := accountPosition{hash: f.matchHash}
		if f.blockValue {
			key.line, key.column = f.StartLine, f.StartColumn
		}
		if _, duplicate := accounts[key]; duplicate {
			return true
		}
		accounts[key] = struct{}{}
		return false
	})
	var details []string
	if issues.oversizedGeneric {
		details = append(details, "generic key candidate exceeds the 4096-byte safety limit")
	}
	if issues.oversizedLiteral {
		details = append(details, "literal credential exceeds the 1024-byte value limit")
	}
	if issues.invalidBase64 {
		details = append(details, "invalid or non-text Kubernetes Secret data was skipped")
	}
	if issues.malformedYAML {
		details = append(details, "malformed YAML was scanned as raw text")
	}
	detail := strings.Join(details, "; ")
	if detail != "" {
		logger.Debug("secret scan skipped structured content", "detail", detail)
	}
	return scan.results, status, detail
}

// ContainsDecodedSecret checks a copied report field for encoded credentials.
func (s *Scanner) ContainsDecodedSecret(value string) bool {
	scan := contentScan{scanner: s, budget: 3 * len(value)}
	scan.value(Fragment{Content: value}, value, "", 0)
	// An exhausted budget may leave a deeper encoding layer unchecked.
	return len(scan.results) > 0 || scan.limited
}

func stripJSONBOM(text string) string {
	rest := strings.TrimLeft(text, " \t\r\n")
	if strings.HasPrefix(rest, "\ufeff") {
		return text[:len(text)-len(rest)] + strings.TrimPrefix(rest, "\ufeff")
	}
	return text
}

func looksLikeJSON(text string) bool {
	trimmed := strings.TrimLeft(text, " \t\r\n")
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

func (s *contentScan) includes(line int) bool {
	return s.overlaps(line, line)
}

func (s *contentScan) overlaps(start, end int) bool {
	return len(s.lines) == 0 || slices.ContainsFunc(s.lines, func(r LineRange) bool {
		return start <= r.End && end >= r.Start
	})
}

func (s *contentScan) take(size int) bool {
	if size > s.budget {
		s.limited = true
		return false
	}
	s.budget -= size
	return true
}

func (s *contentScan) json(frag Fragment, text string, depth int) bool {
	if !utf8.ValidString(text) || !json.Valid([]byte(text)) {
		return false
	}
	strs, err := jsonStrings(text, max(frag.BaseLine, 1), s.scanner.builtinPattern(gcpServiceAccount) != nil)
	if err != nil {
		return false
	}
	frag.DecodePath = decodeStep(frag.DecodePath, "json")
	// Cache the current source line so scalars sharing a (minified) line do
	// not rescan and copy it for every value.
	lineStart, lineEnd, cachedLine := -1, -1, ""
	sourceLineAt := func(offset int) string {
		if lineStart < 0 || offset < lineStart || offset > lineEnd {
			lineStart = lineStartAt(text, offset)
			lineEnd = len(text)
			if i := strings.IndexByte(text[offset:], '\n'); i >= 0 {
				lineEnd = offset + i
			}
			cachedLine = text[lineStart:lineEnd]
		}
		return cachedLine
	}
	for _, str := range strs {
		line := str.Line
		if frag.Line > 0 {
			line = frag.Line
		}
		if (!frag.scalarSelected && !s.includes(line)) || depth > 0 && !s.take(len(str.Value)) {
			continue
		}
		child := frag
		child.Line, child.Content = line, str.Value
		child.scalarStart = jsonStringPrefix(str)
		child.columnOffset = -1
		child.structuredLiteral = credentialKey(str.key)
		if child.sourceLine == "" && str.offset >= 0 && str.offset <= len(text) {
			child.sourceLine = sourceLineAt(str.offset)
		}
		if frag.blockPosition != nil {
			child.blockPosition = jsonBlockPosition(frag.blockPosition, str, text)
			child.blockShift = jsonStringPrefix(str)
			if str.column == 0 && strings.HasPrefix(str.Value, `"`) {
				// A numeric member retains its synthetic key but not value quotes.
				child.blockShift = strings.LastIndex(str.Value, ": ") + 2
			}
		}
		if child.sourceColumn == 0 {
			child.sourceColumn = str.column
			if str.plain {
				child.columnOffset = jsonStringPrefix(str)
			} else if str.column == 0 && credentialKey(str.key) && str.raw != "" {
				child.sourceColumn = str.offset - lineStartAt(text, str.offset) + 1
			}
		}
		if str.account != nil && s.serviceAccount(child, str) {
			continue
		}
		s.value(child, str.raw, str.key, depth)
	}
	return true
}

func jsonStringPrefix(str jsonString) int {
	if str.key != "" {
		return len(str.key) + len(`"": "`)
	}
	return 0
}

func (s *contentScan) serviceAccount(frag Fragment, str jsonString) bool {
	privateKey := strings.TrimSpace(str.raw)
	canonical, legacy := completePEM(privateKey)
	if canonical == "" {
		return false
	}
	column := strings.Index(frag.Content, privateKey)
	if frag.blockPosition != nil {
		frag.Line, frag.sourceColumn = frag.blockPosition(column - frag.blockShift)
		if !s.includes(frag.Line) {
			return true
		}
	}
	if s.scanner.Allowlist.stopwordLine(frag.sourceLine) {
		return true
	}
	f, ok := s.scanner.makeFinding(*s.scanner.builtinPattern(gcpServiceAccount), frag, privateKey, frag.Content, frag.Line, column)
	if !ok {
		return false
	}
	f.pemMatch, f.pemValue, f.pemLegacy = true, "", ""
	if s.scanner.ShowSecret {
		f.pemValue, f.pemLegacy = canonical, legacy
	} else {
		f.Match, f.Secret = redact(canonical), redact(canonical)
	}
	f.matchHash = sha256.Sum256([]byte(canonical))
	f.blockValue = frag.blockValue
	id := []rune(str.account.id)
	var maskedID string
	if len(id) > 8 {
		maskedID = string(id[:8]) + strings.Repeat("*", len(id)-8)
	} else if len(id) > 0 {
		maskedID = strings.Repeat("*", len(id))
	}
	email := "[REDACTED]"
	if address, err := mail.ParseAddress(str.account.email); err == nil && address.Address == str.account.email && address.Name == "" {
		email = s.scanner.redactAuxiliary(address.Address)
	}
	f.Metadata = &KeyMetadata{ClientEmail: email, PrivateKeyID: maskedID}
	s.results = append(s.results, f)
	return true
}

func (s *contentScan) value(frag Fragment, value, key string, depth int) {
	keyedCredential := credentialKey(key)
	if depth < s.scanner.options.DecodeDepth && value != "" {
		if candidate := stripJSONBOM(value); looksLikeJSON(candidate) {
			child := frag
			if frag.blockPosition != nil && len(value) != len(candidate) {
				bom := len(value) - len(strings.TrimLeft(value, " \t\r\n"))
				child.blockPosition = blockPositionWithoutBOM(frag.blockPosition, bom, len(value)-len(candidate))
			}
			before := len(s.results)
			if s.json(child, candidate, depth+1) && (!keyedCredential || len(s.results) > before) {
				return
			}
		}
		if !frag.literalBase64 {
			if decoded := decodeBase64Text(value); decoded != "" && s.take(len(decoded)) {
				child := frag
				child.DecodePath = decodeStep(frag.DecodePath, "base64")
				child.Content, child.scalarStart = keyedValue(key, decoded), keyedValueStart(key, decoded)
				child.columnOffset = -1
				before := len(s.results)
				s.value(child, decoded, key, depth+1)
				// A successfully decoded document is not itself a credential.
				if len(s.results) > before || validStructuredValue(decoded) {
					return
				}
			}
		}
		if decoded := unescapeLayer(value); decoded != value && (!frag.literalBase64 || !keyedCredential) {
			child := frag
			child.DecodePath = decodeStep(frag.DecodePath, "escape")
			child.Content, child.scalarStart = decoded, 0
			child.columnOffset = -1
			if key != "" {
				child.Content, child.scalarStart = `"`+key+`": "`+decoded+`"`, len(key)+len(`"": "`)
			}
			if frag.blockPosition != nil {
				child.blockPosition = unescapedBlockPosition(frag.blockPosition, value)
				child.blockShift = 0
				if key != "" {
					child.blockShift = len(key) + len(`"": "`)
				}
			}
			if s.take(len(child.Content)) {
				before := len(s.results)
				s.value(child, decoded, key, depth+1)
				if len(s.results) > before || validStructuredValue(decoded) {
					return
				}
			}
		}
	}
	scanner := s.scanner
	if keyedCredential && value != "" {
		if frag.Content != value {
			// Configured detectors keep the key context of the synthesized
			// field; builtin detectors scan the bare value below.
			builtin, configured := scanner.splitPatterns()
			if len(configured.Patterns) > 0 {
				s.emit(configured, frag)
				scanner = builtin
			}
		}
		frag.credentialKey = key
		frag.Content, frag.blockShift = value, 0
		frag.columnOffset = 0
	} else if frag.Content != value {
		frag.curlValue = strings.TrimSpace(value)
	}
	s.emit(scanner, frag)
}

func (s *contentScan) emit(scanner *Scanner, frag Fragment) {
	if scanner.Allowlist.stopwordLine(frag.sourceLine) {
		return
	}
	for _, finding := range scanner.ScanFragment(frag) {
		finding.blockValue = frag.blockValue
		if frag.blockPosition != nil {
			finding.StartLine, finding.StartColumn = frag.blockPosition(finding.startOffset - frag.blockShift)
			if !s.includes(finding.StartLine) {
				continue
			}
		}
		s.results = append(s.results, finding)
	}
}

func (s *contentScan) rawSelected(frag Fragment) {
	// A selected diff hunk may not be valid Go on its own.
	goContext := newGoSourceContext(frag.FilePath, frag.Content)
	s.rawSelectedFragments(frag, func(part Fragment, offset int) {
		s.rawWithGoContext(part, func(start, end int) bool {
			return goContext.excludes(offset+start, offset+end)
		})
	})
}

func (s *contentScan) rawSelectedFragments(frag Fragment, scan func(Fragment, int)) {
	if len(s.lines) == 0 {
		scan(frag, 0)
		return
	}
	lines := strings.SplitAfter(frag.Content, "\n")
	baseLine := max(frag.BaseLine, 1)
	curlSpans := curlPasswords(frag.Content)
	offsets := make([]int, len(lines)+1)
	for i, line := range lines {
		offsets[i+1] = offsets[i] + len(line)
	}
	for _, r := range s.lines {
		start, end := max(r.Start-baseLine, 0), min(r.End-baseLine+1, len(lines))
		if start < end {
			child := frag
			child.BaseLine = start + baseLine
			child.Content, child.scalarStart = strings.Join(lines[start:end], ""), 0
			child.curlPrepared = true
			for _, span := range curlSpans {
				if span.start >= offsets[start] && span.end <= offsets[end] {
					child.curlSpans = append(child.curlSpans, valueSpan{start: span.start - offsets[start], end: span.end - offsets[start]})
				}
			}
			scan(child, offsets[start])
		}
	}
}

func (s *contentScan) raw(frag Fragment) {
	goContext := newGoSourceContext(frag.FilePath, frag.Content)
	s.rawWithGoContext(frag, goContext.excludes)
}

func (s *contentScan) rawWithGoContext(frag Fragment, excludesGoExpression func(int, int) bool) {
	raw := s.scanner.scanFragmentContent(frag, frag.Content, nil, excludesGoExpression)
	if s.scanner.options.DecodeDepth == 0 {
		s.results = append(s.results, raw...)
		return
	}
	line, countedTo := 1, 0
	spans := contextualValues(frag.Content)
	slices.SortFunc(spans, func(a, b valueSpan) int { return a.start - b.start })
	for _, span := range spans {
		if span.query || excludesGoExpression(span.start, span.end) {
			continue
		}
		line += strings.Count(frag.Content[countedTo:span.start], "\n")
		countedTo = span.start
		if decoded := decodeBase64Text(frag.Content[span.start:span.end]); decoded != "" && s.take(len(decoded)) {
			child := frag
			child.curlSpans, child.curlPrepared = nil, false
			child.Content, child.Line, child.DecodePath = keyedValue(span.key, decoded), fragmentLine(frag, line), "base64"
			child.scalarStart = keyedValueStart(span.key, decoded)
			child.sourceColumn, child.columnOffset = span.start-lineStartAt(frag.Content, span.start)+1, -1
			before := len(s.results)
			s.value(child, decoded, span.key, 1)
			if len(s.results) > before || validStructuredValue(decoded) {
				raw = slices.DeleteFunc(raw, func(f Finding) bool {
					return f.PatternID == GenericAPIKey && f.startOffset == span.start && f.endOffset == span.end
				})
			}
		}
	}
	s.results = append(s.results, raw...)
}

func validStructuredValue(value string) bool {
	value = stripJSONBOM(value)
	return looksLikeJSON(value) && json.Valid([]byte(value))
}

func decodeStep(path, step string) string {
	if path == "" {
		return step
	}
	return path + ">" + step
}

func decodeBase64Text(value string) string {
	if len(value) < 64 {
		return ""
	}
	for i := range len(value) {
		c := value[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("+/-_=\r\n", rune(c)) {
			return ""
		}
	}
	encoding := base64.StdEncoding
	if strings.ContainsAny(value, "-_") {
		encoding = base64.URLEncoding
	}
	if !strings.ContainsRune(value, '=') {
		encoding = encoding.WithPadding(base64.NoPadding)
	}
	data, err := encoding.Strict().DecodeString(value)
	if err != nil || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return ""
	}
	return string(data)
}

var jsonEscape = regexp.MustCompile(`\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4})?)`)

func unescapeLayer(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	return jsonEscape.ReplaceAllStringFunc(value, func(escape string) string {
		var decoded string
		if json.Unmarshal([]byte(`"`+escape+`"`), &decoded) == nil {
			return decoded
		}
		return escape
	})
}
