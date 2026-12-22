package localscan

import (
	"regexp"
	"sort"
	"strings"
)

const GenericAPIKey = "generic_api_key"

const (
	maxGenericValueLength = 1024
	maxGenericSafetyBytes = 4096

	assignmentKey      = `\b([A-Za-z_][A-Za-z0-9_.-]*)["']?`
	assignmentOperator = `[ \t]*(?::=|=>|:|=)[ \t]*`
	// Without spacing, a shell assignment can have a value that starts with '='.
	comparisonOperator = `[ \t]+==|==[ \t]+`
)

var (
	genericKeywords   = []string{"key", "api", "token", "secret", "password", "passwd", "passphrase", "pwd", "auth", "credential", "client", "access"}
	sensitiveNames    = []string{"apikey", "apitoken", "accesskey", "accesstoken", "secret", "token", "password", "passwd", "privatekey", "credential"}
	genericStopWords  = []string{"example", "sample", "dummy", "test", "changeme", "your_", "xxxx", "<", "${", "{{", "%(", "$("}
	identifierClean   = strings.NewReplacer("_", "", "-", "", ".", "")
	assignment        = regexp.MustCompile(assignmentKey + `(?:` + comparisonOperator + `|` + assignmentOperator + `(["']?)([A-Za-z0-9+/=_\-.~]+))`)
	literalAssignment = regexp.MustCompile(assignmentKey + `(?:` + comparisonOperator + `|` + assignmentOperator + `("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^ \t\r\n"'\x60,;{}\[\]]+))`)
	// inlineCodeAssignment matches a colon-assigned value in Markdown inline code; '=' with backticks is shell command substitution.
	inlineCodeAssignment  = regexp.MustCompile(assignmentKey + `[ \t]*:[ \t]*\x60([^\x60\s]+)\x60`)
	cliCredentialFlag     = regexp.MustCompile(`(^|[ \t\r\n"'\x60{[(,;])(-{1,2})([A-Za-z_][A-Za-z0-9_.-]*)([ \t]*=[ \t]*|[ \t]+)("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[A-Za-z0-9+/=_~][A-Za-z0-9+/=_\-.~]*)`)
	dynamicCredential     = regexp.MustCompile(`\$[A-Za-z_0-9@*#?!$-]|%[A-Za-z_][A-Za-z_0-9]*%`)
	credentialPlaceholder = regexp.MustCompile(`^(?:your|example|sample|dummy)[_-](?:api[_-]?key|access[_-]?token|client[_-]?secret|webhook[_-]?secret|pass|password|passwd|passphrase|secret|token|key|user|username)$`)
	element               = regexp.MustCompile(`<([A-Za-z_][A-Za-z0-9_.-]*)>[ \t]*([A-Za-z0-9+/=_\-.~]+)[ \t]*</([A-Za-z_][A-Za-z0-9_.-]*)>`)
	// plistEntry pairs a property list <key> with the <string> value that follows it.
	plistEntry        = regexp.MustCompile(`<key>[ \t]*([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*</key>\s*<string>[ \t]*([^<\r\n]+?)[ \t]*</string>`)
	genericValueChars = regexp.MustCompile(`^[A-Za-z0-9+/=_\-.~]+$`)
	confluenceParam   = regexp.MustCompile(`<ac:parameter[ \t]+ac:name=(?:"([A-Za-z_][A-Za-z0-9_.-]*)"|'([A-Za-z_][A-Za-z0-9_.-]*)')[ \t]*>[ \t\r\n]*([A-Za-z0-9+/=_\-.~]+)[ \t\r\n]*</ac:parameter>`)
)

type valueSpan struct {
	start, end int
	key        string
	query      bool
	// inlineCode marks a generic-keyed Markdown inline-code value; assignments nested
	// inside it are dropped when the outer value is accepted.
	inlineCode bool
}

func keyedValue(key, value string) string {
	if key != "" && !strings.ContainsAny(key, "\r\n\"'") && !strings.ContainsAny(value, "\"'") {
		return `"` + key + `": "` + strings.TrimSpace(value) + `"`
	}
	return value
}

// keyedValueStart returns the offset of value within keyedValue(key, value).
func keyedValueStart(key, value string) int {
	if wrapped := keyedValue(key, value); wrapped != value {
		return len(key) + len(`"": "`)
	}
	return 0
}

// ContainsGenericSecret also covers contextual secrets in copied report input.
func ContainsGenericSecret(text string) bool {
	return containsContextualSecret(text, false)
}

func containsContextualSecret(text string, keyedOnly bool) bool {
	s := Scanner{}
	for _, span := range contextualValues(text) {
		value := text[span.start:span.end]
		if span.query {
			if s.acceptsQueryValue(Pattern{}, span.key, value) {
				return true
			}
			continue
		}
		if credentialKey(span.key) {
			if literalCredential(value) {
				return true
			}
		} else if !keyedOnly && s.acceptsGeneric(Pattern{}, span.key, value) {
			return true
		}
	}
	return false
}

func contextualValues(content string) []valueSpan {
	urls, values := urlQueryValues(content)
	return append(values, contextualAssignments(content, urls, 0)...)
}

// scalarStart skips synthetic serialization quotes that precede a decoded scalar.
func contextualAssignments(content string, urls []valueSpan, scalarStart int) []valueSpan {
	// Compile the context regexes only against content with a candidate keyword.
	if !containsAnyKeyword(content, genericKeywords) {
		return nil
	}
	var values []valueSpan
	inURL := func(offset int) bool {
		return overlapsSortedValues(urls, offset, offset+1)
	}
	var inlineCode, suppress []valueSpan
	if strings.Contains(content, "`") {
		scalarStart = min(max(scalarStart, 0), len(content))
		quotes := quoteTracker{content: content[scalarStart:]}
		for _, m := range inlineCodeAssignment.FindAllStringSubmatchIndex(content, -1) {
			key := content[m[2]:m[3]]
			credential := credentialKey(key)
			// Generic keys lack literalCredential, so drop environment references here.
			if !credential && (!genericName(key, content[m[4]:m[5]]) || dynamicCredential.MatchString(content[m[4]:m[5]])) {
				continue
			}
			// Check quote state at the opening backtick so quoted keys still count.
			if inURL(m[2]) || !assignmentKeyBoundary(content, m[2]) || m[4]-1 >= scalarStart && quotes.inside(m[4]-1-scalarStart) {
				continue
			}
			span := valueSpan{start: m[4], end: m[5], key: key, inlineCode: !credential}
			inlineCode = append(inlineCode, span)
			if credential {
				suppress = append(suppress, span)
			}
		}
	}
	// suppress holds ordered, non-overlapping credential-keyed inline values.
	inInlineCode := func(start, end int) bool {
		i := sort.Search(len(suppress), func(i int) bool { return suppress[i].end >= end })
		return i < len(suppress) && start >= suppress[i].start
	}
	for _, m := range literalAssignment.FindAllStringSubmatchIndex(content, -1) {
		start, end := m[4], m[5]
		if start < 0 {
			continue
		}
		key := content[m[2]:m[3]]
		if inURL(m[2]) || !credentialKey(key) || !assignmentKeyBoundary(content, m[2]) {
			continue
		}
		if !assignmentValueBoundary(content, end) || inInlineCode(m[2], end) {
			continue
		}
		if content[start] == '"' || content[start] == '\'' {
			start, end = start+1, end-1
		} else if content[start] == '#' {
			continue
		}
		values = append(values, valueSpan{start: start, end: end, key: key})
	}
	values = append(values, inlineCode...)
	for _, m := range cliCredentialFlag.FindAllStringSubmatchIndex(content, -1) {
		key := content[m[6]:m[7]]
		if !credentialKey(key) || inURL(m[6]) {
			continue
		}
		start, end := m[10], m[11]
		if content[start:end] == "=" || !cliValueBoundary(content, end) {
			continue
		}
		if content[start] == '"' || content[start] == '\'' {
			start, end = start+1, end-1
		}
		values = append(values, valueSpan{start: start, end: end, key: key})
	}
	for _, m := range assignment.FindAllStringSubmatchIndex(content, -1) {
		start, end := m[6], m[7]
		if start < 0 {
			continue
		}
		key := content[m[2]:m[3]]
		if inURL(m[2]) || credentialKey(key) || inInlineCode(m[2], end) {
			continue
		}
		if m[4] != m[5] {
			if end == len(content) || content[end] != content[m[4]] {
				continue
			}
		} else if end < len(content) && !strings.ContainsRune(" \t\r\n,;}]#>\"'", rune(content[end])) {
			continue
		}
		if genericName(key, content[start:end]) {
			values = append(values, valueSpan{start: start, end: end, key: key})
		}
	}
	for _, m := range element.FindAllStringSubmatchIndex(content, -1) {
		if content[m[2]:m[3]] == content[m[6]:m[7]] && genericName(content[m[2]:m[3]], content[m[4]:m[5]]) {
			values = append(values, valueSpan{start: m[4], end: m[5], key: content[m[2]:m[3]]})
		}
	}
	if strings.Contains(content, "<key>") {
		for _, m := range plistEntry.FindAllStringSubmatchIndex(content, -1) {
			key, value := content[m[2]:m[3]], content[m[4]:m[5]]
			if credentialKey(key) || genericName(key, value) && genericValueChars.MatchString(value) {
				values = append(values, valueSpan{start: m[4], end: m[5], key: key})
			}
		}
	}
	if strings.Contains(content, "<ac:parameter") {
		for _, m := range confluenceParam.FindAllStringSubmatchIndex(content, -1) {
			start, end := m[2], m[3]
			if start < 0 {
				start, end = m[4], m[5]
			}
			key := content[start:end]
			if genericName(key, content[m[6]:m[7]]) {
				values = append(values, valueSpan{start: m[6], end: m[7], key: key})
			}
		}
	}
	return values
}

func assignmentKeyBoundary(content string, keyStart int) bool {
	return keyStart == 0 || content[keyStart-1] != '-' &&
		strings.ContainsRune(" \t\r\n\"'`{[,;(", rune(content[keyStart-1]))
}

// insideDoubleQuotes reports whether offset follows an unclosed double quote on its line,
// where backticks are shell command substitution rather than Markdown inline code.
func insideDoubleQuotes(content string, offset int) bool {
	lineStart := strings.LastIndexByte(content[:offset], '\n') + 1
	quoted := false
	for i := lineStart; i < offset; i++ {
		switch content[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '`':
			if !quoted {
				i = skipCodeSpan(content, i, offset)
			}
		}
	}
	return quoted
}

// quoteTracker answers insideDoubleQuotes for ascending offsets in linear total time.
type quoteTracker struct {
	content string
	pos     int
	quoted  bool
}

func (q *quoteTracker) inside(offset int) bool {
	if offset < q.pos {
		return insideDoubleQuotes(q.content, offset)
	}
	for q.pos < offset {
		c := q.content[q.pos]
		q.pos++
		switch c {
		case '\\':
			if q.pos < len(q.content) && q.content[q.pos] != '\n' {
				q.pos++
			}
		case '"':
			q.quoted = !q.quoted
		case '`':
			if !q.quoted {
				q.pos = skipCodeSpan(q.content, q.pos-1, offset) + 1
			}
		case '\n':
			q.quoted = false
		}
	}
	return q.quoted
}

// skipCodeSpan returns the closing backtick index of the Markdown code span opened at open
// when it closes on the same line before limit, so its literal quotes are ignored; otherwise open.
func skipCodeSpan(content string, open, limit int) int {
	for i := open + 1; i < limit; i++ {
		switch content[i] {
		case '`':
			return i
		case '\n':
			return open
		}
	}
	return open
}

func assignmentValueBoundary(content string, end int) bool {
	if end == len(content) || strings.ContainsRune(" \t\r\n,;}]#>`", rune(content[end])) ||
		strings.HasPrefix(content[end:], "/>") {
		return true
	}
	return (content[end] == '"' || content[end] == '\'') && serializedScalarQuote(content, end)
}

func cliValueBoundary(content string, end int) bool {
	if end == len(content) || strings.ContainsRune(" \t\r\n", rune(content[end])) {
		return true
	}
	return (content[end] == '"' || content[end] == '\'') && serializedScalarQuote(content, end)
}

func serializedScalarQuote(content string, end int) bool {
	// Only accept a closing quote when it wraps a serialized key/value scalar.
	quote := content[end]
	if escapedQuote(content, end) {
		return false
	}
	start := -1
	for i := end - 1; i >= 0; i-- {
		if content[i] == quote && !escapedQuote(content, i) {
			start = i
			break
		}
	}
	if start < 0 {
		return false
	}
	prefix := strings.TrimSpace(content[:start])
	if !strings.HasSuffix(prefix, ":") {
		return false
	}
	for i := end + 1; i < len(content); i++ {
		if !strings.ContainsRune(" \t\r\n,}]", rune(content[i])) {
			return false
		}
	}
	return true
}

func escapedQuote(content string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && content[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func credentialKey(key string) bool {
	dot := strings.LastIndexByte(key, '.')
	return exactCredentialKey(key) || (dot >= 0 && exactCredentialKey(key[dot+1:]))
}

func exactCredentialKey(key string) bool {
	switch identifierClean.Replace(strings.ToLower(key)) {
	case "password", "passwd", "passphrase", "pwd", "webhooksecret", "githubwebhooksecret",
		"clientsecret", "apikey", "apitoken", "accesskey", "accesstoken", "refreshtoken", "token", "secret":
		return true
	}
	return false
}

func credentialPlaceholderValue(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "", "example", "sample", "dummy", "test", "changeme", "replace_me", "replace-me", "redacted", "[redacted]",
		"value", "placeholder":
		return true
	}
	return credentialPlaceholder.MatchString(value) || strings.Trim(value, "*") == "" ||
		(len(value) >= 3 && strings.Trim(value, "x") == "") ||
		(strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">"))
}

func literalCredential(value string) bool {
	if strings.ContainsAny(value, "\x00`") || dynamicCredential.MatchString(value) {
		return false
	}
	for _, marker := range []string{"${", "$(", "{{", "<%", "%("} {
		if strings.Contains(value, marker) {
			return false
		}
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "password", "passwd", "passphrase", "secret", "token", "null", "~":
		return false
	}
	return !credentialPlaceholderValue(value)
}

func literalStructuredCredential(value string) bool {
	if strings.ContainsRune(value, '\x00') {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "password", "passwd", "passphrase", "secret", "token", "null", "~":
		return false
	}
	// A value that is entirely an Actions expression references a stored secret.
	if trimmed := strings.TrimSpace(value); strings.HasPrefix(trimmed, "${{") && strings.HasSuffix(trimmed, "}}") {
		return false
	}
	placeholder := credentialPlaceholderValue(value)
	if strings.Contains(value, "<%") && strings.HasPrefix(strings.TrimSpace(value), "<") &&
		strings.HasSuffix(strings.TrimSpace(value), ">") {
		placeholder = false
	}
	return !placeholder
}

// ContainsKeyedCredential recognizes a literal credential in a structured field.
func ContainsKeyedCredential(key, value string) bool {
	return credentialKey(key) && literalStructuredCredential(value)
}

// ContainsStructuredSecret checks a parsed structured scalar together with its key.
func ContainsStructuredSecret(key, value string) bool {
	return (credentialKey(key) && literalStructuredCredential(value)) ||
		(genericName(key, value) && (&Scanner{}).acceptsGenericValue(Pattern{}, key, value, true))
}

func genericName(key, value string) bool {
	key = identifierClean.Replace(strings.TrimPrefix(strings.ToLower(key), "m_"))
	switch key {
	case "guid", "fileid", "id", "privatekeyid":
		return false
	}
	if (len(value) == 32 || len(value) == 40) && allHex(value) {
		for _, word := range []string{"guid", "hash", "sha", "commit", "checksum", "md5", "version"} {
			if strings.Contains(key, word) {
				return false
			}
		}
	}
	for _, word := range sensitiveNames {
		if strings.Contains(key, word) {
			return true
		}
	}
	return strings.HasSuffix(key, "key")
}

func allHex(value string) bool {
	for i := range len(value) {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(value[i])) {
			return false
		}
	}
	return true
}

func (s *Scanner) acceptsGeneric(p Pattern, key, value string) bool {
	return s.acceptsGenericValue(p, key, value, false)
}

func (s *Scanner) acceptsGenericValue(p Pattern, key, value string, structuredLiteral bool) bool {
	if len(value) > maxGenericValueLength || !p.accepts(value) {
		return false
	}
	if credentialKey(key) {
		if structuredLiteral {
			return literalStructuredCredential(value)
		}
		return literalCredential(value)
	}
	if len(value) < 16 {
		return false
	}
	lower := strings.ToLower(value)
	for _, word := range genericStopWords {
		if strings.Contains(lower, word) {
			return false
		}
	}
	letter, digit := false, false
	var sequence strings.Builder
	for i := range len(lower) {
		c := lower[i]
		switch {
		case '0' <= c && c <= '9':
			digit = true
		case 'a' <= c && c <= 'z':
			letter = true
		default:
			continue
		}
		sequence.WriteByte(c)
	}
	if !letter || !digit {
		return false
	}
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	ordered := sequence.String()
	if strings.Contains(alphabet+alphabet, ordered) {
		return false
	}
	threshold := s.options.GenericEntropy
	if !s.options.GenericEntropySet && allHex(value) {
		threshold = 3.0
	}
	if !s.options.GenericEntropySet && threshold == 0 {
		threshold = DefaultGenericEntropy
	}
	if s.options.redactionEntropy {
		threshold = DefaultGenericEntropy
		if allHex(value) {
			threshold = 3.0
		}
		threshold = min(threshold, s.options.GenericEntropy)
	}
	return entropy(value) >= threshold
}
