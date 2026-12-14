package urlverify

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

const redactedValue = "[REDACTED]"

// Sanitizer removes recognized secret values and escapes terminal controls.
type Sanitizer struct {
	tokenPatterns []*regexp.Regexp
	scanner       *localscan.Scanner
	// literals holds secret values detected during the run. Copied fields
	// containing one are redacted even when the field lacks the context
	// (e.g. a key name) that made the value detectable.
	literals []string
	// exactLiterals holds detected values too short for substring matching;
	// they are redacted only when a copied value equals them exactly.
	exactLiterals []string
}

// minRedactedLiteralLength avoids redacting unrelated text through very short
// detected values.
const minRedactedLiteralLength = 4

// structuredAssignment finds key/value assignments in copied excerpts such as
// `password: 'YOUR_PASSWORD'`, `"token": "YOUR_TOKEN"` or `secret=YOUR_SECRET`.
var structuredAssignment = regexp.MustCompile(`["']?([A-Za-z0-9_.\-]+)["']?(?:[ \t]+==|==[ \t]+|[ \t]*[:=][ \t]*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}&]+))`)

// withLiterals returns a copy of the sanitizer that also redacts the given
// detected secret values.
func (s *Sanitizer) withLiterals(values []string) *Sanitizer {
	copied := *s
	copied.literals = nil
	copied.exactLiterals = nil
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		for _, candidate := range []string{value, strings.Trim(value, " \t\r\n\"'")} {
			if candidate == "" {
				continue
			}
			if _, ok := seen[candidate]; ok {
				continue
			}
			seen[candidate] = struct{}{}
			if len(candidate) < minRedactedLiteralLength {
				copied.exactLiterals = append(copied.exactLiterals, candidate)
				continue
			}
			copied.literals = append(copied.literals, candidate)
		}
	}
	return &copied
}

func (s *Sanitizer) containsLiteral(text string) bool {
	if len(s.exactLiterals) > 0 {
		trimmed := strings.Trim(text, " \t\r\n\"'")
		for _, literal := range s.exactLiterals {
			if text == literal || trimmed == literal {
				return true
			}
		}
	}
	for _, literal := range s.literals {
		if strings.Contains(text, literal) {
			return true
		}
	}
	return false
}

// redactLiteral returns the redaction marker when an already-sanitized derived
// value contains a detected literal, directly or after URL decoding.
func (s *Sanitizer) redactLiteral(text string) string {
	if text == "" || text == redactedValue {
		return text
	}
	if s.containsLiteral(text) {
		return redactedValue
	}
	for _, form := range []bool{false, true} {
		encoded := text
		for range 8 {
			decoded := lenientUnescape(encoded, form)
			if decoded == encoded {
				break
			}
			if s.containsLiteral(decoded) {
				return redactedValue
			}
			encoded = decoded
		}
	}
	return text
}

// containsStructuredCredential conservatively applies structured-credential
// rules to key/value assignments embedded in a copied excerpt.
func containsStructuredCredential(text string) bool {
	for _, match := range structuredAssignment.FindAllStringSubmatch(text, -1) {
		value := match[2]
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if value != "" && localscan.ContainsStructuredSecret(match[1], value) {
			return true
		}
	}
	return false
}

// NewSanitizer creates a sanitizer using the local scanner's built-in patterns.
func NewSanitizer() *Sanitizer {
	patterns := localscan.BuiltinPatterns()
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		if pattern.Regex != nil {
			compiled = append(compiled, pattern.Regex)
		}
	}
	return &Sanitizer{tokenPatterns: compiled}
}

// SanitizeString removes recognized values from a string without retaining a token prefix or suffix.
func (s *Sanitizer) SanitizeString(text string) string {
	if text == "" {
		return text
	}
	result := s.sanitizePlain(text)
	if result == redactedValue {
		return result
	}
	// Decode path and form encodings independently and leniently so a stray
	// '%' or '+' elsewhere in the value cannot hide an encoded secret.
	for _, form := range []bool{false, true} {
		encoded := text
		for range 8 {
			decoded := lenientUnescape(encoded, form)
			if decoded == encoded {
				break
			}
			if s.sanitizePlain(decoded) != decoded {
				return redactedValue
			}
			encoded = decoded
		}
	}
	if s.scanner != nil && s.scanner.ContainsDecodedSecret(text) {
		return redactedValue
	}
	return escapeControls(result)
}

func (s *Sanitizer) sanitizePlain(text string) string {
	if s.containsLiteral(text) {
		return redactedValue
	}
	if localscan.ContainsCompletePrivateKey(text) || localscan.ContainsCurlCredential(text) || localscan.ContainsURLQueryCredential(text) {
		return redactedValue
	}
	result := text
	for _, pattern := range s.tokenPatterns {
		if match := pattern.FindString(result); strings.HasPrefix(match, "-----BEGIN ") {
			return redactedValue
		}
		result = pattern.ReplaceAllString(result, redactedValue)
	}
	if localscan.ContainsGenericSecret(result) || containsStructuredCredential(result) {
		return redactedValue
	}
	return result
}

// SanitizeValue recursively sanitizes JSON-compatible values.
func (s *Sanitizer) SanitizeValue(value interface{}) interface{} {
	switch v := value.(type) {
	case string:
		return s.SanitizeString(v)
	case map[string]interface{}:
		return s.SanitizeMap(v)
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, item := range v {
			result[i] = s.SanitizeValue(item)
		}
		return result
	case json.Number, float64, float32, int, int64, uint64:
		// Numeric scalars may still match configured patterns such as PINs.
		if text := fmt.Sprint(v); s.SanitizeString(text) != text {
			return redactedValue
		}
		return value
	default:
		return value
	}
}

// SanitizeMap sanitizes both keys and values and avoids collisions after sanitization.
func (s *Sanitizer) SanitizeMap(input map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(input))
	collisions := make(map[string]bool, len(input))
	for key, value := range input {
		safeKey := s.SanitizeString(key)
		safeValue := s.SanitizeValue(value)
		switch scalar := value.(type) {
		case string:
			if localscan.ContainsStructuredSecret(key, scalar) {
				safeValue = redactedValue
			}
		case json.Number, float64, float32, int, int64, uint64:
			if localscan.ContainsStructuredSecret(key, fmt.Sprint(scalar)) {
				safeValue = redactedValue
			}
		}
		if safeValue != redactedValue && s.keyedContextSecret(key, value) {
			safeValue = redactedValue
		}
		if _, exists := result[safeKey]; exists {
			collisions[safeKey] = true
			result[safeKey] = redactedValue
			continue
		}
		result[safeKey] = safeValue
	}
	for key := range collisions {
		result[key] = redactedValue
	}
	return result
}

// keyedContextSecret applies configured patterns to a scalar together with its
// key so rules that require field context (e.g. "pin": "1234") still redact it.
func (s *Sanitizer) keyedContextSecret(key string, value interface{}) bool {
	if s.scanner == nil {
		return false
	}
	switch value.(type) {
	case string, json.Number, float64, float32, int, int64, uint64:
	default:
		return false
	}
	encoded, err := json.Marshal(map[string]interface{}{key: value})
	if err != nil {
		return false
	}
	return s.scanner.ContainsDecodedSecret(string(encoded))
}

func escapeControls(value string) string {
	var result strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			if r <= 0xffff {
				fmt.Fprintf(&result, "\\u%04x", r)
			} else {
				fmt.Fprintf(&result, "\\U%08x", r)
			}
			continue
		}
		result.WriteRune(r)
	}
	return result.String()
}

// lenientUnescape decodes valid percent escapes and leaves malformed ones intact.
// When form is true, '+' is also decoded as a space.
func lenientUnescape(text string, form bool) string {
	var result strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '%' && i+2 < len(text) && isHex(text[i+1]) && isHex(text[i+2]):
			result.WriteByte(unhex(text[i+1])<<4 | unhex(text[i+2]))
			i += 2
		case c == '+' && form:
			result.WriteByte(' ')
		default:
			result.WriteByte(c)
		}
	}
	return result.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	default:
		return c - '0'
	}
}
