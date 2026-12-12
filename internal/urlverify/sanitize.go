package urlverify

import (
	"encoding/json"
	"fmt"
	"net/url"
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

	encoded := text
	for range 8 {
		decoded, err := url.PathUnescape(encoded)
		if err != nil {
			decoded, err = url.QueryUnescape(encoded)
		}
		if err != nil || decoded == encoded {
			break
		}
		if s.sanitizePlain(decoded) != decoded {
			return redactedValue
		}
		encoded = decoded
	}
	return escapeControls(result)
}

func (s *Sanitizer) sanitizePlain(text string) string {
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
	if localscan.ContainsGenericSecret(result) {
		return redactedValue
	}
	return result
}

// SanitizeValue recursively sanitizes JSON-compatible values.
func (s *Sanitizer) SanitizeValue(value interface{}) interface{} {
	switch v := value.(type) {
	case string:
		safe := s.SanitizeString(v)
		if s.scanner != nil && s.scanner.ContainsDecodedSecret(safe) {
			return redactedValue
		}
		return safe
	case map[string]interface{}:
		return s.SanitizeMap(v)
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, item := range v {
			result[i] = s.SanitizeValue(item)
		}
		return result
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
			if localscan.ContainsKeyedCredential(key, scalar) || localscan.ContainsGenericSecret(`"`+key+`": "`+scalar+`"`) {
				safeValue = redactedValue
			}
		case json.Number, float64, float32, int, int64, uint64:
			if localscan.ContainsKeyedCredential(key, fmt.Sprint(scalar)) {
				safeValue = redactedValue
			}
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
