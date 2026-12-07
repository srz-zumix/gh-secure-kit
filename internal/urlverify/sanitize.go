package urlverify

import (
	"regexp"
	"strings"
)

// Sanitizer handles sanitization of sensitive values in output.
type Sanitizer struct {
	// tokenPatterns list of regex patterns that match known secrets
	tokenPatterns []*regexp.Regexp
}

// NewSanitizer creates a sanitizer with built-in patterns for common tokens.
func NewSanitizer() *Sanitizer {
	patterns := []*regexp.Regexp{
		// GitHub classic PAT
		regexp.MustCompile(`\bghp_[a-zA-Z0-9_]{36}\b`),
		// GitHub fine-grained PAT
		regexp.MustCompile(`\bgithub_pat_[a-zA-Z0-9_]{82}\b`),
		// GitHub server-to-server token
		regexp.MustCompile(`\bghs_[a-zA-Z0-9_]{36}\b`),
		// GitHub user access token (OAuth)
		regexp.MustCompile(`\bghu_[a-zA-Z0-9_]{36}\b`),
		// Generic high-entropy token (at least 20 chars, alphanumeric+_)
		regexp.MustCompile(`\b[a-zA-Z0-9_]{40,}\b`),
	}

	return &Sanitizer{tokenPatterns: patterns}
}

// SanitizeString sanitizes a string by replacing recognized tokens with masks.
func (s *Sanitizer) SanitizeString(text string) string {
	if text == "" {
		return text
	}

	result := text
	for _, pattern := range s.tokenPatterns {
		result = pattern.ReplaceAllStringFunc(result, func(match string) string {
			return maskSecret(match)
		})
	}

	return result
}

// SanitizeValue sanitizes a single value (string or other types).
func (s *Sanitizer) SanitizeValue(value interface{}) interface{} {
	if str, ok := value.(string); ok {
		return s.SanitizeString(str)
	}
	return value
}

// SanitizeMap recursively sanitizes string values in a map.
func (s *Sanitizer) SanitizeMap(m map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	for k, v := range m {
		result[k] = s.sanitizeValue(v)
	}
	return result
}

// sanitizeValue recursively sanitizes values.
func (s *Sanitizer) sanitizeValue(value interface{}) interface{} {
	switch v := value.(type) {
	case string:
		return s.SanitizeString(v)
	case map[string]interface{}:
		return s.SanitizeMap(v)
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, item := range v {
			result[i] = s.sanitizeValue(item)
		}
		return result
	default:
		return value
	}
}

// maskSecret masks a secret value, keeping first and last 4 chars.
func maskSecret(value string) string {
	if len(value) <= 8 {
		return strings.Repeat("*", len(value))
	}
	return value[:4] + strings.Repeat("*", len(value)-8) + value[len(value)-4:]
}
