package localscan

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

var httpScheme = regexp.MustCompile(`(?i)\bhttps?://`)

// urlQueryValues retains raw offsets so escaping cannot change the fingerprint.
func urlQueryValues(text string) (urls, values []valueSpan) {
	if !strings.Contains(text, "://") {
		return nil, nil
	}
	previousEnd := 0
	for _, loc := range httpScheme.FindAllStringIndex(text, -1) {
		start, authority := loc[0], loc[1]
		if start < previousEnd || authority == len(text) || strings.ContainsRune("/?#", rune(text[authority])) {
			continue
		}
		end := urlEnd(text, authority, start > 0 && text[start-1] == '(')
		if end == authority {
			continue
		}
		previousEnd = end
		urls = append(urls, valueSpan{start: start, end: end})
		if hash := strings.IndexByte(text[start:end], '#'); hash >= 0 {
			end = start + hash
		}
		query := strings.IndexByte(text[start:end], '?')
		if query < 0 {
			continue
		}
		offset := start + query + 1
		for param := range strings.SplitSeq(text[offset:end], "&") {
			key, value, found := strings.Cut(param, "=")
			if found && value != "" {
				if decoded, err := url.PathUnescape(key); err == nil && urlQueryKey(decoded) && credentialKey(decoded) {
					values = append(values, valueSpan{
						start: offset + len(key) + 1, end: offset + len(param), key: decoded, query: true,
					})
				}
			}
			offset += len(param) + 1
		}
	}
	return urls, values
}

func urlEnd(text string, start int, enclosed bool) int {
	depth := 0
	for i := start; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("\"'`<>\\", r) {
			return i
		}
		if enclosed {
			switch r {
			case '(':
				depth++
			case ')':
				if depth == 0 {
					return i
				}
				depth--
			}
		}
		i += size
	}
	return len(text)
}

func overlapsSortedValues(spans []valueSpan, start, end int) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end > start })
	return i < len(spans) && spans[i].start < end
}

func urlQueryKey(key string) bool {
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return true
}

func literalQueryCredential(value string) bool {
	if decoded, err := url.PathUnescape(value); err == nil {
		value = decoded
	}
	return literalCredential(value)
}

// ContainsURLQueryCredential is also used to redact copied report text.
func ContainsURLQueryCredential(text string) bool {
	_, values := urlQueryValues(text)
	for _, span := range values {
		if literalQueryCredential(text[span.start:span.end]) {
			return true
		}
	}
	return false
}
