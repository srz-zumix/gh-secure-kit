// Package localscan implements local, offline secret detection for uncommitted
// or unpushed git content, mirroring GitHub secret scanning push protection.
package localscan

import (
	"math"
	"regexp"
	"strings"
)

// Pattern defines a single secret detection rule.
type Pattern struct {
	ID          string
	TokenType   string
	DisplayName string
	Regex       *regexp.Regexp
	Keywords    []string
	SecretGroup int
	Entropy     float64
	MinLength   int
	StopWords   []string
	// Source indicates where the pattern originated: "builtin" or "config".
	Source string
	// Enabled reflects whether the pattern is active, e.g. after applying
	// an organization's secret scanning pattern configuration.
	Enabled   bool
	pemHeader *regexp.Regexp
}

func (p Pattern) secretGroup() int {
	if group := p.Regex.SubexpIndex("secret"); group > 0 {
		return group
	}
	return p.SecretGroup
}

func (p Pattern) accepts(value string) bool {
	if len(value) < p.MinLength {
		return false
	}
	if len(p.StopWords) > 0 {
		lower := strings.ToLower(value)
		for _, word := range p.StopWords {
			if word != "" && strings.Contains(lower, strings.ToLower(word)) {
				return false
			}
		}
	}
	return p.Entropy == 0 || entropy(value) >= p.Entropy
}

func entropy(value string) float64 {
	var ascii [128]int
	var other map[rune]int
	n := 0
	for _, r := range value {
		n++
		if r < 128 {
			ascii[r]++
		} else {
			if other == nil {
				other = make(map[rune]int)
			}
			other[r]++
		}
	}
	bits := 0.0
	add := func(count int) {
		if count > 0 {
			p := float64(count) / float64(n)
			bits -= p * math.Log2(p)
		}
	}
	for _, count := range ascii {
		add(count)
	}
	for _, count := range other {
		add(count)
	}
	return bits
}

// PatternInfo is a JSON/table-friendly view of a Pattern, omitting the
// compiled regular expression.
type PatternInfo struct {
	ID          string `json:"id"`
	TokenType   string `json:"token_type"`
	DisplayName string `json:"display_name"`
	Source      string `json:"source"`
	Enabled     bool   `json:"enabled"`
}

// Info returns a PatternInfo view of p.
func (p Pattern) Info() PatternInfo {
	return PatternInfo{
		ID:          p.ID,
		TokenType:   p.TokenType,
		DisplayName: p.DisplayName,
		Source:      p.Source,
		Enabled:     p.Enabled,
	}
}
