package urlverify

import (
	"testing"
	"strings"
)

func TestSanitizer_SanitizeString(t *testing.T) {
	s := NewSanitizer()

	tests := []struct {
		name     string
		input    string
		shouldMask bool
	}{
		{
			name:     "GitHub classic PAT - too short to match",
			input:    "token: ghp_abcd",
			shouldMask: false,
		},
		{
			name:     "empty string",
			input:    "",
			shouldMask: false,
		},
		{
			name:     "no secrets",
			input:    "this is a normal string",
			shouldMask: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := s.SanitizeString(tt.input)
			if tt.shouldMask {
				if !strings.Contains(got, "*") {
					t.Errorf("expected masked output with *, got: %s", got)
				}
			}
			if tt.input == "" && got != "" {
				t.Errorf("empty input should produce empty output")
			}
		})
	}
}

func TestSanitizer_MaskSecret(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"short", "abc", "***"},
		{"exactly 8", "abcdefgh", "********"},
		{"9 chars", "abcdefghi", "abcd*fghi"},
		{"12 chars", "abcdefghijkl", "abcd****ijkl"},
		{"16 chars", "abcdefghijklmnop", "abcd********mnop"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := maskSecret(tt.value)
			if got != tt.want {
				t.Errorf("maskSecret(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}


