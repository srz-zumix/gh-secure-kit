package urlverify

import (
	"testing"
)

func TestNormalizeHostInAuth(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{"lowercase", "GITHUB.COM", "github.com"},
		{"with trailing slash", "github.com/", "github.com"},
		{"GHES host", "GHES.example.com", "ghes.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeHost(tt.host)
			if got != tt.want {
				t.Errorf("NormalizeHost() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Note: Full auth tests require mocking `gh` CLI, so we focus on structure tests.
// In integration tests, we would mock the exec.Command or use test fixtures.
