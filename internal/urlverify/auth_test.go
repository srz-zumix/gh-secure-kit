package urlverify

import (
	"reflect"
	"runtime"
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
		{"default port", "github.com:443", "github.com"},
		{"custom port", "GHE.example.com:8443", "ghe.example.com:8443"},
		{"enterprise default port", "GHE.example.com:443", "ghe.example.com:443"},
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

func TestIsKnownHostRequiresExactConfiguredHost(t *testing.T) {
	hosts := []string{"github.com", "ghe.example.com:8443"}
	for _, test := range []struct {
		host string
		want bool
	}{
		{"GITHUB.COM", true},
		{"ghe.example.com:8443", true},
		{"ghe.example.com", false},
		{"attacker.example", false},
	} {
		if got := IsKnownHost(test.host, hosts); got != test.want {
			t.Errorf("IsKnownHost(%q) = %t, want %t", test.host, got, test.want)
		}
	}
}

func TestEnvironmentWithoutRemovesOnlySelectedVariable(t *testing.T) {
	environment := []string{
		"GSK_FP_KEY=synthetic-secret",
		"KEEP=other-value",
		"GSK_FP_KEY_SUFFIX=not-the-selected-variable",
	}
	got := environmentWithout(environment, "GSK_FP_KEY")
	want := []string{"KEEP=other-value", "GSK_FP_KEY_SUFFIX=not-the-selected-variable"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("environmentWithout() = %v, want %v", got, want)
	}
}

func TestEnvironmentWithoutUsesWindowsCaseInsensitiveNames(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("environment names are case-sensitive on this platform")
	}
	got := environmentWithout([]string{"GSK_FP_KEY=synthetic-secret", "KEEP=value"}, "gsk_fp_key")
	if !reflect.DeepEqual(got, []string{"KEEP=value"}) {
		t.Fatalf("environmentWithout() = %v", got)
	}
}
