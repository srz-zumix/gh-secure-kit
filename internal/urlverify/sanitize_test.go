package urlverify

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func testGitHubToken() string {
	return "ghp_" + strings.Repeat("a", 36)
}

func TestSanitizerSanitizeString(t *testing.T) {
	sanitizer := NewSanitizer()
	token := testGitHubToken()
	encoded := strings.ReplaceAll(url.QueryEscape(token), "_", "%5F")
	const comparison = `if input.Secret == "" {`

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "recognized token fully redacted", input: "token=" + token, want: "token=[REDACTED]"},
		{name: "encoded token hides containing value", input: "/blob/" + encoded, want: "[REDACTED]"},
		{name: "plain and encoded tokens", input: token + " " + encoded, want: "[REDACTED]"},
		{name: "plain and nested encoded tokens", input: token + " " + url.QueryEscape(encoded), want: "[REDACTED]"},
		{name: "named query token redacted", input: "https://example.invalid/webhook?repo_token=z5M2b7K4q9S3x6T8", want: "[REDACTED]"}, // gitleaks:allow (synthetic test fixture)
		{name: "CLI token flag redacted", input: "./tool import --token=z5M2b7K4q9S3x6T8", want: "[REDACTED]"},                         // gitleaks:allow (synthetic test fixture)
		{name: "comparison retained", input: comparison, want: comparison},
		{name: "normal input retained", input: "ordinary-value", want: "ordinary-value"},
		{name: "terminal controls escaped", input: "line\nnext\x1b", want: `line\u000anext\u001b`},
		{name: "empty string", input: "", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sanitizer.SanitizeString(test.input); got != test.want {
				t.Errorf("SanitizeString() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSanitizerRedactsCompletePKCS8Value(t *testing.T) {
	body := strings.Repeat("A", 48) + `\n` + strings.Repeat("B", 48)
	for _, value := range []string{
		`""private_key"": ""-----BEGIN PRIVATE KEY-----\n` + body + `\n-----END PRIVATE KEY-----""`, // gitleaks:allow (synthetic test fixture)
		"-----BEGIN PRIVATE KEY-----\n" + strings.ReplaceAll(body, `\n`, "\n") + "\n-----END PRIVATE KEY-----",
	} {
		if got := NewSanitizer().SanitizeString(value); got != redactedValue {
			t.Fatalf("private key was not completely redacted: %q", got)
		}
	}
}

func TestSanitizerRedactsMixedEncodedOAuthSecrets(t *testing.T) {
	prefix := "GOCSPX-" + strings.Repeat("a", 28)
	for _, input := range []string{
		"client_secret=" + prefix + "%5Ftail",
		"client_secret=" + prefix + "%255Ftail",
		"client_secret=%47OCSPX-" + strings.Repeat("a", 28),
	} {
		if got := NewSanitizer().SanitizeString(input); got != redactedValue {
			t.Fatalf("encoded OAuth credential was not fully redacted: %q", got)
		}
	}
}

func TestSanitizerSanitizeMapRedactsKeysAndNestedValues(t *testing.T) {
	sanitizer := NewSanitizer()
	token := testGitHubToken()
	input := map[string]interface{}{
		"key-" + token: []interface{}{
			map[string]interface{}{"value": "prefix " + token},
		},
		"line\nbreak": "safe",
	}
	got := sanitizer.SanitizeMap(input)
	if _, ok := got["key-[REDACTED]"]; !ok {
		t.Fatalf("secret key was not sanitized: %#v", got)
	}
	if got["line\\u000abreak"] != "safe" {
		t.Fatalf("control in key was not escaped: %#v", got)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), token) {
		t.Fatalf("serialized sanitized value contains the token")
	}
}

func TestSanitizerSanitizeMapRedactsStructuredExpressionLikeCredentials(t *testing.T) {
	const literal = "p9Q!$literal"
	got := NewSanitizer().SanitizeMap(map[string]interface{}{
		"password": literal,
		"nested": map[string]interface{}{
			"client_secret": "p9Q!{{literal}}",
		},
	})
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), literal) || strings.Contains(string(encoded), "{{literal}}") {
		t.Fatalf("serialized sanitized map contains an expression-like credential: %s", encoded)
	}
	if got["password"] != redactedValue {
		t.Fatalf("password = %#v, want redacted", got["password"])
	}
}

func TestSanitizerSanitizedKeyCollisionIsRedacted(t *testing.T) {
	sanitizer := NewSanitizer()
	token := testGitHubToken()
	got := sanitizer.SanitizeMap(map[string]interface{}{
		"key-" + token:   "first",
		"key-[REDACTED]": "second",
	})
	if got["key-[REDACTED]"] != redactedValue {
		t.Fatalf("collision value = %#v, want redacted", got["key-[REDACTED]"])
	}
}

func TestSanitizerRecognizesConfiguredBuiltinPatterns(t *testing.T) {
	s := NewSanitizer()
	value := fmt.Sprintf("gho_%s", strings.Repeat("b", 36))
	if got := s.SanitizeString(value); got != redactedValue {
		t.Fatalf("OAuth token was not fully redacted: %q", got)
	}
}

func TestSanitizeStringRedactsStructuredCredentialExcerpts(t *testing.T) {
	sanitizer := NewSanitizer()
	for _, text := range []string{
		"password: 'p9Q!$literal'",
		`"password": "p9Q!$literal"`,
		"db:\n  password: p9Q!$literal\n",
	} {
		if got := sanitizer.SanitizeString(text); got != redactedValue {
			t.Errorf("SanitizeString(%q) = %q", text, got)
		}
	}
	for _, text := range []string{"owner: team-a", "see https://example.com/path"} {
		if got := sanitizer.SanitizeString(text); got != text {
			t.Errorf("SanitizeString(%q) = %q", text, got)
		}
	}
}
