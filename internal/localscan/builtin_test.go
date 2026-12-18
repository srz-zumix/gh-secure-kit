package localscan

import (
	"strings"
	"testing"

	"github.com/google/go-github/v93/github"
)

func TestBuiltinPatternsMatch(t *testing.T) {
	tests := []struct {
		id      string
		content string
	}{
		{"github_personal_access_token", "token=ghp_" + repeatChar("a1B2c3", 6)},
		{"aws_access_key_id", "AKIA" + repeatChar("A", 16)},
		{"google_api_key", "AIza" + repeatChar("A", 35)},
		{"slack_token", "xoxb-1234567890-abcdefghij"},
		{"slack_app_token", "xapp-1-A0FIXTURE00-1234567890123-" + repeatChar("0f", 32)},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		{"rsa_private_key", "-----BEGIN RSA PRIVATE KEY-----\n" + repeatChar("MIIEow", 12) + "\n-----END RSA PRIVATE KEY-----"},
	}

	patterns := BuiltinPatterns()
	byID := make(map[string]Pattern)
	for _, p := range patterns {
		byID[p.ID] = p
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			p, ok := byID[tt.id]
			if !ok {
				t.Fatalf("pattern %q not found", tt.id)
			}
			if !p.Regex.MatchString(tt.content) {
				t.Errorf("pattern %q did not match %q", tt.id, tt.content)
			}
		})
	}
}

func TestBuiltinPatternsNoMatch(t *testing.T) {
	tests := []struct {
		id      string
		content string
	}{
		// A key ID prefix that is part of a longer alphanumeric run, as found
		// in the base64 encoded test data of golang/go.
		{"aws_access_key_id", "DAwMAAwMTM3MzcAIDAAAAAAAAAAAAAAAAAAAAAA"},
		{"aws_access_key_id", "AKIA" + repeatChar("A", 20)},
	}

	byID := make(map[string]Pattern)
	for _, p := range BuiltinPatterns() {
		byID[p.ID] = p
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			p, ok := byID[tt.id]
			if !ok {
				t.Fatalf("pattern %q not found", tt.id)
			}
			if m := p.Regex.FindString(tt.content); m != "" {
				t.Errorf("pattern %q matched %q in %q", tt.id, m, tt.content)
			}
		})
	}
}

func TestBuiltinPatternsNoFalsePositive(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	findings := scanner.ScanFragment(Fragment{
		Content:  "this is just a normal go source file with no secrets in it.\nfunc main() {}\n",
		FilePath: "main.go",
	})
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d: %+v", len(findings), findings)
	}
}

func repeatChar(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

func TestGenericPrivateKeyFormats(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("A", 48)
	for _, tc := range []struct {
		name, content string
		want          bool
	}{
		{"pkcs8 PEM", "-----BEGIN PRIVATE KEY-----\n" + body, true}, // gitleaks:allow (synthetic test fixture)
		{"pkcs8 escaped", `""private_key"": ""-----BEGIN PRIVATE KEY-----\n` + body, true},
		{"EC PEM", "-----BEGIN EC PRIVATE KEY-----\n" + body, true}, // gitleaks:allow (synthetic test fixture)
		{"DSA PEM", "-----BEGIN DSA PRIVATE KEY-----\n" + body, true},
		{"header only", "-----BEGIN PRIVATE KEY-----", false},
		{"short body", "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 39), false},
		{"abbreviated body", `-----BEGIN PRIVATE KEY-----\nMIIE...`, false},
		{"RSA is separate", "-----BEGIN RSA PRIVATE KEY-----\n" + body, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := scanner.ScanFragment(Fragment{Content: tc.content})
			generic := 0
			for _, finding := range findings {
				if finding.PatternID == "generic_private_key" {
					generic++
				}
			}
			if (generic == 1) != tc.want || generic > 1 {
				t.Fatalf("generic findings = %d, want match %v", generic, tc.want)
			}
		})
	}
}

func TestGoogleOAuthClientSecretPattern(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var pattern Pattern
	for _, candidate := range scanner.Patterns {
		if candidate.ID == "google_oauth_client_secret" {
			pattern = candidate
		}
	}
	if pattern.Regex == nil {
		t.Fatal("Google OAuth client secret pattern not found")
	}
	secret := "GOCSPX-" + strings.Repeat("a", 24) + "9-_Z"
	for _, tc := range []struct {
		name, input, want string
	}{
		{"quoted", `client_secret="` + secret + `"`, secret},
		{"long value", secret + "-tail", secret + "-tail"},
		{"trailing underscore", secret[:len(secret)-1] + "_", secret[:len(secret)-1] + "_"},
		{"short value", "GOCSPX-" + strings.Repeat("a", 27), ""},
		{"placeholder", "GOCSPX-example", ""},
		{"embedded in word", "x" + secret, ""},
		{"embedded after underscore", "_" + secret, ""},
		{"punctuation boundary", "(" + secret + ")", secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pattern.Regex.FindString(tc.input); got != tc.want {
				t.Fatalf("pattern match = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAtlassianAPITokenPattern(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("Fq3_vZ8-kR1xN6=pW4tL", 10) + "0A1B2C3D"
	for _, tc := range []struct {
		name, input, want string
	}{
		{"api token", "ATATT3" + body, "ATATT3" + body},
		{"admin key in prose", "API key: ATCTT3" + body + " (revoked)", "ATCTT3" + body},
		{"organization key", "ATOAT" + body, "ATOAT" + body},
		{"short", "ATATT3" + body[:80], ""},
		{"placeholder", "ATATT3" + strings.Repeat("x", 186), ""},
		{"embedded in word", "XATATT3" + body, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			for _, finding := range scanner.ScanFragment(Fragment{Content: tc.input}) {
				if finding.PatternID == "atlassian_api_token" {
					got = finding.Secret
				}
			}
			if got != tc.want {
				t.Fatalf("atlassian match = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuiltinClassicPATHonorsGithubTokenOverride(t *testing.T) {
	// The org pattern configuration keys the classic PAT detector by the
	// "github_token" token type, so BuiltinPatterns() must use that value for
	// --pattern-config to be able to disable it.
	patterns := BuiltinPatterns()
	var byID = make(map[string]Pattern)
	for _, p := range patterns {
		byID[p.ID] = p
	}
	p, ok := byID["github_personal_access_token"]
	if !ok {
		t.Fatal("github_personal_access_token builtin not found")
	}
	if p.TokenType != "github_token" {
		t.Errorf("TokenType = %q, want %q", p.TokenType, "github_token")
	}

	configs := &github.SecretScanningPatternConfigs{
		ProviderPatternOverrides: []*github.SecretScanningPatternOverride{
			{
				TokenType:      new("github_token"),
				Setting:        new("disabled"),
				DefaultSetting: new("enabled"),
			},
		},
	}
	for _, rp := range ApplyPatternConfigs(patterns, configs) {
		if rp.ID == "github_personal_access_token" && rp.Enabled {
			t.Error("github_token=disabled did not disable the builtin classic PAT detector")
		}
	}
}

func TestSlackTokenFullLength(t *testing.T) {
	token := strings.Join([]string{
		"xoxb",
		"123456789012",
		"1234567890123",
		"abcdefghijklmnopqrstuvwx",
	}, "-")
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	scanner.Verify = true
	findings := scanner.ScanFragment(Fragment{Content: "SLACK=" + token, FilePath: "a.txt"})
	if len(findings) != 1 || findings[0].rawSecret != token {
		t.Fatalf("slack token was not captured in full: %+v", findings)
	}
}

func TestSlackRotatedTokenFullLength(t *testing.T) {
	for _, prefix := range []string{"xoxb", "xoxp"} {
		token := "xoxe." + strings.Join([]string{prefix, "123456789012", "1234567890123", "abcdefghijklmnopqrstuvwx"}, "-")
		scanner, err := NewScanner(nil, false)
		if err != nil {
			t.Fatal(err)
		}
		scanner.Verify = true
		findings := scanner.ScanFragment(Fragment{Content: "SLACK=" + token, FilePath: "a.txt"})
		if len(findings) != 1 || findings[0].rawSecret != token {
			t.Fatalf("rotated slack token was not captured in full: %+v", findings)
		}
	}
}
