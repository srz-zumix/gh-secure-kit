package localscan

import (
	"math"
	"strings"
	"testing"

	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

func TestScannerCapturedValues(t *testing.T) {
	const synthetic = "z5M2b7K4q9S3x6T8"
	scanner, err := NewScanner(&Config{Patterns: []ConfigPattern{
		{ID: "numbered", Regex: `numbered:\s*([A-Za-z0-9]{16,})`, SecretGroup: 1, MinLength: 16, Entropy: 3.5, StopWords: []string{"FIXTURE"}},
		{ID: "named", Regex: `(named):\s*(?P<secret>[A-Za-z0-9]+)`, SecretGroup: 1},
		{ID: "legacy", Regex: `legacy:[A-Za-z0-9]+`},
	}}, true)
	if err != nil {
		t.Fatal(err)
	}
	content := "numbered: " + synthetic + "\nnumbered: " + strings.Repeat("a", 24) +
		"\nnumbered: fIxTuRe" + synthetic + "\nnamed: " + synthetic + "\nlegacy:" + synthetic
	for _, findings := range [][]Finding{
		scanner.ScanFragment(Fragment{Content: content}),
		scanner.scanFragmentBytes(Fragment{}, []byte(content)),
	} {
		if len(findings) != 3 {
			t.Fatalf("got %d findings, want three", len(findings))
		}
		if findings[0].Secret != synthetic || findings[0].StartColumn != 11 ||
			findings[1].Secret != synthetic || findings[1].StartColumn != 8 || findings[1].StartLine != 4 ||
			findings[2].Secret != "legacy:"+synthetic {
			t.Fatal("capture positions or values do not match")
		}
	}
	for _, opts := range []ScanOptions{{DecodeDepth: -1}, {GenericEntropy: math.Inf(1)}, {GenericEntropy: -1}} {
		if err := scanner.Configure(opts); err == nil {
			t.Fatal("invalid scan options accepted")
		}
	}
}

func TestGenericAPIKeyContextsAndExclusions(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	const hex = "a078526341620a854361"
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ text, id string }{
		{"m_apiKey: " + value, GenericAPIKey},
		{"ClientVersionHashKey: " + value, GenericAPIKey},
		{"hmac_key: " + value, GenericAPIKey},
		{"session.key: " + value, GenericAPIKey},
		{"integration-key: " + value, GenericAPIKey},
		{"ClientVersionHashKey: " + strings.Repeat(hex[:16], 2), ""},
		{"SAKASHO_TOKEN_KEY: " + hex, GenericAPIKey},
		{`[SerializeField] string apiKey = "` + value + `";`, GenericAPIKey},
		{"`apiKey = " + value + "`", GenericAPIKey},
		{`"api-key": "` + value + `"`, GenericAPIKey},
		{`api-key := ` + value, GenericAPIKey},
		{`api-key => ` + value, GenericAPIKey},
		{`<api-key>` + value + `</api-key>`, GenericAPIKey},
		{`<x api-key="` + value + `"/>`, GenericAPIKey},
		{`apiKey: 29d7f371-9af3-41c5-83ae-cbc7fa31c3d4`, GenericAPIKey}, // gitleaks:allow (synthetic test fixture)
		{"token: " + testGitHubToken, "github_personal_access_token"},
		{"guid: " + strings.Repeat(hex[:16], 2), ""},
		{"fileID: " + value, ""},
		{"authTokenChecksum: " + strings.Repeat(hex[:16], 2), ""},
		{"apiKey: YOUR_API_KEY", ""},
		{"apiKey: " + value + "${TOKEN}", ""},
		{"token: ${TOKEN}", ""},
		{"ordinary_token: 0123456789abcdef", ""}, // gitleaks:allow (synthetic test fixture)
		{"ordinary_token: " + strings.Repeat("a1", 15), ""},
		{"ordinary_token: " + value + "dummy", ""},
		{"token: $(gh auth token --hostname example.invalid)", ""},
	} {
		got := scanner.ScanFragment(Fragment{Content: tc.text})
		if tc.id == "" && len(got) != 0 || tc.id != "" && (len(got) != 1 || got[0].PatternID != tc.id) {
			t.Errorf("input %q: got %d findings, want pattern %q", tc.text, len(got), tc.id)
		}
	}
	if err := scanner.Configure(ScanOptions{GenericEntropy: 3.5, GenericEntropySet: true}); err != nil {
		t.Fatal(err)
	}
	if got := scanner.ScanFragment(Fragment{Content: "ordinary_token: " + hex}); len(got) != 0 {
		t.Fatal("explicit threshold did not override the default for hex")
	}
	if err := scanner.Configure(ScanOptions{NoGeneric: true}); err != nil {
		t.Fatal(err)
	}
	if got := scanner.ScanFragment(Fragment{Content: "apiKey: " + value + "\ntoken: " + testGitHubToken}); len(got) != 1 || got[0].PatternID != "github_personal_access_token" {
		t.Fatal("no-generic disabled the wrong pattern")
	}
}

func TestLiteralCredentialKeyContext(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	scanner, err := NewScanner(&Config{
		Allowlist: ConfigAllowlist{Paths: []string{"ignored.txt"}},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key, val, file string
		want                 bool
	}{
		{"minimum", "WEBHOOK_SECRET", value[:12], "", true},
		{"short_webhook", "github.webhook.secret", "ab", "", true},
		{"single_letter", "password", "x", "", true},
		{"single_digit", "passwd", "7", "", true},
		{"passphrase", "passphrase", "sampleMix", "", true},
		{"dotted_suffix", "db.client-secret", "ab", "", true},
		{"upper_short", "webhookSecret", value[:15], "", true},
		{"unrelated", "ordinary_secret", value[:15], "", false},
		{"near_miss", "prefix_webhook_secret", value[:15], "", false},
		{"low_entropy", "webhook_secret", strings.Repeat("aB3", 4), "", true},
		{"placeholder", "webhook_secret", "YOUR_PASSWORD", "", false},
		{"placeholder_word", "password", "'value'", "", false},
		{"placeholder_word_unquoted", "secret", "Value", "", false},
		{"placeholder_word_prefix", "password", "value1", "", true},
		{"blank", "password", " ", "", false},
		{"variable", "password", "$PASS", "", false},
		{"template", "password", "{{ value }}", "", false},
		{"allowlisted", "webhook_secret", value[:12], "ignored.txt", false},
		{"existing_minimum", "ordinary_secret", value, "", true},
		{"webhook_at_existing_minimum", "github.webhook.secret", value, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanner.ScanFragment(Fragment{FilePath: tc.file, Content: tc.key + ": " + tc.val})
			if !tc.want && len(got) != 0 || tc.want && (len(got) != 1 ||
				got[0].PatternID != GenericAPIKey || got[0].FingerprintValue(true) != tc.val) {
				t.Fatalf("unexpected findings: %d", len(got))
			}
		})
	}
	oversized := strings.Repeat("q", maxGenericValueLength+1)
	got, _, detail := scanner.ScanContentWithDetail(Fragment{Content: "password = " + oversized}, nil)
	if len(got) != 0 || detail == "" || strings.Contains(detail, oversized) {
		t.Fatal("expected a value-free diagnostic for an oversized literal credential")
	}
}

func TestCredentialAssignmentsDistinguishComparisons(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	const fixture = "z5M2b7K4q9S3x6T8"
	for _, tt := range []struct{ name, text, want string }{
		{"empty comparison", `if input.Secret == "" {`, ""},
		{"strict comparison", `if (token === "") {`, ""},
		{"generic key comparison", "if ordinary_secret ==" + fixture + " {", ""},
		{"assignment after comparison", `if input.Secret == "" { token = "=fixture" }`, "=fixture"},
		{"leading equals in shell assignment", `token==fixture`, "=fixture"},
		{"literal in comment", `// password: 'fixture'`, "fixture"},
		{"markdown inline code", "- Password: `" + fixture + "`.\n", fixture},
		{"shell command substitution", "password=`" + fixture + "`", ""},
		{"inline code with spaces", "password: `openssl rand -hex 16`", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := scanner.ScanFragment(Fragment{Content: tt.text})
			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %d findings for a comparison, want none", len(got))
				}
			} else if len(got) != 1 || got[0].PatternID != GenericAPIKey || got[0].Secret != tt.want {
				t.Fatal("expected one generic finding with the complete value")
			}
		})
	}
}

func TestScanGenericLongValues(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{344, 380, 508, maxGenericValueLength, maxGenericValueLength + 1, maxGenericSafetyBytes, maxGenericSafetyBytes + 1} {
		value := strings.Repeat("z5M2b7K4q9S3x6T8", size/16+1)[:size]
		findings, _, detail := scanner.ScanContentWithDetail(Fragment{Content: `license_key = "` + value + `"`}, nil)
		if size <= maxGenericValueLength {
			if len(findings) != 1 || findings[0].FingerprintValue(true) != value || detail != "" {
				t.Fatalf("length %d: missing full finding or unexpected diagnostic", size)
			}
		} else if len(findings) != 0 || (detail != "") != (size > maxGenericSafetyBytes) || strings.Contains(detail, value[:16]) {
			t.Fatalf("length %d: unexpected finding or diagnostic", size)
		}
	}
}

func TestGenericContextPolicy(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"named_confluence_parameter_provides_context", `<ac:parameter ac:name="token">` + value + `</ac:parameter>`, true},
		{"plist_key_provides_context", "<key>SLACK_APP_TOKEN</key>\n\t<string>" + value + "</string>", true},
		{"plist_credential_key_accepts_literal", "<key>Password</key><string>p9Q!literal</string>", true},
		{"plist_placeholder_is_ignored", "<key>SLACK_APP_TOKEN</key>\n\t<string>xapp-xxx</string>", false},
		{"plist_unrelated_key_lacks_context", "<key>CFBundleName</key>\n\t<string>" + value + "</string>", false},
		{"plist_description_is_not_a_value", "<key>ApiKeyDescription</key>\n\t<string>Used 4 times by App 2</string>", false},
		{"arbitrary_html_attribute_lacks_context", `<meta content="` + value + `">`, false},
		{"short_constant_keeps_minimum_length", `const string Key = "abcd1234efgh";`, false}, // gitleaks:allow (synthetic test fixture)
		{"container_image_tag_is_not_a_credential", `image: registry.example.invalid/fixture:` + strings.Repeat("a012345678", 4), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanner.ScanFragment(Fragment{Content: tc.text})
			if (len(got) == 1 && got[0].PatternID == GenericAPIKey) != tc.want || len(got) > 1 {
				t.Fatalf("unexpected result count: %d", len(got))
			}
		})
	}
}

func TestCLIFlagCredentialAssignments(t *testing.T) {
	const value = "Q6lC1oM8wP3uS7bJ2rV5xG0eI4"
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, content, want string
		yaml                bool
	}{
		{name: "equals_flag", content: "./tool import --token=" + value, want: value},                                                          // gitleaks:allow (synthetic test fixture)
		{name: "space_separated_flag", content: "./tool import --token " + value, want: value},                                                 // gitleaks:allow (synthetic test fixture)
		{name: "quoted_flag_value", content: `./tool import --token "` + value + `"`, want: value},                                             // gitleaks:allow (synthetic test fixture)
		{name: "single_quoted_flag_value", content: `./tool import --token '` + value + `'`, want: value},                                      // gitleaks:allow (synthetic test fixture)
		{name: "flag_after_other_options", content: "./tool import --path=./data --url=https://example.invalid --token=" + value, want: value}, // gitleaks:allow (synthetic test fixture)
		{name: "yaml_run_equals_flag", content: "steps:\n  - run: ./tool import --token=" + value + "\n", want: value, yaml: true},             // gitleaks:allow (synthetic test fixture)
		{name: "yaml_run_space_flag", content: "steps:\n  - run: ./tool import --token " + value + "\n", want: value, yaml: true},              // gitleaks:allow (synthetic test fixture)
		{name: "yaml_quoted_run_equals_flag", content: "steps:\n  - run: './tool import --token=" + value + "'\n", want: value, yaml: true},    // gitleaks:allow (synthetic test fixture)
		{name: "yaml_literal_run_flag", content: "steps:\n  - run: |\n      ./tool import --token=" + value + "\n", want: value, yaml: true},   // gitleaks:allow (synthetic test fixture)
		{name: "yaml_folded_run_flag", content: "steps:\n  - run: >-\n      ./tool import --token " + value + "\n", want: value, yaml: true},   // gitleaks:allow (synthetic test fixture)
		{name: "serialized_scalar_quote", content: `"run": "./tool --token=` + value + `"`, want: value},                                       // gitleaks:allow (synthetic test fixture)
		{name: "serialized_scalar_structural_suffix", content: `{"run":"./tool --token=` + value + `"}`, want: value},                          // gitleaks:allow (synthetic test fixture)
		{name: "serialized_quote_with_trailing_text", content: `"run": "./tool --token=` + value + `" suffix`},
		{name: "serialized_quote_escaped", content: `"run": "./tool --token=` + value + `\""`},
		{name: "serialized_quote_mismatched", content: `"run": "./tool --token=` + value + `'`},
		{name: "placeholder_equals", content: "./tool import --token=xxx"},
		{name: "placeholder_space", content: "./tool import --token xxx"},
		{name: "mixed_case_placeholder", content: "./tool import --token=xXx"},
		{name: "dynamic_variable", content: "./tool import --token=$TOKEN"},
		{name: "dynamic_template", content: `./tool import --token "${{ secrets.TOKEN }}"`},
		{name: "concatenated_dynamic_variable", content: `./tool import --token=` + value + `"$TOKEN"`},      // gitleaks:allow (synthetic test fixture)
		{name: "command_substitution_continuation", content: "./tool import --token=" + value + "`command`"}, // gitleaks:allow (synthetic test fixture)
		{name: "comment_character_continuation", content: "./tool import --token=" + value + "#suffix"},      // gitleaks:allow (synthetic test fixture)
		{name: "text_after_quote", content: `./tool import --token=` + value + `"suffix"`},                   // gitleaks:allow (synthetic test fixture)
		{name: "next_option_is_not_value", content: "./tool import --token --verbose"},
		{name: "extra_hyphen_is_not_option", content: "---token " + value},
		{name: "extra_hyphen_equals_is_not_option", content: "---token=" + value}, // gitleaks:allow (synthetic test fixture)
		{name: "embedded_option_is_not_option", content: "prefix--token " + value},
		{name: "newline_is_not_flag_separator", content: "./tool import --token\n" + value},     // gitleaks:allow (synthetic test fixture)
		{name: "spaced_equals", content: "./tool import --token = " + value, want: value},       // gitleaks:allow (synthetic test fixture)
		{name: "api_key_equals_flag", content: "./tool import --api-key=" + value, want: value}, // gitleaks:allow (synthetic test fixture)
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := Fragment{FilePath: "fixture.yml", Content: tc.content}
			var findings []Finding
			if tc.yaml {
				findings, _, _ = scanner.ScanContentWithDetail(file, nil)
			} else {
				findings = scanner.ScanFragment(file)
			}
			if tc.want == "" {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %d", len(findings))
				}
				return
			}
			if len(findings) != 1 || findings[0].PatternID != GenericAPIKey ||
				findings[0].FingerprintValue(true) != tc.want || findings[0].Secret != tc.want {
				t.Fatalf("unexpected findings: %#v", findings)
			}
		})
	}
	maskedScanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	masked, _, _ := maskedScanner.ScanContentWithDetail(Fragment{
		FilePath: "fixture.yml",
		Content:  "steps:\n  - run: ./tool import --token " + value + "\n", // gitleaks:allow (synthetic test fixture)
	}, nil)
	if len(masked) != 1 || masked[0].Secret != "[REDACTED]" {
		t.Fatal("CLI credential flag was not redacted by default")
	}
}

func TestScanWrappedPEMsDeduplicateByKeyAndRedactMetadata(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	key := func(body string) string {
		return "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat(body+"\n", 4) + "-----END PRIVATE KEY-----"
	}
	first, second := key(strings.Repeat("A", 16)), key(strings.Repeat("B", 16))
	got, err := Scan(stubSource{frags: []Fragment{{
		Content: first + "\n" + second + "\n" + first, FilePath: "fixture",
		SessionName: first, Workspace: second,
	}}}, scanner)
	if err != nil || len(got) != 2 {
		t.Fatalf("wrapped PEM scan: got %d distinct findings, error %v", len(got), err)
	}
	for _, f := range got {
		if strings.Trim(f.SessionName, "*") != "" || strings.Trim(f.Workspace, "*") != "" {
			t.Fatal("wrapped PEM was copied to report metadata")
		}
	}
}

func TestNewScannerRejectsMissingRequiredFields(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
	}{
		{"missing id", &Config{Patterns: []ConfigPattern{{Regex: `x`}}}},
		{"missing regex", &Config{Patterns: []ConfigPattern{{ID: "p"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewScanner(tt.cfg, false); err == nil {
				t.Fatalf("expected error for %s, got nil", tt.name)
			}
		})
	}
}

func TestNewScannerDefaultsDisplayNameToID(t *testing.T) {
	cfg := &Config{Patterns: []ConfigPattern{{ID: "my_pattern", Regex: `x`}}}
	s, err := NewScanner(cfg, false)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	var found bool
	for _, p := range s.Patterns {
		if p.ID == "my_pattern" {
			found = true
			if p.DisplayName != "my_pattern" {
				t.Errorf("DisplayName = %q, want %q", p.DisplayName, "my_pattern")
			}
		}
	}
	if !found {
		t.Fatal("configured pattern not found")
	}
}

func TestScanFragmentRedactsMatchWhenSecretHidden(t *testing.T) {
	cfg := &Config{Patterns: []ConfigPattern{{ID: "tok", Regex: `secret_[0-9a-f]{10}`}}}
	s, err := NewScanner(cfg, false)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	raw := "secret_0123456789"
	findings := s.ScanFragment(Fragment{Content: raw + "\n"})
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Match == raw || findings[0].Secret == raw {
		t.Errorf("raw secret leaked: match=%q secret=%q", findings[0].Match, findings[0].Secret)
	}
}

func TestScanFragmentRedactsEscapedPrivateKeyMetadata(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	key := `-----BEGIN PRIVATE KEY-----\n` + strings.Repeat("A", 48) + // gitleaks:allow (synthetic test fixture)
		`\n` + strings.Repeat("B", 48) + `\n-----END PRIVATE KEY-----`
	findings := scanner.ScanFragment(Fragment{
		Content:     "ghp_" + strings.Repeat("x", 36),
		SessionName: "session " + key,
		Workspace:   "workspace " + key,
	})
	if len(findings) != 1 {
		t.Fatalf("got %d findings", len(findings))
	}
	for _, value := range []string{findings[0].SessionName, findings[0].Workspace} {
		if strings.Contains(value, "PRIVATE KEY") || strings.Contains(value, strings.Repeat("B", 48)) {
			t.Fatal("private-key metadata was not fully redacted")
		}
	}
}

func TestScanFragmentIgnoresAgentPlaceholderGitHubToken(t *testing.T) {
	s, err := NewScanner(nil, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	// Assemble the token at runtime so external scanners do not flag this source line.
	placeholder := "ghp_" + strings.Repeat("invalid", 5) + "00"
	findings := s.ScanFragment(Fragment{Content: "GH_TOKEN=" + placeholder + "\n"})
	if len(findings) != 0 {
		t.Fatalf("expected placeholder token to be ignored, got %d finding(s)", len(findings))
	}
	nearMiss := strings.TrimSuffix(placeholder, "0") + "1"
	findings = s.ScanFragment(Fragment{Content: "GH_TOKEN=" + nearMiss + "\n"})
	if len(findings) != 1 {
		t.Fatalf("expected similar token to be reported, got %d finding(s)", len(findings))
	}
}

func TestScanFragmentUsesBaseLineOffset(t *testing.T) {
	cfg := &Config{Patterns: []ConfigPattern{{ID: "tok", Regex: `secret_[0-9a-f]{10}`}}}
	s, err := NewScanner(cfg, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	// The secret is on the first line of Content, but Content begins at file
	// line 42, so the finding must report line 42 (not 1).
	findings := s.ScanFragment(Fragment{Content: "secret_0123456789\n", BaseLine: 42})
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].StartLine != 42 {
		t.Errorf("StartLine = %d, want 42", findings[0].StartLine)
	}
}

func TestScanReturnsFindingsRegardlessOfDebugLevel(t *testing.T) {
	// Scan gates its debug-only bookkeeping behind the log level; verify the
	// findings it returns are identical whether or not debug is enabled.
	cfg := &Config{Patterns: []ConfigPattern{{ID: "tok", Regex: `secret_[0-9a-f]{10}`}}}
	s, err := NewScanner(cfg, false)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	src := stubSource{frags: []Fragment{
		{CommitSHA: "abc", FilePath: "a.txt", Content: "secret_0123456789\n"},
		{CommitSHA: "abc", FilePath: "b.txt", Content: "nothing here\n"},
	}}
	// Restore the default level even if an assertion below aborts the test,
	// so a leaked debug level cannot contaminate later tests.
	t.Cleanup(func() { logger.SetLogLevel("info") })
	for _, level := range []string{"info", "debug"} {
		logger.SetLogLevel(level)
		findings, err := Scan(src, s)
		if err != nil {
			t.Fatalf("Scan(%s) error = %v", level, err)
		}
		if len(findings) != 1 {
			t.Fatalf("Scan(%s) findings = %d, want 1", level, len(findings))
		}
	}
}

func TestScanFragmentUsesFixedLineAndPropagatesMetadata(t *testing.T) {
	cfg := &Config{Patterns: []ConfigPattern{{ID: "tok", Regex: `secret_[0-9a-f]{10}`}}}
	s, err := NewScanner(cfg, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	findings := s.ScanFragment(Fragment{
		Content:   "x\nsecret_0123456789\n",
		Line:      7,
		BaseLine:  100,
		Source:    "cli-logs",
		SessionID: "sid",
	})
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].StartLine != 7 {
		t.Errorf("StartLine = %d, want 7 (Line takes precedence)", findings[0].StartLine)
	}
	if findings[0].Source != "cli-logs" || findings[0].SessionID != "sid" {
		t.Errorf("metadata not propagated: %+v", findings[0])
	}
}

func TestScanDeduplicatesSameKeyPerFileAndCommit(t *testing.T) {
	for _, showSecret := range []bool{false, true} {
		scanner, err := NewScanner(&Config{Patterns: []ConfigPattern{{ID: "tok", Regex: `secret_[0-9a-f]{10}`}}}, showSecret)
		if err != nil {
			t.Fatal(err)
		}
		source := stubSource{frags: []Fragment{
			{FilePath: "a.jsonl", Line: 2, Content: "secret_0123456789 secret_0123456789"},
			{FilePath: "a.jsonl", Line: 9, Content: "secret_0123456789"},
			{FilePath: "a.jsonl", Line: 10, Content: "secret_abcdef6789"},
			{FilePath: "b.jsonl", Line: 1, Content: "secret_0123456789"},
			{FilePath: "a.jsonl", CommitSHA: "commit-a", Content: "secret_0123456789"},
			{FilePath: "a.jsonl", CommitSHA: "commit-b", Content: "secret_0123456789"},
		}}
		findings, err := Scan(source, scanner)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 5 {
			t.Fatalf("show-secret=%v: got %d findings, want 5", showSecret, len(findings))
		}
		if findings[0].StartLine != 2 {
			t.Errorf("first occurrence line = %d, want 2", findings[0].StartLine)
		}
		if !showSecret && findings[0].Secret != findings[1].Secret {
			t.Error("test requires different keys with identical redacted output")
		}
	}
}

func TestStructuredCredentialLiteralsAllowExpressionCharacters(t *testing.T) {
	tests := []struct {
		name, path, content string
	}{
		{"json dollar", "fixture.json", `{"password":"p9Q!$literal"}`},
		{"json parameter", "fixture.json", `{"password":"p9Q!${literal}"}`},
		{"json percent", "fixture.json", `{"password":"p9Q!%literal%"}`},
		{"json template", "fixture.json", `{"password":"p9Q!{{literal}}"}`},
		{"yaml dollar", "fixture.yaml", "password: 'p9Q!$literal'\n"},
		{"yaml template", "fixture.yaml", "password: 'p9Q!{{literal}}'\n"},
		{"yaml erb", "fixture.yaml", "password: 'p9Q!<%literal%>'\n"},
	}
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, status := scanner.ScanContent(Fragment{FilePath: tt.path, Content: tt.content}, nil)
			if status != StructuredDecoded || len(findings) != 1 || findings[0].PatternID != GenericAPIKey {
				t.Fatalf("findings=%+v status=%q, want one generic finding", findings, status)
			}
			if findings[0].Secret != "[REDACTED]" {
				t.Fatalf("structured credential was not masked: %q", findings[0].Secret)
			}
		})
	}

	for _, value := range []string{"p9Q!$literal", "p9Q!${literal}", "p9Q!%literal%", "p9Q!{{literal}}", "p9Q!<%literal%>"} {
		if literalCredential(value) {
			t.Errorf("raw expression-like value %q was accepted as a credential", value)
		}
	}
	for _, tt := range []struct{ path, content string }{
		{"fixture.json", `{"script":"password=p9Q$literal"}`},
		{"fixture.yaml", "script: 'password=p9Q$literal'\n"},
	} {
		findings, _ := scanner.ScanContent(Fragment{FilePath: tt.path, Content: tt.content}, nil)
		if len(findings) != 0 {
			t.Errorf("%s shell expression inside a non-credential scalar produced findings: %+v", tt.path, findings)
		}
	}
	if ContainsKeyedCredential("password", "YOUR_PASSWORD") {
		t.Error("structured placeholder should remain excluded")
	}

	findings, status := scanner.ScanContent(Fragment{
		FilePath: "fixture.json",
		Content:  `{"password":"p9Q!$literal",}`,
	}, nil)
	if status != StructuredMalformed || len(findings) != 0 {
		t.Fatalf("malformed JSON should retain raw-expression filtering: findings=%+v status=%q", findings, status)
	}
}
