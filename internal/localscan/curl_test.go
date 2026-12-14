package localscan

import (
	"strings"
	"testing"
)

func TestCurlLiteralArguments(t *testing.T) {
	const password = "q7Xm3N9:Kp"
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"short", "curl -u alice:" + password, true},
		{"long_single_quote", "curl --user 'alice:" + password + "'", true},
		{"equals_double_quote", `curl --user="bob:` + password + `"`, true},
		{"single_letter_password", "curl -u alice:x", true},
		{"single_digit_password", "curl --user 'alice:7'", true},
		{"short_equals", `curl --user="bob:ab"`, true},
		{"markdown_inline", "`curl --user=bob:" + password + "`", true},
		{"options_with_values", "curl -X GET --url https://example.invalid -u alice:" + password, true},
		{"continued", "curl \\\n  -u alice:" + password, true},
		{"redirect_quoted_target", `curl >"out file.txt" --user alice:` + password + ` https://example.invalid`, true},
		{"redirect_single_quoted_target", `curl 2>'err log.txt' -u alice:` + password, true},
		{"redirect_escaped_target", `curl > out\ file.txt -u alice:` + password, true},
		{"other_command", "tool -u alice:" + password, false},
		{"prose", "Use the -u option with alice:" + password, false},
		{"echo", "echo 'curl -u alice:" + password + "'", false},
		{"not_an_argument", "curl --header -u alice:" + password, false},
		{"options_terminated", "curl -- -u alice:" + password, false},
		{"variable", `curl -u "alice:$PASS"`, false},
		{"command_substitution", "curl --user 'alice:$(example)'", false},
		{"substitution_with_separator", "curl -u alice:$(example; curl -u bob:" + password + ")", false},
		{"substitution_with_quoted_paren", "curl -u alice:$(printf ')'; curl -u bob:" + password + ")", false},
		{"backtick_substitution", "curl -u alice:`example; curl -u bob:" + password + "`", false},
		{"template", `curl --user="alice:{{ value }}"`, false},
		{"placeholder", "curl -u alice:YOUR_PASSWORD", false},
		{"placeholder_short_name", "curl -u alice:YOUR_PASS", false},
		{"empty", "curl -u alice:", false},
		{"username_only", "curl --user alice", false},
		{"empty_user", "curl --user :" + password, false},
		{"unclosed_quote", `curl -u "alice:` + password, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, got := range [][]Finding{
				scanner.ScanFragment(Fragment{Content: tc.text}),
				scanner.scanFragmentBytes(Fragment{}, []byte(tc.text)),
			} {
				if !tc.want && len(got) != 0 || tc.want && (len(got) != 1 || got[0].PatternID != CurlBasicAuth ||
					got[0].Match != "[REDACTED]" || got[0].Secret != "[REDACTED]") {
					t.Fatalf("unexpected findings: %d", len(got))
				}
			}
		})
	}
}

func TestCurlPasswordCannotTriggerProviderVerification(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	scanner.Verify = true
	scanner.Patterns = []Pattern{*scanner.builtinPattern("github_personal_access_token")}
	content := "curl \\\n  -u alice:" + testGitHubToken
	got, _ := scanner.ScanContent(Fragment{Content: content}, []LineRange{{2, 2}})
	if len(got) != 1 || got[0].rawSecret != "" || got[0].verificationPattern != "" {
		t.Fatal("a provider-shaped curl password must not be sent for verification")
	}
	if !strings.Contains(scanner.redactAuxiliary(content), "*") {
		t.Fatal("curl credentials must be masked even when the rule is disabled")
	}
}
