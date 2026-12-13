package localscan

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestURLQueryCredentials(t *testing.T) {
	const root = "https://example.invalid"
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	scanner.Verify = true
	for _, tc := range []struct{ name, text, want string }{
		{"first", root + "/hook?token=x", "x"},
		{"before_ampersand", root + "/hook?token=x&mode=y", "x"},
		{"after_ampersand", root + "/hook?mode=y&access_token=7", "7"},
		{"quoted_fragment", `"` + root + `/hook?token=x#part"`, "x"},
		{"markdown_link", "[hook](" + root + "/hook?token=x)", "x"},
		{"raw_encoding_and_equals", root + "/hook?token=x%26y%23z=", "x%26y%23z="},
		{"provider_shaped", root + "/hook?token=" + testGitHubToken, testGitHubToken},
		{"empty", root + "/hook?token=", ""},
		{"named_token", root + "/webhook?repo_token=z5M2b7K4q9S3x6T8", "z5M2b7K4q9S3x6T8"},                      // gitleaks:allow (synthetic test fixture)
		{"named_secret_after_ampersand", root + "/hook?mode=y&app-secret=z5M2b7K4q9S3x6T8", "z5M2b7K4q9S3x6T8"}, // gitleaks:allow (synthetic test fixture)
		{"named_token_short", root + "/webhook?repo_token=xxx", ""},
		{"named_token_placeholder", root + "/webhook?repo_token=YOUR_REPO_TOKEN_1234", ""},
		{"named_token_low_entropy", root + "/webhook?page_token=aaaaaaaaaaaaaaaa1", ""},
		{"unrelated", root + "/hook?mode=x&token_hint=z5M2b7K4q9S3x6T8", ""}, // gitleaks:allow (synthetic test fixture)
		{"path", root + "/api_key=z5M2b7K4q9S3x6T8", ""},                     // gitleaks:allow (synthetic test fixture)
		{"host", "https://api_key=z5M2b7K4q9S3x6T8.invalid/", ""},
		{"fragment", root + "/hook#part?token=x", ""},
		{"not_a_url", "text?token=x&mode=y", ""},
		{"variable", root + "/hook?token=$VALUE", ""},
		{"substitution", root + "/hook?token=$(example)", ""},
		{"template", root + "/hook?token={{ value }}", ""},
		{"placeholder", root + "/hook?token=YOUR_TOKEN", ""},
		{"encoded_placeholder", root + "/hook?token=%24%7BVALUE%7D", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, got := range [][]Finding{
				scanner.ScanFragment(Fragment{Content: tc.text}),
				scanner.scanFragmentBytes(Fragment{}, []byte(tc.text)),
			} {
				if tc.want == "" {
					if len(got) != 0 {
						t.Fatalf("unexpected findings: %d", len(got))
					}
				} else if len(got) != 1 || got[0].PatternID != GenericAPIKey || got[0].FingerprintValue(true) != tc.want ||
					got[0].rawSecret != "" || got[0].verificationPattern != "" {
					t.Fatal("expected one generic query finding with the original value and no verification material")
				}
			}
		})
	}
	adjacent := "|[first](" + root + "/hook?token=x)|[second](" + root + "/hook?token=" + testGitHubToken + ")|"
	for _, got := range [][]Finding{
		scanner.ScanFragment(Fragment{Content: adjacent}),
		scanner.scanFragmentBytes(Fragment{}, []byte(adjacent)),
	} {
		if len(got) != 2 || got[1].PatternID != GenericAPIKey || got[1].FingerprintValue(true) != testGitHubToken ||
			got[1].rawSecret != "" {
			t.Fatal("expected adjacent links to be scanned independently without provider verification")
		}
	}
	scanner.Patterns = []Pattern{*scanner.builtinPattern("github_personal_access_token")}
	content := adjacent + "\n" + testGitHubToken
	got := scanner.ScanFragment(Fragment{Content: content})
	if len(got) != 1 || got[0].StartLine != 2 || got[0].rawSecret == "" {
		t.Fatal("query credentials must not become provider findings when generic detection is disabled")
	}
	if safe := scanner.redactAuxiliary(content); strings.Contains(safe, testGitHubToken) {
		t.Fatal("metadata exposed a credential")
	}
}

func TestURLQueryCredentialIsNotDecodedAsNestedContent(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	scanner.Verify = true
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"token":"` + testGitHubToken + `"}`))
	findings, _ := scanner.ScanContent(Fragment{Content: "https://example.invalid/hook?token=" + encoded}, nil)
	if len(findings) != 1 || findings[0].PatternID != GenericAPIKey || findings[0].FingerprintValue(true) != encoded ||
		findings[0].rawSecret != "" {
		t.Fatal("expected only the original query value, without nested verification material")
	}
}
