package localscan

import (
	"regexp"
	"strings"
	"testing"
)

func TestInlineCodeAssignmentReviewCases(t *testing.T) {
	cases := []struct {
		content string
		want    []string
	}{
		{"Password: `token=abc`\n", []string{"token=abc"}},
		{"echo \"password: `uuidgen`\"\n", nil},
		{"Password: `ab\"cd`, token: `efgh`\n", []string{"ab\"cd", "efgh"}},
		{"admin_password: `z5M2b7K4q9S3x6T8`\n", []string{"z5M2b7K4q9S3x6T8"}}, // gitleaks:allow (synthetic test fixture)
	}
	for _, c := range cases {
		var got []string
		for _, v := range contextualValues(c.content) {
			got = append(got, c.content[v.start:v.end])
		}
		if len(got) != len(c.want) {
			t.Fatalf("%q: got %q, want %q", c.content, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%q: got %q, want %q", c.content, got, c.want)
			}
		}
	}
}

func TestInlineCodeGenericFindingReviewCases(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{
		"service_secret: `printf;token=Ab2`",
		"repo_token: `user=H6p4Qr9,password=abcd`",
	} {
		got := scanner.ScanFragment(Fragment{Content: content})
		if len(got) != 1 || got[0].Match != "[REDACTED]" || got[0].Secret != "[REDACTED]" {
			t.Fatalf("%q: inline-code finding must be fully redacted", content)
		}
	}
	if got := scanner.ScanFragment(Fragment{Content: "admin_password: `$SERVICE_PASSWORD_V2`"}); len(got) != 0 {
		t.Fatalf("environment reference reported: %d findings", len(got))
	}
	for _, path := range []string{"note.json", "note.yaml"} {
		content := `{"note":"Password: ` + "`fixture-pass`" + `"}`
		if path == "note.yaml" {
			content = "note: \"Password: `fixture-pass`\"\n"
		}
		got, _, _ := scanner.ScanContentWithDetail(Fragment{FilePath: path, Content: content}, nil)
		if len(got) != 1 {
			t.Fatalf("%s: got %d findings, want 1", path, len(got))
		}
	}
	allow, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	allow.Allowlist.Regexes = append(allow.Allowlist.Regexes, regexp.MustCompile(`^token=`))
	if got := allow.ScanFragment(Fragment{Content: "repo_token: `token=z5M2b7K4q9S3x6T8`"}); len(got) != 1 { // gitleaks:allow (synthetic test fixture)
		t.Fatalf("allowlisted outer value hid the nested token: %d findings", len(got))
	}
}

func TestInlineCodeMetadataMasksWholeFieldBeforeNestedRedaction(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		"repo_token: `service_token=" + testGitHubToken + ";backup=fixture-pass`",
		// Split the synthetic Slack token so push protection does not flag the source literal.
		"repo_token: `service_token=" + "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx;backup=fixture-pass`",
	} {
		if got := scanner.redactMetadata(v); got != strings.Repeat("*", len(v)) {
			t.Fatalf("inline-code metadata must be fully masked: %q", got)
		}
	}
}
