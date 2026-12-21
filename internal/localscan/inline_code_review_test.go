package localscan

import "testing"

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
