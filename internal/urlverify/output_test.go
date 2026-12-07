package urlverify

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderResultsDoesNotExposeRecognizedSecrets(t *testing.T) {
	token := testGitHubToken()
	result := Result{
		InputIndex:         1,
		LocationIndex:      2,
		InputURL:           NewSanitizer().SanitizeString("https://example.test/" + token),
		InputFields:        NewSanitizer().SanitizeMap(map[string]interface{}{"metadata": token}),
		DetectionStatus:    StatusMatched,
		VerificationStatus: "not_requested",
		AlertValidity:      "active",
		Fingerprint:        "0123456789abcdef",
		Detail:             "safe",
	}
	for _, format := range []string{"table", "json", "jsonl"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := RenderResults(&output, format, []Result{result}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output.String(), token) {
				t.Fatalf("%s output contains a recognized secret", format)
			}
			if !strings.Contains(output.String(), "active") {
				t.Fatalf("%s output does not include alert validity", format)
			}
			if format == "table" {
				lines := strings.Split(strings.TrimSpace(output.String()), "\n")
				fields := strings.Fields(lines[1])
				if len(fields) < 2 || fields[0] != "1" || fields[1] != "2" {
					t.Fatalf("table row does not include input/location indexes: %q", lines[1])
				}
			} else if !strings.Contains(output.String(), `"location_index":2`) {
				t.Fatalf("%s output does not include the alert location index", format)
			}
		})
	}
}
