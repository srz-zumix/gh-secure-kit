package urlverify

import (
	"bytes"
	"strings"
	"testing"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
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

func TestRenderVerificationIdentity(t *testing.T) {
	row := Result{InputIndex: 1, VerificationStatus: localscan.ValidityActive, Verification: []localscan.TokenVerification{{
		Endpoint: "https://github.example.com/api/v3/user", Validity: localscan.ValidityActive,
		GitHubUser: &localscan.GitHubUser{Login: "example-user", ID: 123, Type: "User"},
	}}}
	for _, format := range []string{"table", "json", "jsonl"} {
		var output bytes.Buffer
		if err := RenderResults(&output, format, []Result{row}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"https://github.example.com/api/v3/user", "example-user", "123", "User"} {
			if !strings.Contains(output.String(), want) {
				t.Fatalf("%s output omits %q", format, want)
			}
		}
		if format != "table" && !strings.Contains(output.String(), `"github_user":{"login":"example-user","id":123,"type":"User"}`) {
			t.Fatalf("%s output has an unexpected identity shape", format)
		}
		output.Reset()
		if err := RenderResults(&output, format, []Result{{InputIndex: 1, VerificationStatus: "not_requested"}}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(output.String(), `"verification":`) || strings.Contains(output.String(), "AUTHENTICATION") {
			t.Fatalf("%s unverified output gained authentication metadata", format)
		}
	}
}

func TestRenderResultsWithFingerprintModes(t *testing.T) {
	result := Result{
		InputIndex:           1,
		DetectionStatus:      StatusMatched,
		VerificationStatus:   "not_requested",
		Fingerprint:          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		FingerprintAlgorithm: "hmac-sha256-v1",
		FingerprintKeyID:     "ba0a1974d6bdc60a",
	}

	var hmacOutput bytes.Buffer
	if err := RenderResultsWithFingerprint(&hmacOutput, "table", []Result{result}, FingerprintHMACSHA256, "ba0a1974d6bdc60a"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hmacOutput.String(), "0123456789ab") ||
		strings.Contains(hmacOutput.String(), result.Fingerprint) ||
		strings.Count(hmacOutput.String(), "ba0a1974d6bdc60a") != 1 {
		t.Fatalf("HMAC table output is incorrect: %q", hmacOutput.String())
	}
	var shaOutput bytes.Buffer
	if err := RenderResultsWithFingerprint(&shaOutput, "table", []Result{result}, FingerprintSHA256, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(shaOutput.String(), "0123456789ab") || strings.Contains(shaOutput.String(), result.Fingerprint) {
		t.Fatalf("SHA-256 table output is not abbreviated: %q", shaOutput.String())
	}

	var noneOutput bytes.Buffer
	if err := RenderResultsWithFingerprint(&noneOutput, "table", []Result{{
		InputIndex: 1, DetectionStatus: StatusMatched, FingerprintAlgorithm: FingerprintNone,
	}}, FingerprintNone, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noneOutput.String(), "FINGERPRINT") {
		t.Fatalf("none-mode table retained a fingerprint column: %q", noneOutput.String())
	}

	var emptyHMACOutput bytes.Buffer
	if err := RenderResultsWithFingerprint(&emptyHMACOutput, "table", nil, FingerprintHMACSHA256, "ba0a1974d6bdc60a"); err != nil {
		t.Fatal(err)
	}
	if strings.Count(emptyHMACOutput.String(), "ba0a1974d6bdc60a") != 1 {
		t.Fatalf("empty HMAC table omitted or duplicated key ID: %q", emptyHMACOutput.String())
	}
}

func TestRenderTableShowsResourceDiagnostics(t *testing.T) {
	var output bytes.Buffer
	row := Result{
		InputIndex: 1, RepositoryStatus: "not_found_or_no_access", RepositoryHTTPStatus: 404,
		ResourceStatus: "fetch_error", ResourceStage: "contents", HTTPStatus: 422,
	}
	if err := RenderResults(&output, "table", []Result{row}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"REPOSITORY HTTP", "HTTP STATUS", "not_found_or_no_access", "404", "contents", "422"} {
		if !strings.Contains(output.String(), value) {
			t.Errorf("table output omits %q", value)
		}
	}
}

func TestRenderContentFormat(t *testing.T) {
	rows := []Result{
		{InputIndex: 1, DetectionStatus: StatusNoMatch},
		{InputIndex: 2, ContentFormat: "pkcs12", ResourceStatus: "content_classified", DetectionStatus: StatusNotScanned},
	}
	for _, format := range []string{"json", "jsonl", "table"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			if err := RenderResults(&output, format, rows); err != nil {
				t.Fatal(err)
			}
			text := output.String()
			switch format {
			case "table":
				if !strings.Contains(text, "CONTENT FORMAT") || strings.Count(text, "pkcs12") != 1 {
					t.Fatalf("table did not include the file format column: %q", text)
				}
				output.Reset()
				if err := RenderResults(&output, format, rows[:1]); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(output.String(), "CONTENT FORMAT") {
					t.Fatal("text-only output added an empty file format column")
				}
			default:
				if strings.Count(text, `"content_format"`) != 1 || !strings.Contains(text, `"content_format":"pkcs12"`) {
					t.Fatalf("unexpected format field in %s output: %q", format, text)
				}
			}
		})
	}
}
