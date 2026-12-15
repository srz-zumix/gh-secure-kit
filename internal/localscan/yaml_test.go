package localscan

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func TestScanUnityMultilineJSON(t *testing.T) {
	const body = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	yaml := `%YAML 1.1
%TAG !u! tag:unity3d.com,2011:
# Directive comment

--- !u!1 &1
Object:
  name: fixture
--- !u!114 &2 stripped
Object:
  config: "{\"type\":\"service_account\",
    \"client_email\":\"fixture@example.invalid\",
    \"private_key\":\"-----BEGIN PRIVATE KEY-----\\n` + body + `\\n-----END PRIVATE KEY-----\\n\"}"
`
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	file := Fragment{FilePath: "fixture.asset", Content: yaml}
	got, status, detail := scanner.ScanContentWithDetail(file, []LineRange{{10, 10}})
	if status != StructuredDecoded || detail != "" || len(got) != 1 || got[0].PatternID != gcpServiceAccount ||
		got[0].DecodePath != "yaml>json" || got[0].StartLine != 10 || strings.Contains(got[0].Secret, body) {
		t.Fatalf("Unity scalar did not decode at its source line (findings=%d, status=%s, detail=%s)", len(got), status, detail)
	}
	if got, _ := scanner.ScanContent(file, []LineRange{{12, 12}}); len(got) != 1 || got[0].PatternID != gcpServiceAccount || got[0].StartLine != 10 {
		t.Fatal("expected the overlapping scalar at its original start line")
	}
	if err := scanner.Configure(ScanOptions{DecodeDepth: 0}); err != nil {
		t.Fatal(err)
	}
	got, _ = scanner.ScanContent(file, nil)
	for _, f := range got {
		if f.PatternID == gcpServiceAccount || f.DecodePath != "yaml" {
			t.Fatal("nested JSON was decoded past the depth limit")
		}
	}
}

func TestScanYAMLAliasAndTrailingContent(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	file := Fragment{FilePath: "fixture.yml", Content: "fixture: &value " + value +
		"\nsession_key: *value\nloop: &loop [*loop]\n"}
	got, status := scanner.ScanContent(file, nil)
	if status != StructuredDecoded || len(got) != 1 || got[0].StartLine != 2 || got[0].DecodePath != "yaml>alias" ||
		got[0].FingerprintValue(true) != value {
		t.Fatal("expected alias in credential context at the reference line")
	}
	file.Content = "fixture: &data\n  session_key: " + base64.StdEncoding.EncodeToString([]byte(value)) +
		"\nkind: Secret\ndata: *data\n"
	got, status = scanner.ScanContent(file, []LineRange{{4, 4}})
	if status != StructuredDecoded || len(got) != 1 || got[0].StartLine != 4 ||
		got[0].DecodePath != "yaml>alias>base64" || got[0].FingerprintValue(true) != value {
		t.Fatal("expected aliased Kubernetes mapping to decode at the reference line")
	}
	file.Content = "fixture: no\n...\nsession_key: " + value + "\n"
	got, status = scanner.ScanContent(file, nil)
	if status != StructuredMalformed || len(got) != 1 || got[0].StartLine != 3 || got[0].FingerprintValue(true) != value {
		t.Fatal("expected raw fallback to retain the bounded value")
	}
}

func TestScanYAMLOverlappingScalarStyles(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, header string
	}{
		{"plain", "credential: text"},
		{"literal", "credential: |"},
		{"folded", "credential: >-"},
		{"explicit-indent", "credential: |2-"},
		{"tagged-anchor", "credential: !!str &value >-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := tc.header + "\r\n    intro\r\n  " + testGitHubToken +
				"\r\n# outside scalar\r\nsibling: " + testGitHubToken + "\r\n"
			if tc.name == "literal" || tc.name == "folded" || tc.name == "tagged-anchor" {
				content = strings.Replace(content, "    intro", "  intro", 1)
			}
			file := Fragment{FilePath: "fixture.yml", Content: content}
			got, status := scanner.ScanContent(file, []LineRange{{3, 3}})
			wantLine := 3
			if tc.name == "plain" {
				wantLine = 1
			}
			if status != StructuredDecoded || len(got) != 1 || got[0].PatternID != "github_personal_access_token" ||
				got[0].StartLine != wantLine || got[0].DecodePath != "yaml" {
				t.Fatal("expected only the selected multiline scalar")
			}
			if got, _ := scanner.ScanContent(file, []LineRange{{4, 4}}); len(got) != 0 {
				t.Fatal("selected a trailing comment outside the scalar")
			}
		})
	}
}

func TestScanYAMLQuotedScalarEndingOnFlowSiblingLine(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	file := Fragment{FilePath: "fixture.yml", Content: `label: [ "見出し ` + testGitHubToken +
		"\n  continued\", ordinary]\n# outside scalar\n"}
	matches, status := scanner.ScanContent(file, []LineRange{{2, 2}})
	if status != StructuredDecoded || len(matches) != 1 || matches[0].StartLine != 1 {
		t.Fatal("quoted scalar should overlap its closing line even when another node starts there")
	}
	file.Content = "credential: |+\n  " + testGitHubToken + "\n    \n# outside scalar\n"
	matches, status = scanner.ScanContent(file, []LineRange{{3, 3}})
	if status != StructuredDecoded || len(matches) != 0 {
		t.Fatal("selecting only retained whitespace must not return a block finding")
	}
}

func TestScanYAMLBlockKeepsDistinctPositions(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	file := Fragment{FilePath: "fixture.yaml", BaseLine: 20, Content: "kind: ConfigMap\ndata:\n  app.json: |\n    {\n      \"first\": \"" + testGitHubToken +
		"\",\n      \"second\": \"" + testGitHubToken + "\"\n    }\n"}
	got, err := Scan(stubSource{frags: []Fragment{file}}, scanner)
	if err != nil || len(got) != 2 || got[0].StartLine != 24 || got[1].StartLine != 25 || got[0].DecodePath != "yaml>json" {
		t.Fatal("expected distinct positions for both nested JSON occurrences")
	}
	got, status := scanner.ScanContent(file, []LineRange{{25, 25}})
	if status != StructuredDecoded || len(got) != 1 || got[0].StartLine != 25 {
		t.Fatal("nested JSON must retain the source-line selection")
	}
	file.Content = `config: >-
  {"message": "intro
  \u0067` + testGitHubToken[1:] + ` ` + testGitHubToken + `"}
`
	got, err = Scan(stubSource{frags: []Fragment{file}}, scanner)
	if err != nil || len(got) != 2 || got[0].StartLine != 22 || got[1].StartLine != 22 ||
		got[0].StartColumn != 3 || got[1].StartColumn <= got[0].StartColumn {
		t.Fatal("folded JSON strings must preserve line and column across escapes")
	}
	got, status = scanner.ScanContent(file, []LineRange{{22, 22}})
	if status != StructuredDecoded || len(got) != 2 || got[0].StartLine != 22 || got[1].StartLine != 22 {
		t.Fatal("selecting a folded JSON continuation must find both occurrences")
	}
}

func TestScanKubernetesDataAndMalformedDocument(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	file := Fragment{FilePath: "fixture.yaml", Content: "---\ninvalid: [\ntoken: " + value +
		"\n---\nkind: Secret\ndata:\n  session_key: " + encoded +
		"\n  other_key: " + value + "!\nstringData:\n  session_key: " + value +
		"\n  tls.key: |\n    -----BEGIN PRIVATE KEY-----\n    " + strings.Repeat("A", 48) +
		"\n    -----END PRIVATE KEY-----\n"}
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	got, status, detail := scanner.ScanContentWithDetail(file, nil)
	if status != StructuredMalformed || !strings.Contains(detail, "Kubernetes Secret data") ||
		strings.Contains(detail, value) || len(got) != 4 {
		t.Fatalf("expected fallback and sibling findings (status=%s, count=%d)", status, len(got))
	}
	if got[0].StartLine != 3 || got[0].FingerprintValue(true) != value ||
		got[1].StartLine != 7 || got[1].DecodePath != "yaml>base64" ||
		got[2].StartLine != 10 || got[2].DecodePath != "yaml" ||
		got[1].FingerprintValue(true) != value || got[2].FingerprintValue(true) != value ||
		got[3].StartLine != 12 || got[3].FingerprintValue(true) == "" {
		t.Fatal("incorrect YAML finding provenance or fingerprint input")
	}
}

func unityProjectSettings(fields string) string {
	return "%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n--- !u!129 &1\nPlayerSettings:\n  m_ObjectHideFlags: 0\n" + fields
}

func TestScanUnityPackagePasswordSkipsOnlyGenericField(t *testing.T) {
	const value = "Q7m2X9k4L8p3V6t1Zr5W"
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	genericLines := func(path, content string, lines []LineRange) []int {
		t.Helper()
		got, status := scanner.ScanContent(Fragment{FilePath: path, Content: content}, lines)
		if status != StructuredDecoded {
			t.Fatalf("unexpected structured status %q", status)
		}
		var result []int
		for _, f := range got {
			if f.PatternID == GenericAPIKey {
				result = append(result, f.StartLine)
			}
		}
		return result
	}
	content := unityProjectSettings("  psp2PackagePassword: " + value + "\n  password: " + value + "\n")
	for _, path := range []string{"ProjectSettings/ProjectSettings.asset", "game/client/ProjectSettings/ProjectSettings.asset"} {
		if got := genericLines(path, content, []LineRange{{6, 6}}); len(got) != 0 {
			t.Fatalf("%s: package password reported for its line: %v", path, got)
		}
		if got := genericLines(path, content, nil); len(got) != 1 || got[0] != 7 {
			t.Fatalf("%s: expected only the password field in the whole file, got %v", path, got)
		}
	}

	field := "  psp2PackagePassword: " + value + "\n"
	notExempt := []struct{ name, path, content string }{
		{"other file", "ProjectSettings/EditorSettings.asset", unityProjectSettings(field)},
		{"path prefix", "MyProjectSettings/ProjectSettings.asset", unityProjectSettings(field)},
		{"similar key", "ProjectSettings/ProjectSettings.asset", unityProjectSettings("  psp2PackagePasswordBackup: " + value + "\n")},
		{"other parent", "ProjectSettings/ProjectSettings.asset", "--- !u!129 &1\nOtherSettings:\n" + field},
		{"nested", "ProjectSettings/ProjectSettings.asset", unityProjectSettings("  nested:\n  " + field)},
		{"alias", "ProjectSettings/ProjectSettings.asset", unityProjectSettings("  psp2PackagePassword: &v " + value + "\n  storePassword: *v\n")},
	}
	for _, tc := range notExempt {
		if got := genericLines(tc.path, tc.content, nil); len(got) != 1 {
			t.Fatalf("%s: expected generic detection to be retained, got %v", tc.name, got)
		}
	}

	token := "ghp_" + strings.Repeat("a1B2c3", 6)
	got, _ := scanner.ScanContent(Fragment{FilePath: "ProjectSettings/ProjectSettings.asset",
		Content: unityProjectSettings("  psp2PackagePassword: " + token + "\n")}, nil)
	if len(got) != 1 || got[0].PatternID == GenericAPIKey {
		t.Fatal("expected the dedicated token finding to remain")
	}

	got, status := scanner.ScanContent(Fragment{FilePath: "ProjectSettings/ProjectSettings.asset",
		Content: unityProjectSettings(field + "  broken: [\n")}, nil)
	if status != StructuredMalformed || !slices.ContainsFunc(got, func(f Finding) bool { return f.PatternID == GenericAPIKey }) {
		t.Fatal("expected malformed YAML to retain generic detection")
	}
}
