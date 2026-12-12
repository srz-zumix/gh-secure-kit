package localscan

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestScanContentNestedServiceAccount(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\n-----END PRIVATE KEY-----"
	const email = "scan-fixture@example.invalid"
	const keyID = "deadbeef01234567"
	account, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": email, "private_key": key, "private_key_id": keyID,
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, encoded, decodePath string }{
		{"terraform.tfstate", base64.StdEncoding.EncodeToString(account), "json>base64>json"},
		{"fixture", string(account), "json>json"},
	} {
		body, err := json.Marshal(tc.encoded)
		if err != nil {
			t.Fatal(err)
		}
		frag := Fragment{FilePath: tc.path, Content: "\ufeff{\n  \"private_key\": " + string(body) + "\n}"}
		got, status := s.ScanContent(frag, []LineRange{{2, 2}})
		if status != StructuredDecoded || len(got) != 1 || got[0].PatternID != gcpServiceAccount ||
			got[0].StartLine != 2 || got[0].StartColumn != 19 || got[0].DecodePath != tc.decodePath || got[0].FingerprintValue(true) == "" ||
			got[0].Metadata == nil || got[0].Metadata.ClientEmail != email || got[0].Metadata.PrivateKeyID != "deadbeef********" {
			t.Fatalf("unexpected %s scan: %s, %d findings", tc.path, status, len(got))
		}
		if offLine, _ := s.ScanContent(frag, []LineRange{{1, 1}}); len(offLine) != 0 {
			t.Fatal("nested account lost its outer line anchor")
		}
	}
	keyJSON, _ := json.Marshal(key)
	for _, content := range []string{
		`{"type":"service_account","client_email":"` + email + `","child":{"private_key":` + string(keyJSON) + `}}`,
		`{"type":"service_account","client_email":"` + email + `","private_key":` + string(keyJSON) + `,"type":"other"}`,
	} {
		if got, _ := s.ScanContent(Fragment{Content: content}, nil); len(got) != 1 || got[0].PatternID != "generic_private_key" {
			t.Fatal("detected an account with fields in different objects or replaced type")
		}
	}
}

func TestScanContentDecodeLimitsAndFallback(t *testing.T) {
	s, err := NewScanner(&Config{Patterns: []ConfigPattern{{ID: "deep", Regex: `g[z]{5}`}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	nested, _ := json.Marshal(string(`{"encrypted":{"value":"` + testGitHubToken + `"}}`))
	if got, _ := s.ScanContent(Fragment{Content: `{"data":` + string(nested) + `}`}, nil); len(got) != 0 {
		t.Fatal("nested encrypted children were scanned")
	}
	opaque := base64.StdEncoding.EncodeToString([]byte("\x00" + strings.Repeat("x", 80) + testGitHubToken))
	bad := strings.TrimSuffix(opaque, "=") + "!"
	if got, _ := s.ScanContent(Fragment{Content: `{"data":["` + opaque + `","` + bad + `"]}`}, nil); len(got) != 0 {
		t.Fatal("binary or malformed base64 was decoded")
	}
	quoted, _ := json.Marshal(`\u005c` + strings.Repeat("u005c", 8) + "u0067" + strings.Repeat("z", 512))
	doc := `{"text":` + string(quoted) + `,"plain":"` + testGitHubToken + `"}`
	if err := s.Configure(ScanOptions{DecodeDepth: 20}); err != nil {
		t.Fatal(err)
	}
	unbounded := contentScan{scanner: s, budget: 20 * len(doc)}
	if !unbounded.json(Fragment{}, doc, 0) || len(unbounded.results) != 2 {
		t.Fatal("fixture did not reach its final decode layer with more budget")
	}
	if got, _ := s.ScanContent(Fragment{Content: doc}, nil); len(got) != 1 || got[0].PatternID != "github_personal_access_token" {
		t.Fatal("recursive decoding exceeded the budget or consumed the plaintext scan")
	}
	if err := s.Configure(ScanOptions{DecodeDepth: 0}); err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 20) + " " + testGitHubToken))
	if got, _ := s.ScanContent(Fragment{Content: `{"text":"` + encoded + `"}`}, nil); len(got) != 0 {
		t.Fatal("depth zero decoded a base64 wrapper")
	}
	raw := `{"line":"` + testGitHubToken + `"`
	got, status := s.ScanContent(Fragment{FilePath: "terraform.tfstate.backup", Content: raw}, nil)
	if status != StructuredMalformed || len(got) != 1 || got[0].DecodePath != "" {
		t.Fatal("malformed JSON did not fall back to raw scanning")
	}
	got, status = s.ScanContent(Fragment{FilePath: "log.ndjson", Content: raw + "\n" + raw + "}"}, nil)
	if status != StructuredMalformed || len(got) != 2 || got[1].StartLine != 2 || got[1].DecodePath != "json" {
		t.Fatal("malformed record changed decoding for other NDJSON lines")
	}
}

const testGitHubToken = "ghp_0123456789abcdefghijABCDEFGHIJ012345"

func collectJSONFragments(t *testing.T, content string, jsonl bool) []Fragment {
	t.Helper()
	var got []Fragment
	base := Fragment{FilePath: "log", Source: "src", SessionID: "sid"}
	err := streamJSONFragments(content, jsonl, base, func(f Fragment) error {
		got = append(got, f)
		return nil
	})
	if err != nil {
		t.Fatalf("streamJSONFragments() error = %v", err)
	}
	return got
}

func TestStreamJSONFragmentsDecodesEscapedPrivateKey(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\n-----END RSA PRIVATE KEY-----"
	doc, err := json.Marshal(map[string]string{"text": key})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewScanner(nil, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}

	var findings []Finding
	for _, f := range collectJSONFragments(t, string(doc), true) {
		findings = append(findings, s.ScanFragment(f)...)
	}
	if len(findings) != 1 || findings[0].PatternID != "rsa_private_key" {
		t.Fatalf("findings = %+v, want one rsa_private_key", findings)
	}
}

func TestStreamJSONFragmentsReportsJSONLLine(t *testing.T) {
	content := `{"a":"nothing"}` + "\n\n" + `{"b":{"c":"` + testGitHubToken + `"}}` + "\n"
	s, err := NewScanner(nil, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}
	var findings []Finding
	for _, f := range collectJSONFragments(t, content, true) {
		findings = append(findings, s.ScanFragment(f)...)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].StartLine != 3 {
		t.Errorf("StartLine = %d, want 3", findings[0].StartLine)
	}
	if findings[0].Source != "src" || findings[0].SessionID != "sid" {
		t.Errorf("source/session not propagated: %+v", findings[0])
	}
}

func TestStreamJSONFragmentsReportsJSONLineFromOffset(t *testing.T) {
	content := "{\n  \"a\": \"x\",\n  \"b\": \"" + testGitHubToken + "\"\n}\n"
	frags := collectJSONFragments(t, content, false)
	var line int
	for _, f := range frags {
		if strings.Contains(f.Content, testGitHubToken) {
			line = f.Line
		}
	}
	if line != 3 {
		t.Errorf("Line = %d, want 3", line)
	}
}

func TestStreamJSONFragmentsFallsBackToRawText(t *testing.T) {
	t.Run("jsonl invalid line", func(t *testing.T) {
		content := "{\"a\":\"ok\"}\nnot json " + testGitHubToken + "\n"
		frags := collectJSONFragments(t, content, true)
		var raw *Fragment
		for i := range frags {
			if strings.Contains(frags[i].Content, "not json") {
				raw = &frags[i]
			}
		}
		if raw == nil || raw.Line != 2 {
			t.Fatalf("raw line fragment = %+v, want Line 2", raw)
		}
	})
	t.Run("json invalid document", func(t *testing.T) {
		content := "{broken " + testGitHubToken
		frags := collectJSONFragments(t, content, false)
		if len(frags) != 1 || frags[0].Content != content || frags[0].Line != 0 {
			t.Fatalf("fragments = %+v, want the raw content once", frags)
		}
	})
}

func TestStreamJSONFragmentsSkipsEncryptedContent(t *testing.T) {
	token := "AIza" + strings.Repeat("B", 35)
	for _, jsonl := range []bool{false, true} {
		for _, plaintext := range []bool{false, true} {
			doc := map[string]any{
				"encryptedContent": "prefix" + token + "suffix",
				"reasoningBlocks": map[string]any{"blocks": []any{
					map[string]string{"encrypted_content": "prefix" + token + "suffix"},
				}},
				"text": "No credentials here",
			}
			if plaintext {
				doc["text"] = token
			}
			content, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			scanner, err := NewScanner(nil, false)
			if err != nil {
				t.Fatal(err)
			}
			var findings []Finding
			for _, fragment := range collectJSONFragments(t, string(content), jsonl) {
				findings = append(findings, scanner.ScanFragment(fragment)...)
			}
			want := 0
			if plaintext {
				want = 1
			}
			if len(findings) != want {
				t.Fatalf("jsonl=%v, plaintext=%v: got %d findings, want %d", jsonl, plaintext, len(findings), want)
			}
		}
	}
}

func TestStreamJSONFragmentsSkipsVSCodeEncryptedThinking(t *testing.T) {
	token := "AIza" + strings.Repeat("C", 35)
	for _, jsonl := range []bool{false, true} {
		for _, plaintext := range []bool{false, true} {
			thinking := map[string]string{
				"encrypted": "prefix" + token + "suffix",
				"text":      "No credentials here",
			}
			if plaintext {
				thinking["text"] = token
			}
			doc := map[string]any{
				"kind": 1,
				"v": map[string]any{
					"metadata": map[string]any{
						"toolCallRounds": []any{map[string]any{"thinking": thinking}},
					},
				},
			}
			content, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			scanner, err := NewScanner(nil, false)
			if err != nil {
				t.Fatal(err)
			}
			var findings []Finding
			for _, fragment := range collectJSONFragments(t, string(content), jsonl) {
				findings = append(findings, scanner.ScanFragment(fragment)...)
			}
			want := 0
			if plaintext {
				want = 1
			}
			if len(findings) != want {
				t.Fatalf("jsonl=%v, plaintext=%v: got %d findings, want %d", jsonl, plaintext, len(findings), want)
			}
		}
	}
}

func TestStreamJSONFragmentsKeepsKeyContext(t *testing.T) {
	secret := "0123456789abcdefghijABCDEFGHIJ0123456789"
	content := "{\"AWS_SECRET_ACCESS_KEY\":\"" + secret + "\"}"
	for _, jsonl := range []bool{false, true} {
		s, err := NewScanner(nil, true)
		if err != nil {
			t.Fatalf("NewScanner() error = %v", err)
		}
		var findings []Finding
		for _, f := range collectJSONFragments(t, content, jsonl) {
			findings = append(findings, s.ScanFragment(f)...)
		}
		if len(findings) != 1 || findings[0].PatternID != "aws_secret_access_key" {
			t.Fatalf("jsonl=%v: findings = %+v, want one aws_secret_access_key", jsonl, findings)
		}
		if findings[0].StartLine != 1 {
			t.Errorf("jsonl=%v: StartLine = %d, want 1", jsonl, findings[0].StartLine)
		}
	}
}

func TestStreamJSONFragmentsKeepsNumericValues(t *testing.T) {
	content := `{"access_code":123456789012345678901234567890}`
	for _, jsonl := range []bool{false, true} {
		got := collectJSONFragments(t, content, jsonl)
		want := `"access_code": 123456789012345678901234567890`
		if len(got) != 1 || got[0].Content != want {
			t.Fatalf("jsonl=%v: fragments = %+v, want one %q", jsonl, got, want)
		}
	}
}
