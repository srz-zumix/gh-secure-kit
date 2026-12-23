package urlverify

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

type fakeGitHubAPI struct {
	mu              sync.Mutex
	content         []byte
	refs            map[string]string
	files           []string
	alert           AlertMetadata
	locations       []AlertLocation
	alertErr        error
	locationsErr    error
	alertHTTPStatus int
	locationStatus  int
	repositoryCalls int
	repositoryErr   error
	repositoryCode  int
	archived        bool
}

func (f *fakeGitHubAPI) GetRepository(context.Context, string, string) (bool, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.repositoryCalls++
	return f.archived, f.repositoryCode, f.repositoryErr
}

func (f *fakeGitHubAPI) ResolveCommit(_ context.Context, _, _, ref string) (string, bool, int, error) {
	sha, ok := f.refs[ref]
	if !ok {
		return "", false, 404, nil
	}
	return sha, true, 200, nil
}

func (f *fakeGitHubAPI) GetFileContent(_ context.Context, _, _, sha, path string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = append(f.files, sha+"/"+path)
	return append([]byte(nil), f.content...), 200, nil
}

func (f *fakeGitHubAPI) GetSecretScanningAlert(context.Context, string, string, int) (AlertMetadata, int, error) {
	return f.alert, f.alertHTTPStatus, f.alertErr
}

func (f *fakeGitHubAPI) ListSecretScanningAlertLocations(context.Context, string, string, int) ([]AlertLocation, int, error) {
	return f.locations, f.locationStatus, f.locationsErr
}

func engineForTest(api GitHubAPI) *Engine {
	return &Engine{
		Authenticate: func(_ context.Context, host, _ string) (*HostAuth, error) {
			return &HostAuth{Host: host, Token: "fake-token"}, nil
		},
		NewAPI:   func(string, string) (GitHubAPI, error) { return api, nil },
		apis:     make(map[string]*apiEntry),
		sanitize: NewSanitizer(),
	}
}

func TestScannerConfigurationErrorsDoNotExposeValues(t *testing.T) {
	const privateValue = "private-fixture-value"
	tests := []struct {
		name, content, want string
		toml                bool
	}{
		{"yaml regex", "allowlist:\n  regexes:\n    - '(" + privateValue + "'\n", "could not load secret scanning patterns or allowlist from configuration", false},
		{"yaml syntax", "patterns: [" + privateValue + "\n", "could not load secret scanning patterns or allowlist from configuration", false},
		{"toml regex", "[[rules]]\nid = 'fixture'\nregex = '(" + privateValue + "'\n", "could not load secret scanning patterns or allowlist from configuration", true},
		{"toml syntax", "title = '" + privateValue + "\n", "could not load secret scanning patterns or allowlist from configuration", true},
		{"unknown toml field", "'" + privateValue + "' = true\n", "unsupported Gitleaks configuration field(s)", true},
		{"toml secret group", "[[rules]]\nid = 'fixture'\nregex = 'fixture'\nsecretGroup = 1\n", "unsupported Gitleaks configuration field(s): rules.secretGroup", true},
		{"toml entropy", "[[rules]]\nid = 'fixture'\nregex = 'fixture'\nentropy = 3.5\n", "unsupported Gitleaks configuration field(s): rules.entropy", true},
		{"toml allowlist", "[[rules]]\nid = 'fixture'\nregex = 'fixture'\n[rules.allowlist]\nregexes = ['fixture']\n", "unsupported Gitleaks configuration field(s): rules.allowlist", true},
		{"toml extend", "[extend]\nuseDefault = true\n", "unsupported Gitleaks configuration field(s): extend", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), privateValue)
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			opts := VerifyOptions{MaxConcurrency: 1, OutputFormat: "json", FingerprintMethod: FingerprintNone}
			if tt.toml {
				opts.GitleaksConfigFile = path
			} else {
				opts.ConfigFile = path
			}
			err := ValidateOptions(opts, []string{"https://example.invalid"}, "", "")
			if err == nil || err.Error() != tt.want {
				t.Fatalf("ValidateOptions() error = %v, want %q", err, tt.want)
			}
			result := NewEngine().Run(context.Background(), nil, opts)
			if result.ExitCode != 2 || len(result.Errors) != 1 || result.Errors[0].Error != tt.want {
				t.Fatalf("Run() = %+v, want configuration error %q", result, tt.want)
			}
		})
	}
}

func TestEngineRepositoryCheckIsIndependentAndCachedPerRun(t *testing.T) {
	api := &fakeGitHubAPI{
		content:        []byte("ordinary content"),
		refs:           map[string]string{"main": strings.Repeat("a", 40)},
		repositoryCode: http.StatusNotFound,
		repositoryErr:  &APIError{StatusCode: http.StatusNotFound},
	}
	engine := engineForTest(api)
	records := []InputRecord{
		{Index: 1, URL: "https://github.com/example/repo/blob/main/a.txt"},
		{Index: 2, URL: "https://github.com/example/repo/blob/main/b.txt"},
	}
	for run := 1; run <= 2; run++ {
		result := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 2, CheckRepository: true})
		if api.repositoryCalls != run || result.ExitCode != 3 || len(result.Results) != 2 {
			t.Fatalf("run %d: calls %d, result %+v", run, api.repositoryCalls, result)
		}
		for _, row := range result.Results {
			if row.RepositoryStatus != "not_found_or_no_access" || row.RepositoryHTTPStatus != 404 ||
				row.ResourceStatus != "content_scanned" || row.DetectionStatus != StatusNoMatch {
				t.Fatalf("repository failure affected independent scan: %+v", row)
			}
		}
	}
}

func TestRepositoryFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		code int
		err  error
		want string
	}{
		{401, &APIError{StatusCode: 401}, "authentication_error"},
		{403, &APIError{StatusCode: 403}, "not_found_or_no_access"},
		{404, &APIError{StatusCode: 404}, "not_found_or_no_access"},
		{403, &APIError{StatusCode: 403, RateLimited: true}, "rate_limited"},
		{429, &APIError{StatusCode: 429, RateLimited: true}, "rate_limited"},
		{0, context.DeadlineExceeded, "api_error"},
		{500, &APIError{StatusCode: 500}, "api_error"},
	} {
		if got := repositoryFailureStatus(tc.err, tc.code); got != tc.want {
			t.Errorf("status %d: got %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestEnginePatternModesAndFingerprintDefaults(t *testing.T) {
	slack := "xoxb-" + strings.Repeat("a", 24)
	api := &fakeGitHubAPI{content: []byte(slack), refs: map[string]string{"main": strings.Repeat("a", 40)}}
	engine := engineForTest(api)
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/file.txt"}}
	defaults := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 1})
	if len(defaults.Results) != 1 || defaults.Results[0].DetectionStatus != StatusMatched ||
		defaults.Results[0].PatternMode != "all" || len(defaults.Results[0].PatternIDs) <= 2 {
		t.Fatalf("default scan = %+v", defaults)
	}
	all := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 1, AllPatterns: true})
	if len(all.Results) != 1 || all.Results[0].DetectionStatus != StatusMatched ||
		all.Results[0].PatternMode != "all" || !slices.Equal(all.Results[0].PatternIDs, defaults.Results[0].PatternIDs) ||
		all.Results[0].Fingerprint != "" || all.Results[0].FingerprintAlgorithm != FingerprintNone {
		t.Fatalf("all-pattern scan = %+v", all)
	}
	opts := VerifyOptions{OutputFormat: "table", MaxConcurrency: 1, AllPatterns: true, Patterns: []string{"slack_token"}}
	if err := ValidateOptions(opts, []string{records[0].URL}, "", ""); err == nil {
		t.Fatal("all-patterns and pattern were accepted together")
	}
	if result := engine.Run(context.Background(), records, opts); result.ExitCode != 2 {
		t.Fatalf("Run accepted conflicting patterns: %+v", result)
	}
	selected := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 1, Patterns: []string{"github_personal_access_token"}})
	if len(selected.Results) != 1 || selected.Results[0].DetectionStatus != StatusNoMatch || selected.Results[0].PatternMode != "selected" {
		t.Fatalf("explicit pattern selection did not exclude Slack: %+v", selected)
	}
}

func TestEngineDoesNotClassifyUnrelatedFilesAsPKCS12(t *testing.T) {
	pfx := testPKCS12(t)
	for _, test := range []struct {
		name    string
		content []byte
		want    string
	}{
		{"text with a p12 extension", []byte("ordinary text"), StatusNoMatch},
		{"binary containing a token-shaped string", append([]byte{0}, testGitHubToken()...), StatusBinaryUnsupported},
		{"invalid UTF-8", []byte{0xff}, StatusBinaryUnsupported},
		{"truncated PFX", pfx[:len(pfx)-1], StatusBinaryUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := &fakeGitHubAPI{content: test.content, refs: map[string]string{"main": strings.Repeat("a", 40)}}
			result := engineForTest(api).Run(context.Background(), []InputRecord{
				{Index: 1, URL: "https://github.com/example/repo/blob/main/test.p12"},
			}, VerifyOptions{MaxConcurrency: 1})
			if len(result.Results) != 1 {
				t.Fatalf("unexpected scan results: %+v", result)
			}
			row := result.Results[0]
			if row.DetectionStatus != test.want || row.ContentFormat != "" {
				t.Fatalf("unrelated content was misclassified: %+v", row)
			}
			if test.want == StatusBinaryUnsupported &&
				(result.ExitCode != 3 || len(result.Errors) != 1 ||
					row.ResourceStatus != StatusBinaryUnsupported || row.HTTPStatus != http.StatusOK) {
				t.Fatalf("unsupported binary did not retain processing-error semantics: %+v", result)
			}
		})
	}
}

func TestEngineGoogleOAuthClientSecret(t *testing.T) {
	secret := "GOCSPX-" + strings.Repeat("a", 24) + "9-_Z"
	for _, tc := range []struct {
		name, path, content, anchor, line string
		all                               bool
	}{
		{"selected text", "config.txt", "client_secret=" + secret, "", "L1", false},
		{"all patterns", "config.txt", "client_secret=" + secret, "", "L1", true},
		{"JSON selected line", "config.json", "{\n\"client_secret\":\"" + secret + "\"\n}", "#L2", "L2", false},
		{"JSONL selected line", "config.jsonl", "{}\n{\"client_secret\":\"" + secret + "\"}\n", "#L2", "L2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeGitHubAPI{content: []byte(tc.content), refs: map[string]string{"main": strings.Repeat("a", 40)}}
			engine := engineForTest(api)
			engine.BeforeVerify = func([]string) error {
				t.Fatal("unsupported client secret must not trigger a verification request")
				return nil
			}
			fingerprinter := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
			defer fingerprinter.Clear()
			opts := VerifyOptions{MaxConcurrency: 1, Verify: true, AllPatterns: tc.all, Fingerprinter: fingerprinter}
			if !tc.all {
				opts.Patterns = []string{"google_oauth_client_secret"}
			}
			result := engine.Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.path + tc.anchor,
				Fields: map[string]interface{}{"note": secret + "%5Ftail"},
			}}, opts)
			if result.ExitCode != 0 || len(result.Results) != 1 {
				t.Fatalf("got %d results with exit code %d", len(result.Results), result.ExitCode)
			}
			row := result.Results[0]
			wantFingerprint, _, _ := fingerprinter.Calculate(secret)
			if row.PatternID != "google_oauth_client_secret" || row.TokenType != "google_oauth_client_secret" ||
				row.DetectionStatus != StatusMatched || row.VerificationStatus != "unsupported" ||
				row.MatchedLines != tc.line || row.Fingerprint != wantFingerprint {
				t.Fatalf("unexpected result: %+v", row)
			}
			encoded, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "%5Ftail") {
				t.Fatal("result contained client-secret data")
			}
		})
	}
}

func TestEngineGoogleOAuthClientSecretLongValueAndDefaultSelection(t *testing.T) {
	secret := "GOCSPX-" + strings.Repeat("a", 28) + "-tail"
	api := &fakeGitHubAPI{content: []byte(secret), refs: map[string]string{"main": strings.Repeat("a", 40)}}
	engine := engineForTest(api)
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/config.txt"}}
	defaults := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 1})
	if len(defaults.Results) != 1 || defaults.Results[0].PatternID != "google_oauth_client_secret" {
		t.Fatalf("default selection did not detect Google OAuth: %+v", defaults.Results)
	}
	fingerprinter := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fingerprinter.Clear()
	selected := engine.Run(context.Background(), records, VerifyOptions{
		MaxConcurrency: 1, Patterns: []string{"google_oauth_client_secret"}, Fingerprinter: fingerprinter,
	})
	expected, _, _ := fingerprinter.Calculate(secret)
	if len(selected.Results) != 1 || selected.Results[0].Fingerprint != expected {
		t.Fatalf("long client secret was not fingerprinted in full: %+v", selected.Results)
	}
}

func TestEngineJSONScanRangesAndFallback(t *testing.T) {
	token := testGitHubToken()
	key := "-----BEGIN RSA PRIVATE KEY-----\\n" + strings.Repeat("A", 48)
	for _, tc := range []struct {
		name, path, content, anchor, wantStatus, wantLine, wantPattern string
		all                                                            bool
	}{
		{"decoded PEM", "data.json", "{\"key\":\"" + key + "\"}", "", "decoded", "L1", "rsa_private_key", true},
		{"selected JSON line", "data.json", "{\n\"first\":\"" + token + "\",\n\"second\":\"" + token + "\"\n}", "#L3", "decoded", "L3", "github_personal_access_token", false},
		{"selected JSONL line", "data.jsonl", "{\"a\":\"" + token + "\"}\n{\"a\":\"" + token + "\"}\n", "#L2", "decoded", "L2", "github_personal_access_token", false},
		{"malformed raw", "data.json", "{\n\"a\":\"" + token + "\"\n", "#L2", "malformed_raw_fallback", "L2", "github_personal_access_token", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeGitHubAPI{content: []byte(tc.content), refs: map[string]string{"main": strings.Repeat("a", 40)}}
			result := engineForTest(api).Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.path + tc.anchor,
			}}, VerifyOptions{MaxConcurrency: 1, AllPatterns: tc.all})
			if len(result.Results) != 1 {
				t.Fatalf("unexpected result count: %+v", result)
			}
			row := result.Results[0]
			if row.StructuredStatus != tc.wantStatus || row.MatchedLines != tc.wantLine ||
				row.PatternID != tc.wantPattern || row.ResourceStatus != "content_scanned" {
				t.Fatalf("scan result = %+v", row)
			}
		})
	}
}

func TestEngineDetectsPKCS8AcrossFileFormats(t *testing.T) {
	pemKey := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 48) +
		"\n" + strings.Repeat("B", 48) + "\n-----END PRIVATE KEY-----"
	escaped := strings.ReplaceAll(pemKey, "\n", `\n`)
	jsonValue, err := json.Marshal(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	jsonRecord := `{"private_key":` + string(jsonValue) + `}`
	fingerprinter := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fingerprinter.Clear()
	legacy, _, _ := fingerprinter.Calculate(pemKey)
	wantFingerprint, _, _ := fingerprinter.Calculate("PRIVATE KEY:" + strings.Repeat("A", 48) + strings.Repeat("B", 48))
	nested, err := json.Marshal(map[string]string{"payload": strings.ReplaceAll(jsonRecord, `\n`, `\\n`)})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, path, content, status string
	}{
		{"raw escaped", "config.txt", `""private_key"": ""` + escaped + `""`, ""},
		{"raw escaped CRLF", "config.txt", strings.ReplaceAll(pemKey, "\n", `\r\n`), ""},
		{"decoded JSON", "config.json", jsonRecord, "decoded"},
		{"decoded JSONL", "config.jsonl", jsonRecord + "\n", "decoded"},
		{"malformed JSON", "config.json", `""private_key"": ""` + escaped + `""`, "malformed_raw_fallback"},
		{"multiline PEM", "config.txt", pemKey, ""},
		{"short lines and CRLF", "config.txt", "-----BEGIN PRIVATE KEY-----\r\n" + strings.Repeat("A", 24) + "\r\n" + // gitleaks:allow (synthetic test fixture)
			strings.Repeat("A", 24) + "\r\n" + strings.Repeat("B", 32) + "\r\n" + strings.Repeat("B", 16) + "\r\n-----END PRIVATE KEY-----", ""},
		{"nested JSON with escaped PEM", "terraform.tfstate", string(nested), "decoded"},
		{"base64 wrapped PEM", "terraform.tfstate", `{"key":"` + base64.RawURLEncoding.EncodeToString([]byte(pemKey)) + `"}`, "decoded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeGitHubAPI{content: []byte(tc.content), refs: map[string]string{"main": strings.Repeat("a", 40)}}
			result := engineForTest(api).Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.path,
				Fields: map[string]interface{}{"note": tc.content},
			}}, VerifyOptions{
				MaxConcurrency: 1, Patterns: []string{"generic_private_key"},
				Verify: true, Fingerprinter: fingerprinter,
			})
			if len(result.Results) != 1 || result.ExitCode != 0 {
				t.Fatalf("got %d results with exit code %d", len(result.Results), result.ExitCode)
			}

			row := result.Results[0]
			if row.DetectionStatus != StatusMatched || row.PatternID != "generic_private_key" ||
				row.MatchedLines != "L1" || row.StructuredStatus != tc.status ||
				row.VerificationStatus != "unsupported" || row.Fingerprint != wantFingerprint || row.NormalizeVersion != "v1" ||
				row.FingerprintBasis != "value" {
				t.Fatalf("unexpected result: %+v", row)
			}
			encoded, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), strings.Repeat("A", 48)) ||
				strings.Contains(string(encoded), strings.Repeat("B", 48)) || row.InputFields["note"] != redactedValue {
				t.Fatal("result contained private-key data")
			}
			if tc.name == "raw escaped" || tc.name == "multiline PEM" || tc.name == "decoded JSON" {
				result := engineForTest(api).Run(context.Background(), []InputRecord{{Index: 1, URL: row.InputURL}}, VerifyOptions{
					MaxConcurrency: 1, Patterns: []string{"generic_private_key"}, Fingerprinter: fingerprinter, FingerprintNormalize: "none",
				})
				if len(result.Results) != 1 || result.Results[0].Fingerprint != legacy || result.Results[0].NormalizeVersion != "none" {
					t.Fatalf("legacy fingerprint changed: %+v", result)
				}
			}
		})
	}
}

func TestEngineUsesConfigCapturesAndAllowlist(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "scan.yml")
	const config = `patterns:
  - id: internal_fixture
    regex: 'reference=([a-z0-9]{16})'
    secret_group: 1
    min_length: 16
    entropy: 3.5
    stopwords: [placeholder]
allowlist:
  paths: [ignored.txt]
  commits: [bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb]
`
	if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	const value = "a9k6b2m8z3s4e0h7"
	api := &fakeGitHubAPI{
		content: []byte("reference=" + value),
		refs:    map[string]string{"main": strings.Repeat("a", 40), "allowed": strings.Repeat("b", 40)},
	}
	engine := engineForTest(api)
	engine.BeforeVerify = func([]string) error {
		t.Error("custom patterns must not contact a provider")
		return nil
	}
	for _, opts := range []VerifyOptions{
		{MaxConcurrency: 1, Verify: true, AllPatterns: true, ConfigFile: cfg, FingerprintMethod: FingerprintSHA256},
		{MaxConcurrency: 1, Verify: true, Patterns: []string{"internal_fixture"}, ConfigFile: cfg, FingerprintMethod: FingerprintSHA256},
	} {
		got := engine.Run(context.Background(), []InputRecord{
			{Index: 1, URL: "https://github.com/example/repo/blob/main/state.txt", Fields: map[string]interface{}{"excerpt": "reference=" + value}},
			{Index: 2, URL: "https://github.com/example/repo/blob/main/ignored.txt"},
			{Index: 3, URL: "https://github.com/example/repo/blob/allowed/state.txt"},
		}, opts)
		want := sha256.Sum256([]byte(value))
		if got.ExitCode != 0 || len(got.Results) != 3 || got.Results[0].PatternID != "internal_fixture" ||
			got.Results[0].Fingerprint != hex.EncodeToString(want[:]) || got.Results[0].StartColumn != 11 ||
			got.Results[0].VerificationStatus != "unsupported" || got.Results[0].InputFields["excerpt"] != redactedValue ||
			got.Results[1].DetectionStatus != StatusNoMatch || got.Results[2].DetectionStatus != StatusNoMatch {
			t.Fatalf("configuration was not applied: %+v", got)
		}
	}
}

func TestEngineEscapedPKCS8IncompleteBeforeComplete(t *testing.T) {
	header := `-----BEGIN PRIVATE KEY-----\n` // gitleaks:allow (synthetic test fixture)
	body := strings.Repeat("A", 48)
	complete := header + body + `\n` + strings.Repeat("B", 48) + `\n-----END PRIVATE KEY-----`
	api := &fakeGitHubAPI{
		content: []byte(header + body + `\n` + complete),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/config.txt",
	}}, VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp})
	if len(result.Results) != 2 || result.Results[0].Fingerprint != "" || result.Results[1].Fingerprint == "" {
		t.Fatalf("incomplete and complete keys were not distinguished: %+v", result.Results)
	}
}

func TestEnginePKCS8JSONLineSelection(t *testing.T) {
	pemKey := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 48) +
		"\n-----END PRIVATE KEY-----"
	value, err := json.Marshal(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeGitHubAPI{
		content: []byte("{\n\"first\":" + string(value) + ",\n\"second\":" + string(value) + "\n}"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	engine := engineForTest(api)
	opts := VerifyOptions{MaxConcurrency: 1, AllPatterns: true}
	for _, tc := range []struct {
		anchor string
		lines  []string
	}{
		{"", []string{"L2", "L3"}},
		{"#L3", []string{"L3"}},
		{"#L4", nil},
	} {
		result := engine.Run(context.Background(), []InputRecord{{
			Index: 1, URL: "https://github.com/example/repo/blob/main/config.json" + tc.anchor,
		}}, opts)
		if len(tc.lines) == 0 {
			if len(result.Results) != 1 || result.Results[0].DetectionStatus != StatusNoMatch {
				t.Fatalf("out-of-range key was scanned: %+v", result.Results)
			}
			continue
		}
		if len(result.Results) != len(tc.lines) {
			t.Fatalf("anchor %q: got %d results", tc.anchor, len(result.Results))
		}
		for i, line := range tc.lines {
			if result.Results[i].PatternID != "generic_private_key" || result.Results[i].MatchedLines != line {
				t.Fatalf("anchor %q: unexpected result %+v", tc.anchor, result.Results[i])
			}
		}
	}
}

func TestEngineJSONRepeatedValuesAndEncryptedFields(t *testing.T) {
	token := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte("{\n\"one\":\"" + token + "\",\n\"two\":\"" + token + "\",\n\"encrypted\":{\"value\":\"" + token + "\"}\n}"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/data.json",
	}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp})
	if len(result.Results) != 2 || result.Results[0].MatchedLines != "L2" || result.Results[1].MatchedLines != "L3" ||
		result.Results[0].Fingerprint == "" || result.Results[0].Fingerprint != result.Results[1].Fingerprint {
		t.Fatalf("repeated JSON values did not retain occurrences and fingerprint: %+v", result)
	}
}

func TestEngineContextDependentFingerprintsUseSecretValue(t *testing.T) {
	value := strings.Repeat("Z", 40)
	api := &fakeGitHubAPI{
		content: []byte("{\"aws_secret_access_key\":\"" + value + "\",\"AWS_SECRET_ACCESS_KEY\":\"" + value + "\"}"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/data.json",
	}}, VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp})
	if len(result.Results) != 2 || result.Results[0].PatternID != "aws_secret_access_key" ||
		result.Results[1].PatternID != "aws_secret_access_key" || result.Results[0].Fingerprint == "" ||
		result.Results[0].Fingerprint != result.Results[1].Fingerprint {
		t.Fatalf("same value had differing fingerprints: %+v", result)
	}
}

func TestEngineYAMLFingerprintsAndDiagnostics(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8"
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	invalid := value + "=BAD"
	oversized := strings.Repeat(value, 257)
	api := &fakeGitHubAPI{
		content: []byte("kind: Secret\ndata:\n  session_key: " + encoded +
			"\n  other_key: " + invalid + "\nstringData:\n  session_key: " + value +
			"\n  license_key: " + oversized + "\n  nested: '{\"session_key\":\"" + value + "\"}'\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	wantFingerprint, _, _ := fp.Calculate(value)
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/fixture.yaml",
	}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp})
	if len(result.Results) != 3 {
		t.Fatalf("got %d rows, want three matches", len(result.Results))
	}
	for i, path := range []string{"yaml>base64", "yaml", "yaml>json"} {
		row := result.Results[i]
		if row.PatternID != localscan.GenericAPIKey || row.DecodePath != path || row.Fingerprint != wantFingerprint ||
			!strings.Contains(row.Detail, "4096-byte safety limit") || !strings.Contains(row.Detail, "Kubernetes Secret data") {
			t.Fatalf("row %d: unexpected detection, fingerprint, or diagnostics", i)
		}
	}
	report, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{value, encoded, invalid, oversized} {
		if strings.Contains(string(report), secret) {
			t.Fatal("report contained a fixture value")
		}
	}
}

func TestEngineUnityRangeMatchesWholeFileFingerprint(t *testing.T) {
	const keyBody = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv"
	api := &fakeGitHubAPI{
		content: []byte(`%YAML 1.1
%TAG !u! tag:unity3d.com,2011:
--- !u!114 &1
Object:
  config: "{\"type\":\"service_account\",
    \"client_email\":\"fixture@example.invalid\",
    \"private_key\":\"-----BEGIN PRIVATE KEY-----\\n` + keyBody + `\\n-----END PRIVATE KEY-----\\n\"}"
  token: ` + testGitHubToken() + "\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/fixture.asset#L7"}}
	opts := VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp}
	engine := engineForTest(api)
	selected := engine.Run(context.Background(), records, opts)
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	if len(selected.Results) != 1 || len(whole.Results) != 2 {
		t.Fatal("ranged scan should include only the overlapping scalar")
	}
	row := selected.Results[0]
	if row.PatternID != "gcp_service_account_key" || row.MatchedLines != "L5" || row.RequestedLines != "L7" ||
		row.DecodePath != "yaml>json" || row.Fingerprint == "" || row.Fingerprint != whole.Results[0].Fingerprint {
		t.Fatal("unexpected ranged finding provenance or fingerprint")
	}
}

func TestEngineYAMLBlockSelectsOnlyMatchingOccurrence(t *testing.T) {
	token := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte("runs:\n  steps:\n    - run: |-\n\n        first=" + token +
			"\n        setting=ordinary\n        second=" + token + "\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	opts := VerifyOptions{MaxConcurrency: 1, FingerprintMethod: FingerprintSHA256}
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/action.yml#L7"}}
	engine := engineForTest(api)
	selected := engine.Run(context.Background(), records, opts)
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	if len(selected.Results) != 1 || len(whole.Results) != 2 ||
		selected.Results[0].MatchedLines != "L7" || selected.Results[0].RequestedLines != "L7" ||
		whole.Results[0].MatchedLines != "L5" || whole.Results[1].MatchedLines != "L7" ||
		selected.Results[0].Fingerprint == "" || selected.Results[0].Fingerprint != whole.Results[0].Fingerprint {
		t.Fatal("expected the requested occurrence and both whole-file occurrences")
	}
	records[0].URL = "https://github.com/example/repo/blob/main/action.yml#L6"
	opts.WholeFile = false
	got := engine.Run(context.Background(), records, opts)
	if len(got.Results) != 1 || got.Results[0].DetectionStatus != StatusNoMatch {
		t.Fatal("a line between occurrences must not return either finding")
	}
}

func TestEngineYAMLBase64RequiresSchema(t *testing.T) {
	const text = "z5M2b7K4q9S3x6T8W4n9V3g6Q0r5m8X2d6F1w4B7L0s5H9y3"
	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	for _, tc := range []struct{ name, file, content, input, path string }{
		{"kubernetes_decodes_data", "fixture.yaml", "kind: Secret\ndata:\n  session_key: " + encoded, text, "yaml>base64"},
		{"kubernetes_keeps_plain_string_data", "fixture.yaml", "kind: Secret\nstringData:\n  session_key: " + text, text, "yaml"},
		{"kubernetes_keeps_encoded_looking_string_data", "fixture.yaml", "kind: Secret\nstringData:\n  session_key: " + encoded, encoded, "yaml"},
		{"ordinary_yaml_has_no_encoding_contract", "fixture.yaml", "kind: ConfigMap\ndata:\n  session_key: " + encoded, encoded, "yaml"},
		{"unity_license_has_no_encoding_contract", "fixture.asset", "--- !u!114 &1\nObject:\n  license_key: '" + encoded + "'\n", encoded, "yaml"},
		{"yaml_json_still_decodes_structure_but_not_base64", "fixture.yml", "config: '{\"session_key\":\"" + encoded + "\"}'", encoded, "yaml>json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, _, _ := fp.Calculate(tc.input)
			api := &fakeGitHubAPI{content: []byte(tc.content), refs: map[string]string{"main": strings.Repeat("a", 40)}}
			got := engineForTest(api).Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.file,
			}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp})
			if len(got.Results) != 1 || got.Results[0].Fingerprint != want || got.Results[0].DecodePath != tc.path ||
				got.Results[0].NormalizeVersion != "v1" || got.Results[0].FingerprintBasis != "value" {
				t.Fatal("unexpected fingerprint or decode provenance")
			}
		})
	}
}

func TestEngineShortWebhookSecrets(t *testing.T) {
	const value = "ab"
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	want, _, _ := fp.Calculate(value)
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	api := &fakeGitHubAPI{
		content: []byte("kind: Secret\ndata:\n  webhook_secret: " + encoded +
			"\nstringData:\n  github.webhook.secret: " + value +
			"\n  webhookSecret: YOUR_PASSWORD\n  ordinary_secret: " + value + "\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	opts := VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp}
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/fixture.yaml#L5"}}
	engine := engineForTest(api)
	selection := engine.Run(context.Background(), records, opts)
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	if len(selection.Results) != 1 || len(whole.Results) != 2 ||
		selection.Results[0].MatchedLines != "L5" || selection.Results[0].Fingerprint != want ||
		whole.Results[0].DecodePath != "yaml>base64" || whole.Results[0].Fingerprint != want ||
		whole.Results[1].DecodePath != "yaml" || whole.Results[1].Fingerprint != want {
		t.Fatal("expected only qualifying webhook values at their source lines")
	}
}

func TestEngineCurlFingerprintsOnlyLiteralPasswords(t *testing.T) {
	const password = "x:7"
	const key = "synthetic_hmac_key_not_for_production"
	fp := newHMACFingerprinter([]byte(key))
	defer fp.Clear()
	want, _, _ := fp.Calculate(password)
	api := &fakeGitHubAPI{
		content: []byte("```sh\ncurl -u 'alice:" + password + "' https://example.invalid\n" +
			"curl --user=\"bob:" + password + "\" https://example.invalid\n" + // gitleaks:allow (synthetic test fixture)
			"curl \\\n  --user carol:" + password + " https://example.invalid\n```\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	opts := VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp, Verify: true}
	records := []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/example.md#L5",
		Fields: map[string]interface{}{"note": "curl -u alice:" + password},
	}}
	engine := engineForTest(api)
	selected := engine.Run(context.Background(), records, opts)
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	if len(selected.Results) != 1 || selected.Results[0].MatchedLines != "L5" || len(whole.Results) != 3 {
		t.Fatalf("expected one selected and three whole-file findings; got %d and %d", len(selected.Results), len(whole.Results))
	}
	for _, row := range append(whole.Results, selected.Results...) {
		if row.PatternID != localscan.CurlBasicAuth || row.Fingerprint != want || row.FingerprintBasis != "value" {
			t.Fatal("curl fingerprint must use only the full password")
		}
		if row.VerificationStatus != "unsupported" {
			t.Fatal("curl passwords must not be checked with providers")
		}
	}
	report, err := json.Marshal(whole)
	if err != nil || strings.Contains(string(report), password) || strings.Contains(string(report), key) {
		t.Fatal("result serialization failed or exposed a fixture value")
	}
}

func TestEngineURLQueryLegacyFingerprint(t *testing.T) {
	const token = "z5M2b7K4q9S3x6T8" // gitleaks:allow (synthetic test fixture)
	const want = "5b42f22de496eaf9bb7db24a8e2eadf47c0812994dfb62b3bae47c151f323163"
	const first = "https://alice@example.invalid/hook?token=" + token + "&mode=a"
	const second = "https://bob@example.invalid/hook?mode=b&token=" + token + "#section"
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	for _, tc := range []struct{ file, body string }{
		{"fixture.txt", first + "\n" + second + "\n"},
		{"fixture.json", "{\n\"endpoint\":\"" + first + "\",\n\"backup\":\"" + second + "\"\n}"},
		{"fixture.yaml", "endpoint: '" + first + "'\nbackup: '" + second + "'\n"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			engine := engineForTest(&fakeGitHubAPI{content: []byte(tc.body), refs: map[string]string{"main": strings.Repeat("a", 40)}})
			engine.VerifyFindings = func(ctx context.Context, findings []localscan.Finding, hosts [][]string, concurrency int) error {
				if len(localscan.VerificationDestinationsForFindings(findings, hosts)) != 0 {
					t.Fatal("query credentials must not have a verification destination")
				}
				return localscan.VerifyFindingsWithHostSetsConservative(ctx, findings, hosts, concurrency)
			}
			records := []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.file + "#L2",
				Fields: map[string]interface{}{"note": first},
			}}
			opts := VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Verify: true, Fingerprinter: fp}
			selected := engine.Run(context.Background(), records, opts)
			opts.WholeFile = true
			whole := engine.Run(context.Background(), records, opts)
			if len(selected.Results) != 1 || selected.Results[0].MatchedLines != "L2" || len(whole.Results) != 2 {
				t.Fatal("expected only the selected finding and two whole-file findings")
			}
			for _, row := range append(whole.Results, selected.Results...) {
				if row.PatternID != localscan.GenericAPIKey || row.Fingerprint != want || row.FingerprintBasis != "value" ||
					row.VerificationStatus != "unsupported" || row.InputFields["note"] != redactedValue {
					t.Fatal("incorrect legacy fingerprint, verification status, or masking")
				}
			}
			for _, format := range []string{"table", "json", "jsonl"} {
				var output strings.Builder
				if err := RenderResults(&output, format, whole.Results); err != nil || strings.Contains(output.String(), token) {
					t.Fatalf("%s rendering failed or exposed a fixture value", format)
				}
			}
		})
	}
}

func TestEngineLiteralCredentialsAreMasked(t *testing.T) {
	const password = `q"7!`
	const key = "synthetic_hmac_key_not_for_production"
	fp := newHMACFingerprinter([]byte(key))
	defer fp.Clear()
	want, _, _ := fp.Calculate(password)
	api := &fakeGitHubAPI{
		content: []byte("{\n\"password\":7,\n\"passphrase\":\"q\\\"7!\",\n\"ordinary_secret\":\"q\\\"7!\"\n}\n"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	records := []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/fixture.json#L3",
		Fields: map[string]interface{}{"passphrase": password, "password": json.Number("7")},
	}}
	opts := VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp}
	engine := engineForTest(api)
	selected := engine.Run(context.Background(), records, opts)
	if len(selected.Results) != 1 || selected.Results[0].MatchedLines != "L3" || selected.Results[0].Fingerprint != want {
		t.Fatal("expected the full quoted literal on the selected line")
	}
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	numeric, _, _ := fp.Calculate("7")
	if len(whole.Results) != 2 || whole.Results[0].MatchedLines != "L2" || whole.Results[0].Fingerprint != numeric {
		t.Fatal("expected a numeric credential and no finding for the unrelated field")
	}
	for _, row := range whole.Results {
		if row.InputFields["passphrase"] != redactedValue || row.InputFields["password"] != redactedValue {
			t.Fatal("copied credential fields must be redacted")
		}
	}
	for _, format := range []string{"table", "json", "jsonl"} {
		var output strings.Builder
		if err := RenderResultsWithFingerprint(&output, format, whole.Results, FingerprintHMACSHA256, fp.keyID); err != nil {
			t.Fatalf("rendering %s failed", format)
		}
		if text := output.String(); strings.Contains(text, password) || strings.Contains(text, `q\"7!`) || strings.Contains(text, key) {
			t.Fatalf("%s exposed a fixture value", format)
		}
	}
}

func TestEngineMalformedYAMLOnlyFingerprintsBoundedValues(t *testing.T) {
	value := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte("bad: [\ntoken: " + value + "\nlonger: " + value + "extra\nescaped: \"" + value + "\\u0061\"\n"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	want, _, _ := fp.Calculate(value)
	got := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/fixture.yaml",
	}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp, Patterns: []string{"github_personal_access_token"}})
	if len(got.Results) != 3 {
		t.Fatal("expected all three raw matches")
	}
	complete := got.Results[0]
	if complete.StructuredStatus != localscan.StructuredMalformed || complete.Fingerprint != want ||
		!strings.Contains(complete.Detail, "raw text") {
		t.Fatal("malformed YAML lost its diagnostic or bounded fingerprint")
	}
	for _, partial := range got.Results[1:] {
		if partial.Fingerprint != "" || !strings.Contains(partial.Detail, "boundaries") {
			t.Fatal("malformed YAML fingerprinted a partial value")
		}
	}
}

func TestEngineGenericFingerprintAcrossEncodedRepresentations(t *testing.T) {
	const value = "z5M2b7K4q9S3x6T8" + "W4n9V3g6Q0r5m8X2" + "d6F1w4B7L0s5H9y3"
	wrapped := base64.StdEncoding.EncodeToString([]byte(value))
	nested := base64.StdEncoding.EncodeToString([]byte(`{"session_key":"` + value + `"}`))
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	want, _, _ := fp.Calculate(value)
	for _, tc := range []struct{ file, text string }{
		{"plain.txt", "session_key: " + value},
		{"escaped.json", `{"session_key":"\u007a` + value[1:] + `"}`},
		{"folded.yaml", "session_key: >-\n  " + value + "\n"},
		{"encoded.yaml", "kind: Secret\ndata:\n  session_key: " + wrapped},
		{"nested.json", `{"value":"` + nested + `"}`},
		{"raw-encoded.txt", "session_key: " + wrapped},
		{"json-encoded.json", `{"session_key":"` + wrapped + `"}`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			api := &fakeGitHubAPI{content: []byte(tc.text), refs: map[string]string{"main": strings.Repeat("a", 40)}}
			got := engineForTest(api).Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/" + tc.file,
			}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp})
			if len(got.Results) != 1 || got.Results[0].PatternID != localscan.GenericAPIKey ||
				got.Results[0].Fingerprint != want || got.Results[0].NormalizeVersion != "v1" ||
				got.Results[0].FingerprintBasis != "value" {
				t.Fatal("generic fingerprint differs from the plaintext value")
			}
		})
	}
}

func TestEngineFingerprintsCompletePrivateKeys(t *testing.T) {
	firstLine := strings.Repeat("A", 48)
	first := "-----BEGIN RSA PRIVATE KEY-----\n" + firstLine + "\n" + strings.Repeat("B", 48) + "\n-----END RSA PRIVATE KEY-----"  // gitleaks:allow (synthetic test fixture)
	second := "-----BEGIN RSA PRIVATE KEY-----\n" + firstLine + "\n" + strings.Repeat("C", 48) + "\n-----END RSA PRIVATE KEY-----" // gitleaks:allow (synthetic test fixture)
	incomplete := "-----BEGIN RSA PRIVATE KEY-----\n" + firstLine
	api := &fakeGitHubAPI{
		content: []byte(first + "\n" + second + "\n" + incomplete),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	fp := newHMACFingerprinter([]byte(strings.Repeat("k", 32)))
	defer fp.Clear()
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/keys.txt",
	}}, VerifyOptions{MaxConcurrency: 1, AllPatterns: true, Fingerprinter: fp})
	if len(result.Results) != 3 {
		t.Fatalf("got %d key results", len(result.Results))
	}
	one, two, partial := result.Results[0], result.Results[1], result.Results[2]
	if one.Fingerprint == "" || two.Fingerprint == "" || one.Fingerprint == two.Fingerprint {
		t.Fatalf("distinct keys with the same first line were not distinguished: %+v", result.Results)
	}
	if partial.Fingerprint != "" || partial.FingerprintAlgorithm != FingerprintNone || partial.Detail == "" {
		t.Fatalf("incomplete key was fingerprinted: %+v", partial)
	}
	api.content = []byte("kind: Secret\ndata:\n  tls.key: " + base64.StdEncoding.EncodeToString([]byte(first)) +
		"\nstringData:\n  tls.key: |\n    " + strings.ReplaceAll(first, "\n", "\n    ") + "\n")
	result = engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/keys.yaml",
	}}, VerifyOptions{MaxConcurrency: 1, Fingerprinter: fp})
	if len(result.Results) != 2 || result.Results[0].Fingerprint != one.Fingerprint || result.Results[1].Fingerprint != one.Fingerprint {
		t.Fatal("the same PEM did not produce identical fingerprints in raw, base64, and YAML block form")
	}
}

func TestEngineJSONRejectsMultipleDocumentsInJSONFile(t *testing.T) {
	api := &fakeGitHubAPI{
		content: []byte("{}\n{\"value\":\"" + testGitHubToken() + "\"}"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1, URL: "https://github.com/example/repo/blob/main/data.json#L2",
	}}, VerifyOptions{MaxConcurrency: 1})
	if len(result.Results) != 1 || result.Results[0].StructuredStatus != "malformed_raw_fallback" ||
		result.Results[0].MatchedLines != "L2" {
		t.Fatalf("multiple JSON documents were not scanned as raw: %+v", result)
	}
}

func TestEngineScansRequestedLinesAndRedactsResults(t *testing.T) {
	token := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte("first line\r\n" + token + "\r\nthird line\n"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	engine := engineForTest(api)
	records := []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/blob/main/file.txt#L2",
		Fields: map[string]interface{}{
			"url":  "https://github.com/owner/repo/blob/main/file.txt#L2",
			"note": "reference " + token,
		},
	}}
	result := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 2, ContextLines: 1, FingerprintMethod: FingerprintSHA256})
	if len(result.Results) != 1 || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, want one successful match", result)
	}
	got := result.Results[0]
	if got.DetectionStatus != StatusMatched || got.MatchedLines != "L2" || got.ResolvedRef != strings.Repeat("a", 40) {
		t.Fatalf("result metadata = %+v", got)
	}
	digest := sha256.Sum256([]byte(token))
	if got.Fingerprint != hex.EncodeToString(digest[:]) {
		t.Fatalf("fingerprint = %q, want SHA-256 digest", got.Fingerprint)
	}
	if got.FingerprintAlgorithm != FingerprintSHA256 || got.FingerprintKeyID != "" {
		t.Fatalf("SHA-256 metadata = %q/%q", got.FingerprintAlgorithm, got.FingerprintKeyID)
	}
	if strings.Contains(got.InputURL, token) || strings.Contains(got.InputFields["note"].(string), token) {
		t.Fatalf("result contains a recognized secret: %+v", got)
	}
	if len(api.files) != 1 || api.files[0] != strings.Repeat("a", 40)+"/file.txt" {
		t.Fatalf("file requests = %v", api.files)
	}
}

func TestEngineAppliesHMACAndNoFingerprintModes(t *testing.T) {
	token := testGitHubToken()
	key := []byte("0123456789abcdef0123456789abcdef")
	hmacFingerprinter := newHMACFingerprinter(append([]byte(nil), key...))
	defer hmacFingerprinter.Clear()

	for _, test := range []struct {
		name          string
		fingerprinter *Fingerprinter
		algorithm     string
		wantDigest    bool
	}{
		{name: "hmac", fingerprinter: hmacFingerprinter, algorithm: "hmac-sha256-v1", wantDigest: true},
		{name: "none", fingerprinter: &Fingerprinter{method: FingerprintNone}, algorithm: FingerprintNone},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := &fakeGitHubAPI{
				content: []byte(token + "\n"),
				refs:    map[string]string{"main": strings.Repeat("a", 40)},
			}
			engine := engineForTest(api)
			result := engine.Run(context.Background(), []InputRecord{{
				Index: 1,
				URL:   "https://github.com/owner/repo/blob/main/file.txt",
			}}, VerifyOptions{
				MaxConcurrency: 2,
				Fingerprinter:  test.fingerprinter,
			})
			if len(result.Results) != 1 {
				t.Fatalf("Run() returned %d results", len(result.Results))
			}
			got := result.Results[0]
			if got.FingerprintAlgorithm != test.algorithm || (got.Fingerprint != "") != test.wantDigest {
				t.Fatalf("fingerprint metadata = %q, %q", got.Fingerprint, got.FingerprintAlgorithm)
			}
			if test.name == "hmac" && got.FingerprintKeyID != "ba0a1974d6bdc60a" {
				t.Fatalf("fingerprint key ID = %q", got.FingerprintKeyID)
			}
			if test.name == "none" && got.FingerprintKeyID != "" {
				t.Fatalf("none mode returned key ID %q", got.FingerprintKeyID)
			}
		})
	}
}

func TestEngineDoesNotAddFingerprintMetadataToNonMatches(t *testing.T) {
	api := &fakeGitHubAPI{
		content: []byte("ordinary content\n"),
		refs:    map[string]string{"main": strings.Repeat("b", 40)},
	}
	engine := engineForTest(api)
	result := engine.Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/blob/main/file.txt",
	}}, VerifyOptions{
		MaxConcurrency: 2,
		Fingerprinter:  &Fingerprinter{method: FingerprintNone},
	})
	if len(result.Results) != 1 {
		t.Fatalf("Run() returned %d results", len(result.Results))
	}
	got := result.Results[0]
	if got.DetectionStatus != StatusNoMatch || got.Fingerprint != "" ||
		got.FingerprintAlgorithm != "" || got.FingerprintKeyID != "" {
		t.Fatalf("non-match contains fingerprint metadata: %+v", got)
	}
}

func TestEngineKeepsPerRecordErrorsAndReservedFieldCollisions(t *testing.T) {
	api := &fakeGitHubAPI{refs: map[string]string{"main": strings.Repeat("b", 40)}}
	engine := engineForTest(api)
	records := []InputRecord{
		{Index: 1, URL: "not a URL"},
		{Index: 2, URL: "https://github.com/owner/repo/blob/main/file.txt", Fields: map[string]interface{}{"input_url": "conflict"}},
		{Index: 3, RecordError: "input record is not valid JSON"},
	}
	result := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 2})
	if len(result.Results) != 3 || len(result.Errors) != 3 || result.ExitCode != 3 {
		t.Fatalf("Run() results/errors/code = %d/%d/%d", len(result.Results), len(result.Errors), result.ExitCode)
	}
	for _, row := range result.Results {
		if row.DetectionStatus != StatusInvalidInput {
			t.Errorf("DetectionStatus = %q, want invalid_input", row.DetectionStatus)
		}
	}
	if len(api.files) != 0 {
		t.Fatalf("invalid records caused API calls: %v", api.files)
	}
}

func TestEngineRejectsAuthenticationFromAnotherHost(t *testing.T) {
	apiCreated := false
	engine := &Engine{
		Authenticate: func(context.Context, string, string) (*HostAuth, error) {
			return &HostAuth{Host: "other.example.test", Token: "dummy-token"}, nil
		},
		NewAPI: func(string, string) (GitHubAPI, error) {
			apiCreated = true
			return &fakeGitHubAPI{}, nil
		},
		apis:     make(map[string]*apiEntry),
		sanitize: NewSanitizer(),
	}
	result := engine.Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://ghe.example.test/owner/repo/blob/main/file.txt",
	}}, VerifyOptions{MaxConcurrency: 1})
	if apiCreated {
		t.Fatal("API client was created using another host's authentication")
	}
	if len(result.Errors) != 1 || result.Results[0].DetectionStatus != StatusFetchError {
		t.Fatalf("Run() did not report host authentication failure: %+v", result)
	}
}

func TestEngineScansAlertLocationsAndKeepsLocationMultiplicity(t *testing.T) {
	token := testGitHubToken()
	start, end := 2, 2
	sha := strings.Repeat("c", 40)
	api := &fakeGitHubAPI{
		content: []byte("first\n" + token + "\nlast\n"),
		alert:   AlertMetadata{Validity: "active"},
		locations: []AlertLocation{
			{Type: "commit", CommitSHA: sha, Path: "file.txt", StartLine: &start, EndLine: &end},
			{Type: "commit", CommitSHA: sha, Path: "file.txt", StartLine: &start, EndLine: &end},
			{Type: "issue_body"},
		},
	}
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/security/secret-scanning/7",
	}}, VerifyOptions{MaxConcurrency: 1})
	if result.ExitCode != 1 || len(result.Results) != 3 || len(result.Errors) != 0 {
		t.Fatalf("Run() results/errors/code = %d/%d/%d", len(result.Results), len(result.Errors), result.ExitCode)
	}
	for index := 0; index < 2; index++ {
		row := result.Results[index]
		if row.DetectionStatus != StatusMatched || row.AlertValidity != "active" ||
			row.LocationIndex != index+1 || row.MatchedLines != "L2" || row.ResolvedRef != sha {
			t.Errorf("location result %d = %+v", index+1, row)
		}
		if strings.Contains(fmt.Sprint(row), token) {
			t.Errorf("result leaked a matched secret: %+v", row)
		}
	}
	if result.Results[2].DetectionStatus != StatusNotScanned || result.Results[2].LocationIndex != 3 {
		t.Errorf("unsupported location result = %+v", result.Results[2])
	}
}

func TestEngineDoesNotTreatLocalAlertLocationMatchAsGitHubValidity(t *testing.T) {
	start, end := 1, 1
	api := &fakeGitHubAPI{
		content:   []byte(testGitHubToken() + "\n"),
		alert:     AlertMetadata{Validity: "inactive"},
		locations: []AlertLocation{{Type: "commit", CommitSHA: strings.Repeat("e", 40), Path: "file.txt", StartLine: &start, EndLine: &end}},
	}
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/security/secret-scanning/10",
	}}, VerifyOptions{MaxConcurrency: 1})
	if result.ExitCode != 0 || len(result.Results) != 1 {
		t.Fatalf("Run() results/code = %d/%d", len(result.Results), result.ExitCode)
	}
	row := result.Results[0]
	if row.DetectionStatus != StatusMatched || row.AlertValidity != "inactive" || row.VerificationStatus != "not_requested" {
		t.Fatalf("local match changed GitHub validity or verification status: %+v", row)
	}
}

func TestEnginePreservesLocationsWhenAlertPaginationFails(t *testing.T) {
	start, end := 1, 1
	sha := strings.Repeat("d", 40)
	api := &fakeGitHubAPI{
		content:        []byte("ordinary text\n"),
		alert:          AlertMetadata{Validity: "active"},
		locations:      []AlertLocation{{Type: "commit", CommitSHA: sha, Path: "file.txt", StartLine: &start, EndLine: &end}},
		locationsErr:   &APIError{StatusCode: 429, RateLimited: true},
		locationStatus: http.StatusTooManyRequests,
	}
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/security/secret-scanning/8",
	}}, VerifyOptions{MaxConcurrency: 1})
	if result.ExitCode != 3 || len(result.Results) != 2 || len(result.Errors) != 1 {
		t.Fatalf("Run() results/errors/code = %d/%d/%d", len(result.Results), len(result.Errors), result.ExitCode)
	}
	if result.Results[0].AlertValidity != "active" {
		t.Fatalf("partial result lost active alert validity: %+v", result.Results[0])
	}
	if result.Results[0].DetectionStatus != StatusNoMatch || result.Results[1].DetectionStatus != StatusRateLimited {
		t.Fatalf("partial results = %+v", result.Results)
	}
}

func TestEngineDoesNotScanAlertLocationsWithoutUsableCoordinates(t *testing.T) {
	api := &fakeGitHubAPI{
		alert:     AlertMetadata{Validity: "inactive"},
		locations: []AlertLocation{{Type: "commit", CommitSHA: "short", Path: "../file"}},
	}
	result := engineForTest(api).Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/security/secret-scanning/9",
	}}, VerifyOptions{MaxConcurrency: 1})
	if len(result.Results) != 1 || result.Results[0].DetectionStatus != StatusNotScanned || len(api.files) != 0 {
		t.Fatalf("Run() = %+v, file requests = %v", result, api.files)
	}
}

func TestSelectLinesAppliesContextAndValidatesBounds(t *testing.T) {
	content := []byte("one\r\ntwo\r\nthree\n")
	start, fragment, ok := selectLines(content, 2, 2, 1, false)
	if !ok || start != 1 || fragment != "one\ntwo\nthree" {
		t.Fatalf("selectLines() = %d, %q, %t", start, fragment, ok)
	}
	if _, _, ok := selectLines(content, 2, 4, 1, false); ok {
		t.Fatal("out-of-range selection unexpectedly succeeded")
	}
	if _, fragment, ok := selectLines(content, 2, 2, 0, true); !ok || fragment != "one\ntwo\nthree" {
		t.Fatalf("whole-file selection = %q, %t", fragment, ok)
	}
}

func TestValidateOptionsAcceptsVerificationAndFileOutput(t *testing.T) {
	base := VerifyOptions{OutputFormat: "table", MaxConcurrency: 4}
	urls := []string{"https://github.com/owner/repo/blob/main/file.txt"}
	verifyHostWithoutVerification := base
	verifyHostWithoutVerification.VerifyHosts = []string{"github.com"}
	if err := ValidateOptions(verifyHostWithoutVerification, urls, "", ""); err == nil {
		t.Fatal("ValidateOptions() accepted --verify-host without --verify")
	}
	verify := base
	verify.Verify = true
	if err := ValidateOptions(verify, urls, "", ""); err != nil {
		t.Fatalf("ValidateOptions() rejected token verification: %v", err)
	}
	if err := ValidateOptions(base, urls, "", filepath.Join(t.TempDir(), "results.json")); err != nil {
		t.Fatalf("ValidateOptions() rejected a new output file: %v", err)
	}
}

func TestEngineVerifiesMatchesAndAnnouncesActualDestination(t *testing.T) {
	token := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte(token + "\n"),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	engine := engineForTest(api)
	announced := false
	engine.BeforeVerify = func(destinations []string) error {
		announced = true
		if len(destinations) != 1 || destinations[0] != "https://api.github.com/user" {
			t.Fatalf("verification destinations = %v", destinations)
		}
		return nil
	}
	engine.VerifyFindings = func(_ context.Context, findings []localscan.Finding, hosts [][]string, concurrency int) error {
		if !announced {
			t.Fatal("verification began before destination warning")
		}
		if len(findings) != 1 || len(hosts) != 1 || len(hosts[0]) != 1 || hosts[0][0] != "github.com" || concurrency != 2 {
			t.Fatalf("verification inputs = %d findings, hosts %v, concurrency %d", len(findings), hosts, concurrency)
		}
		findings[0].Validity = localscan.ValidityActive
		return nil
	}
	result := engine.Run(context.Background(), []InputRecord{{
		Index: 1,
		URL:   "https://github.com/owner/repo/blob/main/file.txt",
	}}, VerifyOptions{Verify: true, MaxConcurrency: 2})
	if result.ExitCode != 1 || len(result.Results) != 1 || result.Results[0].VerificationStatus != localscan.ValidityActive {
		t.Fatalf("Run() = %+v", result)
	}
	if strings.Contains(fmt.Sprint(result), token) {
		t.Fatal("verification result contains the detected token")
	}
}

func TestEngineSelectedVerificationHostsAndIdentity(t *testing.T) {
	for _, failHost := range []string{"", "second.example.com"} {
		t.Run("unavailable_"+failHost, func(t *testing.T) {
			token := testGitHubToken()
			engine := engineForTest(&fakeGitHubAPI{
				content: []byte(token + "\n"), refs: map[string]string{"main": strings.Repeat("a", 40)},
			})
			authenticated := make(map[string]bool)
			engine.Authenticate = func(_ context.Context, host, _ string) (*HostAuth, error) {
				if host == failHost {
					return nil, errors.New("authentication unavailable")
				}
				authenticated[host] = true
				return &HostAuth{Host: host, Token: "fake-token"}, nil
			}
			var announced []string
			engine.BeforeVerify = func(destinations []string) error {
				announced = destinations
				return nil
			}
			verified := false
			engine.VerifyFindings = func(_ context.Context, findings []localscan.Finding, hosts [][]string, _ int) error {
				verified = true
				if !authenticated["first.example.com"] || !authenticated["second.example.com"] ||
					len(hosts) != 1 || len(hosts[0]) != 2 || hosts[0][0] != "first.example.com" || hosts[0][1] != "second.example.com" {
					t.Fatal("verification began without authenticating every selected host, or added another host")
				}
				findings[0].Validity = localscan.ValidityActive
				findings[0].Verification = []localscan.TokenVerification{
					{Endpoint: announced[0], Validity: localscan.ValidityActive, GitHubUser: &localscan.GitHubUser{Login: "example-user", ID: 123, Type: "User"}},
					{Endpoint: announced[1], Validity: localscan.ValidityInactive},
				}
				return nil
			}
			result := engine.Run(context.Background(), []InputRecord{{
				Index: 1, URL: "https://github.com/example/repo/blob/main/file.txt",
			}}, VerifyOptions{Verify: true, VerifyHosts: []string{"first.example.com", "second.example.com"}, MaxConcurrency: 1})
			if len(announced) != 2 || announced[0] != "https://first.example.com/api/v3/user" || announced[1] != "https://second.example.com/api/v3/user" {
				t.Fatalf("notice includes an unselected endpoint or omits a selected endpoint: %v", announced)
			}
			if failHost != "" {
				if verified || result.ExitCode != 3 {
					t.Fatal("verification proceeded despite an unavailable selected host")
				}
				return
			}
			if !verified || result.ExitCode != 1 || len(result.Results) != 1 ||
				len(result.Results[0].Verification) != 2 || result.Results[0].Verification[0].GitHubUser.Login != "example-user" {
				t.Fatalf("identity or endpoint results were not propagated: %+v", result)
			}
			data, err := json.Marshal(result)
			if err != nil || strings.Contains(string(data), token) {
				t.Fatal("URL verification exposed a detected token")
			}
		})
	}
}

func TestEngineKeepsCompletedVerificationResultsWhenCancelled(t *testing.T) {
	token := testGitHubToken()
	api := &fakeGitHubAPI{
		content: []byte(token + "\n"),
		refs:    map[string]string{"main": strings.Repeat("f", 40)},
	}
	engine := engineForTest(api)
	engine.VerifyFindings = func(_ context.Context, findings []localscan.Finding, _ [][]string, _ int) error {
		findings[0].Validity = localscan.ValidityActive
		findings[1].Validity = localscan.ValidityUnknown
		findings[1].VerificationInterrupted = true
		return context.Canceled
	}
	result := engine.Run(context.Background(), []InputRecord{
		{Index: 1, URL: "https://github.com/owner/repo/blob/main/file.txt"},
		{Index: 2, URL: "https://github.com/owner/repo/blob/main/file.txt"},
	}, VerifyOptions{Verify: true, MaxConcurrency: 2})
	if result.ExitCode != 3 || len(result.Results) != 2 || len(result.Errors) != 1 {
		t.Fatalf("Run() result/errors/code = %d/%d/%d", len(result.Results), len(result.Errors), result.ExitCode)
	}
	if result.Results[0].VerificationStatus != localscan.ValidityActive ||
		result.Results[1].VerificationStatus != localscan.ValidityUnknown ||
		result.Results[1].Detail != "token verification was interrupted" ||
		result.Errors[0].InputIndex != 2 {
		t.Fatalf("cancellation did not preserve completed status: %+v", result)
	}
}

func TestEngineUnityPackagePasswordSkipsGenericInRangeAndWholeFile(t *testing.T) {
	const value = "Q7m2X9k4L8p3V6t1Zr5W"
	api := &fakeGitHubAPI{
		content: []byte("%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n--- !u!129 &1\nPlayerSettings:\n" +
			"  psp2PackagePassword: " + value + "\n  password: " + value + "\n"),
		refs: map[string]string{"main": strings.Repeat("a", 40)},
	}
	records := []InputRecord{{Index: 1, URL: "https://github.com/example/repo/blob/main/client/ProjectSettings/ProjectSettings.asset#L5"}}
	opts := VerifyOptions{MaxConcurrency: 1}
	engine := engineForTest(api)
	selected := engine.Run(context.Background(), records, opts)
	if len(selected.Results) != 1 || selected.Results[0].PatternID != "" {
		t.Fatal("package password field should not produce a generic finding for its line")
	}
	opts.WholeFile = true
	whole := engine.Run(context.Background(), records, opts)
	if len(whole.Results) != 1 || whole.Results[0].PatternID != "generic_api_key" || whole.Results[0].MatchedLines != "L6" {
		t.Fatal("whole-file scan should report only the password field")
	}
}

func TestEngineRedactsCopiedFieldsAgainstDetectedLiterals(t *testing.T) {
	secret := "p9Q!$literal"
	api := &fakeGitHubAPI{
		content: []byte(`{"password":"` + secret + `"}`),
		refs:    map[string]string{"main": strings.Repeat("a", 40)},
	}
	engine := engineForTest(api)
	records := []InputRecord{
		{Index: 1, URL: "https://github.com/example/repo/blob/main/config.json", Fields: map[string]interface{}{
			"note": secret, "excerpt": "password: '" + secret + "'", "owner": "team-a",
		}},
		{Index: 2, URL: "https://github.com/example/repo/blob/main/other.json", Fields: map[string]interface{}{"note": "see " + secret}},
	}
	result := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 2})
	if len(result.Results) < 2 || result.Results[0].DetectionStatus != StatusMatched {
		t.Fatalf("result = %+v", result)
	}
	for _, row := range result.Results {
		encoded, err := json.Marshal(row.InputFields)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("copied input leaked a detected secret: %s", encoded)
		}
	}
	if result.Results[0].InputFields["owner"] != "team-a" {
		t.Fatalf("unrelated field was redacted: %+v", result.Results[0].InputFields)
	}
}
