package urlverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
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
	result := engine.Run(context.Background(), records, VerifyOptions{MaxConcurrency: 2, ContextLines: 1})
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
	if strings.Contains(got.InputURL, token) || strings.Contains(got.InputFields["note"].(string), token) {
		t.Fatalf("result contains a recognized secret: %+v", got)
	}
	if len(api.files) != 1 || api.files[0] != strings.Repeat("a", 40)+"/file.txt" {
		t.Fatalf("file requests = %v", api.files)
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
		alert:          AlertMetadata{Validity: "unknown"},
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

func TestValidateOptionsRejectsDeferredFeatures(t *testing.T) {
	base := VerifyOptions{OutputFormat: "table", MaxConcurrency: 4}
	urls := []string{"https://github.com/owner/repo/blob/main/file.txt"}
	for _, test := range []struct {
		name   string
		opts   VerifyOptions
		output string
	}{
		{name: "verification", opts: func() VerifyOptions { o := base; o.Verify = true; return o }()},
		{name: "verification host", opts: func() VerifyOptions { o := base; o.VerifyHost = "github.com"; return o }()},
		{name: "file output", opts: base, output: "result.json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateOptions(test.opts, urls, "", test.output); err == nil {
				t.Fatal("ValidateOptions() succeeded for a deferred feature")
			}
		})
	}
}
