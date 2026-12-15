package urlverify

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

func testAPI(server *httptest.Server) *githubAPI {
	host := strings.TrimPrefix(server.URL, "https://")
	client := *server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &githubAPI{
		apiHost: host,
		apiPath: "/api/v3",
		token:   "dummy-token",
		client:  &client,
		files:   make(map[string]*fileCacheEntry),
	}
}

func TestGitHubAPIRepositoryStatus(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/example/active":
			_, _ = fmt.Fprint(writer, `{"archived":false}`)
		case "/api/v3/repos/example/archive":
			_, _ = fmt.Fprint(writer, `{"archived":true}`)
		case "/api/v3/repos/example/invalid":
			_, _ = fmt.Fprint(writer, `{}`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	for _, tc := range []struct {
		repo              string
		archived, wantErr bool
		code              int
	}{
		{"active", false, false, 200}, {"archive", true, false, 200},
		{"invalid", false, true, 200}, {"missing", false, true, 404},
	} {
		archived, code, err := testAPI(server).GetRepository(context.Background(), "example", tc.repo)
		if archived != tc.archived || code != tc.code || (err != nil) != tc.wantErr {
			t.Errorf("%s: %v, %d, %v", tc.repo, archived, code, err)
		}
	}
}

func TestGitHubAPIResolutionReportsFailureStage(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "/heads/") {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = fmt.Fprint(writer, "sensitive response text")
	}))
	defer server.Close()
	_, found, status, err := testAPI(server).ResolveCommit(context.Background(), "example", "repo", "main")
	var staged *stageError
	if found || status != http.StatusUnprocessableEntity || !errors.As(err, &staged) ||
		staged.stage != "tag_ref" || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("resolution = found %v, status %d, error %v", found, status, err)
	}
}

func TestGitHubAPIReadsAlertMetadataWithoutRetainingSecret(t *testing.T) {
	secret := testGitHubToken()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v3/repos/owner/repo/secret-scanning/alerts/7" {
			t.Errorf("alert path = %q", request.URL.Path)
		}
		_, _ = fmt.Fprintf(writer, `{"validity":"active","secret":%q}`, secret)
	}))
	defer server.Close()

	metadata, status, err := testAPI(server).GetSecretScanningAlert(context.Background(), "owner", "repo", 7)
	if err != nil || status != http.StatusOK || metadata.Validity != "active" {
		t.Fatalf("GetSecretScanningAlert() = %+v, %d, %v", metadata, status, err)
	}
	if strings.Contains(fmt.Sprint(metadata), secret) {
		t.Fatal("alert metadata retained the secret field")
	}
}

func TestGitHubAPIAllowListsAlertValidity(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/owner/repo/secret-scanning/alerts/7":
			_, _ = fmt.Fprint(writer, `{"validity":"unknown"}`)
		case "/api/v3/repos/owner/repo/secret-scanning/alerts/8":
			_, _ = fmt.Fprint(writer, `{"validity":"unexpected-value"}`)
		case "/api/v3/repos/owner/repo/secret-scanning/alerts/9":
			_, _ = fmt.Fprint(writer, `{}`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	for _, test := range []struct {
		number int
		want   string
	}{
		{number: 7, want: "unknown"},
		{number: 8, want: "unknown"},
		{number: 9, want: ""},
	} {
		metadata, _, err := testAPI(server).GetSecretScanningAlert(context.Background(), "owner", "repo", test.number)
		if err != nil || metadata.Validity != test.want {
			t.Errorf("GetSecretScanningAlert(%d) = %+v, %v; want validity %q", test.number, metadata, err, test.want)
		}
	}
}

func TestGitHubAPIListsAllAlertLocationPages(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.URL.Path != "/api/v3/repos/owner/repo/secret-scanning/alerts/7/locations" ||
			request.URL.Query().Get("per_page") != fmt.Sprint(alertLocationsPageSize) {
			t.Errorf("location request = %s?%s", request.URL.Path, request.URL.RawQuery)
		}
		switch request.URL.Query().Get("page") {
		case "1":
			_, _ = fmt.Fprint(writer, "[")
			for index := range alertLocationsPageSize {
				if index > 0 {
					_, _ = fmt.Fprint(writer, ",")
				}
				_, _ = fmt.Fprint(writer, `{"type":"commit","details":{"commit_sha":"`+strings.Repeat("a", 40)+`","path":"file.txt","start_line":1,"end_line":2}}`)
			}
			_, _ = fmt.Fprint(writer, "]")
		case "2":
			_, _ = fmt.Fprint(writer, `[{"type":"issue_body","details":{}}]`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	locations, status, err := testAPI(server).ListSecretScanningAlertLocations(context.Background(), "owner", "repo", 7)
	if err != nil || status != http.StatusOK || len(locations) != alertLocationsPageSize+1 || requests.Load() != 2 {
		t.Fatalf("ListSecretScanningAlertLocations() = %d locations, %d requests, status %d, err %v",
			len(locations), requests.Load(), status, err)
	}
	if locations[0].CommitSHA != strings.Repeat("a", 40) || locations[0].StartLine == nil || *locations[0].StartLine != 1 {
		t.Fatalf("first location = %+v", locations[0])
	}
}

func TestGitHubAPIKeepsPartialAlertLocationsOnPageFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("page") == "1" {
			_, _ = fmt.Fprint(writer, "[")
			for index := range alertLocationsPageSize {
				if index > 0 {
					_, _ = fmt.Fprint(writer, ",")
				}
				_, _ = fmt.Fprint(writer, `{"type":"issue_body","details":{}}`)
			}
			_, _ = fmt.Fprint(writer, "]")
			return
		}
		writer.Header().Set("X-RateLimit-Remaining", "0")
		writer.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(writer, testGitHubToken())
	}))
	defer server.Close()

	locations, status, err := testAPI(server).ListSecretScanningAlertLocations(context.Background(), "owner", "repo", 7)
	if len(locations) != alertLocationsPageSize || status != http.StatusForbidden {
		t.Fatalf("partial locations/status = %d/%d", len(locations), status)
	}
	if err == nil || strings.Contains(err.Error(), testGitHubToken()) {
		t.Fatalf("page failure = %v, want safe error", err)
	}
	if apiFailureStatus(err) != StatusRateLimited {
		t.Fatalf("page failure status = %q, want rate_limited", apiFailureStatus(err))
	}
}

func TestGitHubAPIRejectsNullAlertResponses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = fmt.Fprint(writer, "null")
	}))
	defer server.Close()
	api := testAPI(server)

	if _, _, err := api.GetSecretScanningAlert(context.Background(), "owner", "repo", 7); err == nil {
		t.Fatal("null alert response was accepted")
	}
	if _, _, err := api.ListSecretScanningAlertLocations(context.Background(), "owner", "repo", 7); err == nil {
		t.Fatal("null locations response was accepted")
	}
}

func TestGitHubAPIResolvesBranchTagAndRejectsAmbiguousRef(t *testing.T) {
	var branchRequests, tagRequests atomic.Int32
	branchSHA := strings.Repeat("a", 40)
	tagSHA := strings.Repeat("b", 40)
	commitSHA := strings.Repeat("c", 40)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/owner/repo/git/ref/heads/main":
			branchRequests.Add(1)
			_, _ = fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, branchSHA)
		case "/api/v3/repos/owner/repo/git/ref/tags/main":
			tagRequests.Add(1)
			_, _ = fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"tag"}}`, tagSHA)
		case "/api/v3/repos/owner/repo/git/tags/" + tagSHA:
			_, _ = fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, commitSHA)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	api := testAPI(server)
	if _, found, _, err := api.ResolveCommit(context.Background(), "owner", "repo", "main"); err == nil || found {
		t.Fatal("same-named branch and tag should be reported as ambiguous")
	}
	if branchRequests.Load() != 1 || tagRequests.Load() != 1 {
		t.Fatalf("branch/tag requests = %d/%d", branchRequests.Load(), tagRequests.Load())
	}
}

func TestGitHubAPIResolvesAnnotatedTagToCommit(t *testing.T) {
	tagSHA := strings.Repeat("d", 40)
	commitSHA := strings.Repeat("e", 40)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/owner/repo/git/ref/heads/v1":
			http.NotFound(writer, request)
		case "/api/v3/repos/owner/repo/git/ref/tags/v1":
			_, _ = fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"tag"}}`, tagSHA)
		case "/api/v3/repos/owner/repo/git/tags/" + tagSHA:
			_, _ = fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, commitSHA)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	sha, found, status, err := testAPI(server).ResolveCommit(context.Background(), "owner", "repo", "v1")
	if err != nil || !found || status != http.StatusOK || sha != commitSHA {
		t.Fatalf("ResolveCommit() = %q, %t, %d, %v", sha, found, status, err)
	}
}

func TestGitHubAPIReadsAndDeduplicatesFileContent(t *testing.T) {
	content := []byte("example content\n")
	encoded := base64.StdEncoding.EncodeToString(content)
	var requests atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		startOnce.Do(func() { close(started) })
		<-release
		if request.URL.EscapedPath() != "/api/v3/repos/owner/repo/contents/dir/space%20file.txt" {
			t.Errorf("escaped path = %q", request.URL.EscapedPath())
		}
		if request.URL.Query().Get("ref") != strings.Repeat("a", 40) {
			t.Errorf("ref query = %q", request.URL.Query().Get("ref"))
		}
		if request.Header.Get("Authorization") != "Bearer dummy-token" {
			t.Errorf("Authorization header was not host-scoped bearer auth")
		}
		_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"base64","size":%d,"content":%q}`, len(content), encoded)
	}))
	defer server.Close()

	api := testAPI(server)
	var group sync.WaitGroup
	errorsFound := make(chan error, 2)
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			got, status, err := api.GetFileContent(context.Background(), "owner", "repo", strings.Repeat("a", 40), "dir/space file.txt")
			if err != nil || status != http.StatusOK || string(got) != string(content) {
				errorsFound <- fmt.Errorf("GetFileContent() = %q, %d, %v", got, status, err)
			}
		}()
	}
	<-started
	close(release)
	group.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Error(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("file API request count = %d, want one", requests.Load())
	}
}

func TestGitHubAPIReadsLargeRawText(t *testing.T) {
	for _, size := range []int{(1 << 20) + 1, maxFileBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			content := bytes.Repeat([]byte("a"), size)
			blobSHA := plumbing.ComputeHash(plumbing.BlobObject, content).String()
			commitSHA := strings.Repeat("a", 40)
			var metadataRequests, rawRequests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.EscapedPath() != "/api/v3/repos/owner/repo/contents/dir/space%20file.json" ||
					request.URL.Query().Get("ref") != commitSHA {
					t.Errorf("unexpected raw content coordinates: %s", request.URL.String())
				}
				if request.Header.Get("Authorization") != "Bearer dummy-token" {
					t.Error("authorization was not sent to the configured API host")
				}
				switch request.Header.Get("Accept") {
				case "application/vnd.github+json":
					metadataRequests.Add(1)
					_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q,"content":""}`, size, blobSHA)
				case "application/vnd.github.raw+json":
					rawRequests.Add(1)
					_, _ = writer.Write(content)
				default:
					t.Errorf("unexpected media type: %q", request.Header.Get("Accept"))
					http.Error(writer, "unexpected media type", http.StatusBadRequest)
				}
			}))
			defer server.Close()

			api := testAPI(server)
			for range 2 {
				got, status, err := api.GetFileContent(context.Background(), "owner", "repo", commitSHA, "dir/space file.json")
				if err != nil || status != http.StatusOK || !bytes.Equal(got, content) {
					t.Fatalf("GetFileContent() length/status/error = %d/%d/%v", len(got), status, err)
				}
			}
			if metadataRequests.Load() != 1 || rawRequests.Load() != 1 {
				t.Fatalf("metadata/raw requests = %d/%d, want 1/1", metadataRequests.Load(), rawRequests.Load())
			}
		})
	}
}

func TestEngineScansSelectedLinesOfLargeRawJSON(t *testing.T) {
	commitSHA := strings.Repeat("a", 40)
	content := []byte("{\n\"padding\":\"" + strings.Repeat("a", (1<<20)+1) +
		"\",\n\"token\":\"" + testGitHubToken() + "\"\n}\n")
	blobSHA := plumbing.ComputeHash(plumbing.BlobObject, content).String()
	var metadataRequests, rawRequests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/owner/repo/git/ref/heads/" + commitSHA,
			"/api/v3/repos/owner/repo/git/ref/tags/" + commitSHA:
			http.NotFound(writer, request)
		case "/api/v3/repos/owner/repo/commits/" + commitSHA:
			_, _ = fmt.Fprintf(writer, `{"sha":%q}`, commitSHA)
		case "/api/v3/repos/owner/repo/contents/data.json":
			if request.URL.Query().Get("ref") != commitSHA {
				t.Error("content request was not pinned to the requested commit")
			}
			switch request.Header.Get("Accept") {
			case "application/vnd.github+json":
				metadataRequests.Add(1)
				_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q}`, len(content), blobSHA)
			case "application/vnd.github.raw+json":
				rawRequests.Add(1)
				_, _ = writer.Write(content)
			default:
				http.Error(writer, "unexpected media type", http.StatusBadRequest)
			}
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	api := testAPI(server)
	engine := engineForTest(api)
	baseURL := "https://github.com/owner/repo/blob/" + commitSHA + "/data.json"
	result := engine.Run(context.Background(), []InputRecord{
		{Index: 1, URL: baseURL + "#L3"},
		{Index: 2, URL: baseURL + "#L4"},
	}, VerifyOptions{MaxConcurrency: 2})
	if result.ExitCode != 0 || len(result.Results) != 2 {
		t.Fatalf("scan exit/result count = %d/%d", result.ExitCode, len(result.Results))
	}
	if row := result.Results[0]; row.DetectionStatus != StatusMatched ||
		row.PatternID != "github_personal_access_token" || row.MatchedLines != "L3" ||
		row.StructuredStatus != "decoded" || row.ResolvedRef != commitSHA {
		t.Fatalf("selected token line was not scanned correctly: %+v", row)
	}
	if row := result.Results[1]; row.DetectionStatus != StatusNoMatch ||
		row.StructuredStatus != "decoded" || row.ResolvedRef != commitSHA {
		t.Fatalf("unrelated line was not scanned correctly: %+v", row)
	}
	if metadataRequests.Load() != 1 || rawRequests.Load() != 1 {
		t.Fatalf("metadata/raw requests = %d/%d, want 1/1", metadataRequests.Load(), rawRequests.Load())
	}
}

func TestGitHubAPIRawContentFailures(t *testing.T) {
	plain := []byte("safe test content\n")
	blobSHA := plumbing.ComputeHash(plumbing.BlobObject, plain).String()
	lfs := []byte("version https://git-lfs.github.com/spec/v1\n")
	tests := []struct {
		name       string
		size       int
		sha        string
		raw        []byte
		wantRaw    bool
		wantTooBig bool
	}{
		{"declared too large", maxFileBytes + 1, blobSHA, plain, false, true},
		{"missing blob id", len(plain), "", plain, false, false},
		{"wrong blob id", len(plain), strings.Repeat("0", 40), plain, true, false},
		{"wrong size", len(plain) + 1, blobSHA, plain, true, false},
		{"response too large", len(plain), blobSHA, bytes.Repeat([]byte("a"), maxFileBytes+1), true, true},
		{"git lfs", len(lfs), plumbing.ComputeHash(plumbing.BlobObject, lfs).String(), lfs, true, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var metadataRequests, rawRequests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch request.Header.Get("Accept") {
				case "application/vnd.github+json":
					metadataRequests.Add(1)
					_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q,"content":""}`, test.size, test.sha)
				case "application/vnd.github.raw+json":
					rawRequests.Add(1)
					_, _ = writer.Write(test.raw)
				default:
					http.Error(writer, "unexpected media type", http.StatusBadRequest)
				}
			}))
			defer server.Close()

			api := testAPI(server)
			for range 2 {
				got, status, err := api.GetFileContent(context.Background(), "owner", "repo", strings.Repeat("a", 40), "file")
				if status != http.StatusOK || !errors.Is(err, errUnsupportedContent) || len(got) != 0 {
					t.Fatalf("GetFileContent() length/status/error = %d/%d/%v", len(got), status, err)
				}
				if errors.Is(err, errFileTooLarge) != test.wantTooBig {
					t.Fatalf("too-large classification = %v, error %v", test.wantTooBig, err)
				}
				if test.wantTooBig && safeAPIError(err) != "file exceeds the supported size limit" {
					t.Fatalf("size error was not described correctly: %s", safeAPIError(err))
				}
			}
			expectedRaw := int32(0)
			if test.wantRaw {
				expectedRaw = 2
			}
			if metadataRequests.Load() != 2 || rawRequests.Load() != expectedRaw {
				t.Fatalf("metadata/raw requests = %d/%d, want 2/%d", metadataRequests.Load(), rawRequests.Load(), expectedRaw)
			}
		})
	}
}

func TestGitHubAPIPKCS12Classification(t *testing.T) {
	pfx := testCertificatePFX(t)
	commitSHA := strings.Repeat("a", 40)
	blobSHA := plumbing.ComputeHash(plumbing.BlobObject, pfx).String()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v3/repos/example/repo/commits/" + commitSHA:
			_, _ = fmt.Fprintf(writer, `{"sha":%q}`, commitSHA)
		case "/api/v3/repos/example/repo/contents/identity.bin":
			_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"base64","size":%d,"content":%q}`,
				len(pfx), base64.StdEncoding.EncodeToString(pfx))
		case "/api/v3/repos/example/repo/contents/identity.pfx":
			if request.Header.Get("Accept") == "application/vnd.github.raw+json" {
				_, _ = writer.Write(pfx)
			} else {
				_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q}`, len(pfx), blobSHA)
			}
		case "/api/v3/repos/example/repo/secret-scanning/alerts/1":
			_, _ = fmt.Fprint(writer, `{"validity":"inactive"}`)
		case "/api/v3/repos/example/repo/secret-scanning/alerts/1/locations":
			_, _ = fmt.Fprintf(writer, `[{"type":"commit","details":{"commit_sha":%q,"path":"identity.pfx","start_line":1,"end_line":1}}]`, commitSHA)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	engine := engineForTest(testAPI(server))
	engine.BeforeVerify = func([]string) error {
		t.Error("format classification must not announce a provider request")
		return errors.New("unexpected provider request")
	}
	engine.VerifyFindings = func(context.Context, []localscan.Finding, [][]string, int) error {
		t.Error("format classification must not call a provider verifier")
		return errors.New("unexpected provider request")
	}
	result := engine.Run(context.Background(), []InputRecord{
		{Index: 1, URL: "https://github.com/example/repo/blob/" + commitSHA + "/identity.bin#L99"},
		{Index: 2, URL: "https://github.com/example/repo/security/secret-scanning/1"},
	}, VerifyOptions{MaxConcurrency: 2, Verify: true, FingerprintMethod: FingerprintSHA256})
	if result.ExitCode != 0 || len(result.Errors) != 0 || len(result.Results) != 2 {
		t.Fatalf("PKCS#12 scan failed: %+v", result)
	}
	for _, row := range result.Results {
		want, _, _ := (&Fingerprinter{method: FingerprintSHA256}).Calculate(blobSHA)
		if row.ContentFormat != "pkcs12" || row.ResourceStatus != "content_classified" ||
			row.DetectionStatus != StatusMatched || row.VerificationStatus != "unsupported" ||
			row.Fingerprint != want || row.FingerprintBasis != "file" || row.MatchedLines != "" || row.PatternID != "pkcs12_file" {
			t.Fatalf("unexpected PKCS#12 file finding: %+v", row)
		}
	}
	if blob, alert := result.Results[0], result.Results[1]; blob.RequestedLines != "L99" ||
		alert.LocationIndex != 1 || alert.RequestedLines != "L1-L1" || alert.AlertValidity != "inactive" {
		t.Fatalf("PKCS#12 classification lost location information: %+v", result.Results)
	}
}

func TestGitHubAPIRawFailureDoesNotFollowRedirectOrExposeBody(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Store(true)
	}))
	defer target.Close()
	sensitive := testGitHubToken()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Accept") == "application/vnd.github+json" {
			_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q,"content":""}`,
				len(sensitive), plumbing.ComputeHash(plumbing.BlobObject, []byte(sensitive)).String())
			return
		}
		writer.Header().Set("Location", target.URL+"/collect")
		writer.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(writer, sensitive)
	}))
	defer server.Close()

	api := testAPI(server)
	got, status, err := api.GetFileContent(context.Background(), "owner", "repo", strings.Repeat("a", 40), "file")
	if status != http.StatusFound || err == nil || len(got) != 0 || redirected.Load() || strings.Contains(err.Error(), sensitive) {
		t.Fatalf("raw redirect length/status/error/redirected = %d/%d/%v/%t", len(got), status, err, redirected.Load())
	}
}

func TestGitHubAPIRawPartialResponseIsNotCached(t *testing.T) {
	const partial = "PARTIAL_SECRET_RESPONSE"
	content := []byte(partial + strings.Repeat("a", 80))
	blobSHA := plumbing.ComputeHash(plumbing.BlobObject, content).String()
	var metadataRequests, rawRequests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Accept") == "application/vnd.github+json" {
			metadataRequests.Add(1)
			_, _ = fmt.Fprintf(writer, `{"type":"file","encoding":"none","size":%d,"sha":%q}`, len(content), blobSHA)
			return
		}
		rawRequests.Add(1)
		writer.Header().Set("Content-Length", fmt.Sprint(len(content)))
		_, _ = io.WriteString(writer, partial)
	}))
	defer server.Close()

	api := testAPI(server)
	for range 2 {
		got, status, err := api.GetFileContent(context.Background(), "owner", "repo", strings.Repeat("a", 40), "file")
		if status != http.StatusOK || err == nil || len(got) != 0 || strings.Contains(err.Error(), partial) {
			t.Fatalf("partial response length/status/error = %d/%d/%v", len(got), status, err)
		}
	}
	if metadataRequests.Load() != 2 || rawRequests.Load() != 2 {
		t.Fatalf("metadata/raw requests = %d/%d, want 2/2", metadataRequests.Load(), rawRequests.Load())
	}
}

func TestGitHubAPIRejectsUnsupportedFileContent(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "git lfs",
			body: fmt.Sprintf(`{"type":"file","encoding":"base64","size":%d,"content":%q}`,
				len("version https://git-lfs.github.com/spec/v1\r\n"), base64.StdEncoding.EncodeToString([]byte("version https://git-lfs.github.com/spec/v1\r\n"))),
		},
		{
			name: "size limit",
			body: fmt.Sprintf(`{"type":"file","encoding":"base64","size":%d,"content":""}`, maxFileBytes+1),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(writer, test.body)
			}))
			defer server.Close()
			api := testAPI(server)
			_, status, err := api.GetFileContent(context.Background(), "owner", "repo", strings.Repeat("a", 40), "file")
			if status != http.StatusOK || !errors.Is(err, errUnsupportedContent) {
				t.Fatalf("GetFileContent() status/error = %d/%v", status, err)
			}
		})
	}
}

func TestGitHubAPIDoesNotFollowRedirectsOrExposeErrorBody(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Store(true)
	}))
	defer target.Close()
	token := "ghp_" + strings.Repeat("c", 36)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Location", target.URL+"/collect")
		writer.WriteHeader(http.StatusFound)
		_, _ = fmt.Fprint(writer, token)
	}))
	defer server.Close()

	api := testAPI(server)
	_, err := api.getJSON(context.Background(), []string{"repos", "owner", "repo"}, nil, &map[string]interface{}{})
	if err == nil {
		t.Fatal("expected redirect status error")
	}
	if redirected.Load() {
		t.Fatal("redirect target received a request")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("API response body leaked into error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("error = %#v, want HTTP 302 metadata", err)
	}
}

func TestPinnedTransportRejectsDifferentHost(t *testing.T) {
	transport := pinnedTransport{
		apiHost: "api.github.com",
		base:    http.DefaultTransport,
	}
	request, err := http.NewRequest(http.MethodGet, "https://attacker.example/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); err == nil {
		t.Fatal("pinned transport accepted an unconfigured host")
	}
}
