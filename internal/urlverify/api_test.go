package urlverify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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

func TestGitHubAPIReadsAlertMetadataWithoutRetainingSecret(t *testing.T) {
	secret := testGitHubToken()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v3/repos/owner/repo/secret-scanning/alerts/7" {
			t.Errorf("alert path = %q", request.URL.Path)
		}
		fmt.Fprintf(writer, `{"validity":"active","secret":%q}`, secret)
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
			fmt.Fprint(writer, `{"validity":"unknown"}`)
		case "/api/v3/repos/owner/repo/secret-scanning/alerts/8":
			fmt.Fprint(writer, `{"validity":"unexpected-value"}`)
		case "/api/v3/repos/owner/repo/secret-scanning/alerts/9":
			fmt.Fprint(writer, `{}`)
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
			fmt.Fprint(writer, "[")
			for index := range alertLocationsPageSize {
				if index > 0 {
					fmt.Fprint(writer, ",")
				}
				fmt.Fprint(writer, `{"type":"commit","details":{"commit_sha":"`+strings.Repeat("a", 40)+`","path":"file.txt","start_line":1,"end_line":2}}`)
			}
			fmt.Fprint(writer, "]")
		case "2":
			fmt.Fprint(writer, `[{"type":"issue_body","details":{}}]`)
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
			fmt.Fprint(writer, "[")
			for index := range alertLocationsPageSize {
				if index > 0 {
					fmt.Fprint(writer, ",")
				}
				fmt.Fprint(writer, `{"type":"issue_body","details":{}}`)
			}
			fmt.Fprint(writer, "]")
			return
		}
		writer.Header().Set("X-RateLimit-Remaining", "0")
		writer.WriteHeader(http.StatusForbidden)
		fmt.Fprint(writer, testGitHubToken())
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
		fmt.Fprint(writer, "null")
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
			fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, branchSHA)
		case "/api/v3/repos/owner/repo/git/ref/tags/main":
			tagRequests.Add(1)
			fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"tag"}}`, tagSHA)
		case "/api/v3/repos/owner/repo/git/tags/" + tagSHA:
			fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, commitSHA)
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
			fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"tag"}}`, tagSHA)
		case "/api/v3/repos/owner/repo/git/tags/" + tagSHA:
			fmt.Fprintf(writer, `{"object":{"sha":%q,"type":"commit"}}`, commitSHA)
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
		fmt.Fprintf(writer, `{"type":"file","encoding":"base64","size":%d,"content":%q}`, len(content), encoded)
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

func TestGitHubAPIRejectsUnsupportedFileContent(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "binary",
			body: fmt.Sprintf(`{"type":"file","encoding":"base64","size":1,"content":%q}`, base64.StdEncoding.EncodeToString([]byte{0})),
		},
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
				fmt.Fprint(writer, test.body)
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
		fmt.Fprint(writer, token)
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
