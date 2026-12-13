package urlverify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cli/go-gh/v2/pkg/auth"
	"github.com/go-git/go-git/v5/plumbing"
)

const (
	maxAPIResponseBytes    = 2 << 20
	maxFileBytes           = 8 << 20
	maxTagDepth            = 8
	maxFileCacheBytes      = 16 << 20
	alertLocationsPageSize = 100
	maxAlertLocationPages  = 100
)

var objectIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
var commitIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
var errUnsupportedContent = errors.New("repository content is unsupported")
var errFileTooLarge = fmt.Errorf("%w: file exceeds the supported size limit", errUnsupportedContent)
var errAPIResponseTooLarge = errors.New("GitHub API response exceeds the supported size limit")
var errAmbiguousRef = errors.New("repository ref is ambiguous")
var errAlertLocationLimit = errors.New("alert location page limit exceeded")

// GitHubAPI retrieves repository content and Secret Scanning alert metadata from one fixed host.
type GitHubAPI interface {
	GetRepository(ctx context.Context, owner, repo string) (bool, int, error)
	ResolveCommit(ctx context.Context, owner, repo, ref string) (string, bool, int, error)
	GetFileContent(ctx context.Context, owner, repo, commitSHA, path string) ([]byte, int, error)
	GetSecretScanningAlert(ctx context.Context, owner, repo string, number int) (AlertMetadata, int, error)
	ListSecretScanningAlertLocations(ctx context.Context, owner, repo string, number int) ([]AlertLocation, int, error)
}

func (a *githubAPI) GetRepository(ctx context.Context, owner, repo string) (bool, int, error) {
	var response *struct {
		Archived *bool `json:"archived"`
	}
	code, err := a.getJSON(ctx, []string{"repos", owner, repo}, nil, &response)
	if err != nil {
		return false, code, err
	}
	if response == nil || response.Archived == nil {
		return false, code, fmt.Errorf("GitHub repository response is invalid")
	}
	return *response.Archived, code, nil
}

// APIError contains only safe status metadata, never a response body.
type APIError struct {
	StatusCode  int
	RateLimited bool
}

type stageError struct {
	stage string
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

func (e *APIError) Error() string {
	if e.RateLimited {
		return "GitHub API rate limit exceeded"
	}
	return "GitHub API request failed"
}

// NewGitHubAPI creates an API client pinned to the host's canonical API origin.
func NewGitHubAPI(host, token string) (GitHubAPI, error) {
	host = NormalizeHost(host)
	if host == "" || token == "" {
		return nil, fmt.Errorf("GitHub host and authentication token are required")
	}
	if !IsKnownHost(host, auth.KnownHosts()) {
		return nil, fmt.Errorf("GitHub API host is not configured in gh authentication")
	}
	apiHost := host
	apiPath := "/api/v3"
	switch {
	case host == "github.com":
		apiHost = "api.github.com"
		apiPath = ""
	case strings.HasSuffix(host, ".ghe.com"):
		// GitHub Enterprise Cloud with data residency serves its API from api.<tenant>.ghe.com.
		apiHost = "api." + host
		apiPath = ""
	}
	if strings.ContainsAny(apiHost, "/\\@?#") {
		return nil, fmt.Errorf("GitHub API host is invalid")
	}
	if _, _, err := net.SplitHostPort(apiHost); err != nil && strings.Contains(apiHost, ":") && !strings.HasPrefix(apiHost, "[") {
		return nil, fmt.Errorf("GitHub API host is invalid")
	}
	return &githubAPI{
		apiHost: apiHost,
		apiPath: apiPath,
		token:   token,
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: pinnedTransport{
				base:    http.DefaultTransport,
				apiHost: apiHost,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		files: make(map[string]*fileCacheEntry),
	}, nil
}

type githubAPI struct {
	apiHost  string
	apiPath  string
	token    string
	client   *http.Client
	fileMu   sync.Mutex
	files    map[string]*fileCacheEntry
	fileSize int
}

type fileCacheEntry struct {
	done chan struct{}
	data []byte
	err  error
	code int
}

type pinnedTransport struct {
	base    http.RoundTripper
	apiHost string
}

func (t pinnedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, t.apiHost) {
		return nil, fmt.Errorf("request target is outside the configured GitHub API host")
	}
	cloned := req.Clone(req.Context())
	cloned.Header = req.Header.Clone()
	return t.base.RoundTrip(cloned)
}

func (a *githubAPI) ResolveCommit(ctx context.Context, owner, repo, ref string) (string, bool, int, error) {
	type resolution struct {
		sha   string
		found bool
		code  int
	}
	resolutions := make([]resolution, 0, 3)

	branch, found, code, err := a.readRef(ctx, owner, repo, "heads", ref)
	if err != nil {
		return "", false, code, &stageError{stage: "branch_ref", err: err}
	}
	if found {
		resolutions = append(resolutions, resolution{sha: branch, found: true, code: code})
	}

	tag, found, code, err := a.readRef(ctx, owner, repo, "tags", ref)
	if err != nil {
		return "", false, code, &stageError{stage: "tag_ref", err: err}
	}
	if found {
		resolutions = append(resolutions, resolution{sha: tag, found: true, code: code})
	}

	if objectIDPattern.MatchString(ref) {
		var commit struct {
			SHA string `json:"sha"`
		}
		code, err = a.getJSON(ctx, []string{"repos", owner, repo, "commits", ref}, nil, &commit)
		if err == nil && commitIDPattern.MatchString(commit.SHA) {
			resolutions = append(resolutions, resolution{sha: commit.SHA, found: true, code: code})
		} else if err == nil {
			return "", false, code, &stageError{stage: "commit", err: fmt.Errorf("GitHub API response did not contain a valid commit ID")}
		} else if err != nil {
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
				return "", false, code, &stageError{stage: "commit", err: err}
			}
		}
	}

	if len(resolutions) > 1 {
		return "", false, 0, errAmbiguousRef
	}
	if len(resolutions) == 0 {
		return "", false, http.StatusNotFound, nil
	}
	return resolutions[0].sha, true, resolutions[0].code, nil
}

func (a *githubAPI) readRef(ctx context.Context, owner, repo, namespace, ref string) (string, bool, int, error) {
	refPath := append([]string{"repos", owner, repo, "git", "ref", namespace}, strings.Split(ref, "/")...)
	var result struct {
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	code, err := a.getJSON(ctx, refPath, nil, &result)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return "", false, code, nil
		}
		return "", false, code, err
	}
	sha, kind := result.Object.SHA, result.Object.Type
	for depth := 0; kind == "tag"; depth++ {
		if depth >= maxTagDepth || !commitIDPattern.MatchString(sha) {
			return "", false, code, fmt.Errorf("annotated tag chain is invalid or too deep")
		}
		var tag struct {
			Object struct {
				SHA  string `json:"sha"`
				Type string `json:"type"`
			} `json:"object"`
		}
		code, err = a.getJSON(ctx, []string{"repos", owner, repo, "git", "tags", sha}, nil, &tag)
		if err != nil {
			return "", false, code, err
		}
		sha, kind = tag.Object.SHA, tag.Object.Type
	}
	if kind != "commit" || !commitIDPattern.MatchString(sha) {
		return "", false, code, fmt.Errorf("ref does not resolve to a commit")
	}
	return sha, true, code, nil
}

func (a *githubAPI) GetFileContent(ctx context.Context, owner, repo, commitSHA, path string) ([]byte, int, error) {
	if !commitIDPattern.MatchString(commitSHA) || !validFilePath(path) {
		return nil, 0, fmt.Errorf("repository file coordinates are invalid")
	}
	key := strings.Join([]string{owner, repo, commitSHA, path}, "\x00")
	a.fileMu.Lock()
	if entry, exists := a.files[key]; exists {
		a.fileMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-entry.done:
			return append([]byte(nil), entry.data...), entry.code, entry.err
		}
	}
	entry := &fileCacheEntry{done: make(chan struct{})}
	a.files[key] = entry
	a.fileMu.Unlock()

	entry.data, entry.code, entry.err = a.fetchFile(ctx, owner, repo, commitSHA, path)
	close(entry.done)
	a.fileMu.Lock()
	if entry.err != nil || a.fileSize+len(entry.data) > maxFileCacheBytes {
		delete(a.files, key)
	} else {
		a.fileSize += len(entry.data)
	}
	a.fileMu.Unlock()
	return append([]byte(nil), entry.data...), entry.code, entry.err
}

func (a *githubAPI) GetSecretScanningAlert(ctx context.Context, owner, repo string, number int) (AlertMetadata, int, error) {
	var response *struct {
		Validity *string `json:"validity"`
	}
	code, err := a.getJSON(ctx, []string{"repos", owner, repo, "secret-scanning", "alerts", fmt.Sprint(number)}, nil, &response)
	if err != nil {
		return AlertMetadata{}, code, err
	}
	if response == nil {
		return AlertMetadata{}, code, fmt.Errorf("GitHub API response is invalid")
	}
	metadata := AlertMetadata{}
	if response.Validity != nil {
		switch *response.Validity {
		case "active", "inactive", "unknown":
			metadata.Validity = *response.Validity
		default:
			metadata.Validity = "unknown"
		}
	}
	return metadata, code, nil
}

func (a *githubAPI) ListSecretScanningAlertLocations(ctx context.Context, owner, repo string, number int) ([]AlertLocation, int, error) {
	var locations []AlertLocation
	for page := 1; page <= maxAlertLocationPages; page++ {
		query := url.Values{
			"page":     []string{fmt.Sprint(page)},
			"per_page": []string{fmt.Sprint(alertLocationsPageSize)},
		}
		var response *[]struct {
			Type    string `json:"type"`
			Details struct {
				CommitSHA string `json:"commit_sha"`
				Path      string `json:"path"`
				StartLine *int   `json:"start_line"`
				EndLine   *int   `json:"end_line"`
			} `json:"details"`
		}
		code, err := a.getJSON(ctx,
			[]string{"repos", owner, repo, "secret-scanning", "alerts", fmt.Sprint(number), "locations"},
			query, &response)
		if err != nil {
			return locations, code, err
		}
		if response == nil {
			return locations, code, fmt.Errorf("GitHub API response is invalid")
		}
		for _, location := range *response {
			locations = append(locations, AlertLocation{
				Type:      location.Type,
				CommitSHA: location.Details.CommitSHA,
				Path:      location.Details.Path,
				StartLine: location.Details.StartLine,
				EndLine:   location.Details.EndLine,
			})
		}
		if len(*response) < alertLocationsPageSize {
			return locations, code, nil
		}
	}
	return locations, 0, errAlertLocationLimit
}

func (a *githubAPI) fetchFile(ctx context.Context, owner, repo, commitSHA, path string) ([]byte, int, error) {
	query := url.Values{"ref": []string{commitSHA}}
	var content struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Size     int64  `json:"size"`
		Content  string `json:"content"`
		SHA      string `json:"sha"`
	}
	segments := []string{"repos", owner, repo, "contents", path}
	code, err := a.getJSON(ctx, segments, query, &content)
	if err != nil {
		return nil, code, err
	}
	if content.Type != "file" {
		return nil, code, fmt.Errorf("%w: content is not a regular file", errUnsupportedContent)
	}
	if content.Size < 0 {
		return nil, code, fmt.Errorf("%w: file size is invalid", errUnsupportedContent)
	}
	if content.Size > maxFileBytes {
		return nil, code, errFileTooLarge
	}

	var data []byte
	switch content.Encoding {
	case "base64":
		encoded := strings.NewReplacer("\n", "", "\r", "").Replace(content.Content)
		data, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, code, fmt.Errorf("%w: file content is incomplete or invalid", errUnsupportedContent)
		}
	case "none":
		if content.Content != "" || !commitIDPattern.MatchString(content.SHA) {
			return nil, code, fmt.Errorf("%w: file metadata is invalid", errUnsupportedContent)
		}
		data, code, err = a.getBytes(ctx, segments, query, "application/vnd.github.raw+json", maxFileBytes)
		if errors.Is(err, errAPIResponseTooLarge) {
			return nil, code, errFileTooLarge
		}
		if err != nil {
			return nil, code, err
		}
		// GitHub's blob SHA is a Git object ID, not a general-purpose content fingerprint.
		if !strings.EqualFold(plumbing.ComputeHash(plumbing.BlobObject, data).String(), content.SHA) {
			return nil, code, fmt.Errorf("%w: file content does not match its blob", errUnsupportedContent)
		}
	default:
		return nil, code, fmt.Errorf("%w: file content encoding is unsupported", errUnsupportedContent)
	}
	if int64(len(data)) != content.Size {
		return nil, code, fmt.Errorf("%w: file content is incomplete or invalid", errUnsupportedContent)
	}
	firstLine, _, _ := bytes.Cut(data, []byte{'\n'})
	if bytes.Equal(bytes.TrimSuffix(firstLine, []byte{'\r'}), []byte("version https://git-lfs.github.com/spec/v1")) {
		return nil, code, fmt.Errorf("%w: Git LFS pointer", errUnsupportedContent)
	}
	return data, code, nil
}

func (a *githubAPI) getJSON(ctx context.Context, segments []string, query url.Values, target any) (int, error) {
	body, code, err := a.getBytes(ctx, segments, query, "application/vnd.github+json", maxAPIResponseBytes)
	if err != nil {
		return code, err
	}
	if err := json.Unmarshal(body, target); err != nil {
		return code, fmt.Errorf("GitHub API response is invalid")
	}
	return code, nil
}

func (a *githubAPI) getBytes(ctx context.Context, segments []string, query url.Values, accept string, limit int64) ([]byte, int, error) {
	path, err := apiPath(a.apiPath, segments)
	if err != nil {
		return nil, 0, err
	}
	u := &url.URL{Scheme: "https", Host: a.apiHost, Path: path}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create GitHub API request")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("GitHub API request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		limited := resp.StatusCode == http.StatusTooManyRequests ||
			(resp.StatusCode == http.StatusForbidden &&
				(resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != ""))
		return nil, resp.StatusCode, &APIError{StatusCode: resp.StatusCode, RateLimited: limited}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("GitHub API response could not be read")
	}
	if int64(len(body)) > limit {
		return nil, resp.StatusCode, errAPIResponseTooLarge
	}
	return body, resp.StatusCode, nil
}

func apiPath(base string, segments []string) (string, error) {
	var escaped []string
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "\\\x00") {
			return "", fmt.Errorf("GitHub API path is invalid")
		}
		for _, part := range strings.Split(segment, "/") {
			if part == "" || part == "." || part == ".." {
				return "", fmt.Errorf("GitHub API path is invalid")
			}
			escaped = append(escaped, part)
		}
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.Join(escaped, "/"), nil
}
