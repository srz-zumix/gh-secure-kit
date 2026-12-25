package localscan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

const (
	ValidityActive      = "active"
	ValidityInactive    = "inactive"
	ValidityUnknown     = "unknown"
	ValidityUnsupported = "unsupported"
)

var ValidityStatuses = []string{ValidityActive, ValidityInactive, ValidityUnknown, ValidityUnsupported}

func VerifyFindings(ctx context.Context, findings []Finding, githubHosts ...string) error {
	return verifyFindings(ctx, findings, &http.Client{Timeout: 10 * time.Second}, githubHosts...)
}

// VerifyFindingsWithHosts verifies findings against one GitHub host per finding.
func VerifyFindingsWithHosts(ctx context.Context, findings []Finding, githubHosts []string, maxConcurrency int) error {
	return verifyFindingsWithHosts(ctx, findings, &http.Client{Timeout: 10 * time.Second}, githubHosts, maxConcurrency, false)
}

// VerifyFindingsWithHostsConservative avoids inactive results from non-401 HTTP responses.
func VerifyFindingsWithHostsConservative(ctx context.Context, findings []Finding, githubHosts []string, maxConcurrency int) error {
	return verifyFindingsWithHosts(ctx, findings, &http.Client{Timeout: 10 * time.Second}, githubHosts, maxConcurrency, true)
}

// VerifyFindingsWithHostSetsConservative checks only each finding's selected GitHub hosts.
func VerifyFindingsWithHostSetsConservative(ctx context.Context, findings []Finding, githubHosts [][]string, maxConcurrency int) error {
	return verifyFindingsWithHostSets(ctx, findings, &http.Client{Timeout: 10 * time.Second}, githubHosts, maxConcurrency, true)
}

func verifyFindings(ctx context.Context, findings []Finding, client *http.Client, githubHosts ...string) error {
	if err := ValidateVerificationOptions(true, nil, githubHosts...); err != nil {
		clearVerificationFindings(findings)
		return err
	}
	if len(githubHosts) == 0 {
		githubHosts = []string{"github.com"}
	}
	hosts := make([][]string, len(findings))
	for index := range hosts {
		hosts[index] = githubHosts
	}
	return verifyFindingsWithHostSets(ctx, findings, client, hosts, 4, false)
}

func verifyFindingsWithHosts(ctx context.Context, findings []Finding, client *http.Client, githubHosts []string, maxConcurrency int, conservative bool) error {
	if len(githubHosts) != 0 && len(githubHosts) != len(findings) {
		clearVerificationFindings(findings)
		return fmt.Errorf("verification host count does not match finding count")
	}
	hosts := make([][]string, len(findings))
	for index := range hosts {
		host := "github.com"
		if len(githubHosts) != 0 && githubHosts[index] != "" {
			host = githubHosts[index]
		}
		hosts[index] = []string{host}
	}
	return verifyFindingsWithHostSets(ctx, findings, client, hosts, maxConcurrency, conservative)
}

func verifyFindingsWithHostSets(ctx context.Context, findings []Finding, client *http.Client, githubHosts [][]string, maxConcurrency int, conservative bool) error {
	defer func() {
		clearVerificationFindings(findings)
	}()
	if maxConcurrency < 1 {
		return fmt.Errorf("verification concurrency must be a positive integer")
	}
	if len(githubHosts) != len(findings) {
		return fmt.Errorf("verification host count does not match finding count")
	}
	endpoints := make([][]string, len(findings))
	for index, hosts := range githubHosts {
		if len(hosts) == 0 {
			return fmt.Errorf("each finding requires a GitHub verification host")
		}
		if err := ValidateVerificationOptions(true, nil, hosts...); err != nil {
			return err
		}
		for _, host := range hosts {
			endpoint, err := githubVerificationURL(host)
			if err != nil {
				return err
			}
			if !slices.Contains(endpoints[index], endpoint) {
				endpoints[index] = append(endpoints[index], endpoint)
			}
		}
	}
	safeClient := *client
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if safeClient.Timeout <= 0 {
		safeClient.Timeout = 10 * time.Second
	}
	type verificationKey struct {
		pattern  string
		endpoint string
		hash     [32]byte
	}
	type verificationJob struct {
		pattern  string
		endpoint string
		secret   string
		result   TokenVerification
		done     bool
	}
	jobs := make([]verificationJob, 0)
	seen := make(map[verificationKey]int)
	findingJobs := make([][]int, len(findings))
	for index := range findings {
		finding := &findings[index]
		finding.Validity = ValidityUnsupported
		finding.Verification = nil
		finding.VerificationInterrupted = false
		if finding.rawSecret == "" || finding.verificationPattern == "" {
			continue
		}
		pattern := finding.verificationPattern
		provider, supported := verificationProviders[pattern]
		if pattern != "jwt" && !supported {
			continue
		}
		var selected []string
		switch {
		case pattern == "jwt":
			selected = []string{"offline"}
		case provider.github:
			for _, githubEndpoint := range endpoints[index] {
				endpoint, err := providerVerificationEndpoint(pattern, githubEndpoint)
				if err != nil {
					return err
				}
				selected = append(selected, endpoint)
			}
		default:
			selected = []string{provider.url}
		}
		finding.Validity = ValidityUnknown
		for _, endpoint := range selected {
			key := verificationKey{pattern: pattern, endpoint: endpoint, hash: sha256.Sum256([]byte(finding.rawSecret))}
			jobIndex, ok := seen[key]
			if !ok {
				jobIndex = len(jobs)
				seen[key] = jobIndex
				jobs = append(jobs, verificationJob{
					pattern: pattern, endpoint: endpoint, secret: finding.rawSecret,
					result: TokenVerification{Endpoint: endpoint, Validity: ValidityUnknown},
				})
			}
			findingJobs[index] = append(findingJobs[index], jobIndex)
		}
	}
	defer func() {
		for index := range jobs {
			jobs[index].secret = ""
		}
	}()
	queue := make(chan int)
	var workers sync.WaitGroup
	for range min(maxConcurrency, len(jobs)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for jobIndex := range queue {
				job := &jobs[jobIndex]
				job.result = verifyTokenResultAtWithPolicy(ctx, &safeClient, job.pattern, job.secret, job.endpoint, conservative)
				job.done = ctx.Err() == nil || job.result.Validity != ValidityUnknown
				job.secret = ""
			}
		}()
	}
send:
	for jobIndex := range jobs {
		select {
		case <-ctx.Done():
			break send
		case queue <- jobIndex:
		}
	}
	close(queue)
	workers.Wait()
	for index, indices := range findingJobs {
		if len(indices) == 0 {
			continue
		}
		for _, jobIndex := range indices {
			job := &jobs[jobIndex]
			findings[index].Verification = append(findings[index].Verification, job.result)
			if ctx.Err() != nil && !job.done {
				findings[index].VerificationInterrupted = true
			}
		}
		findings[index].Validity = CombinedValidity(findings[index].Verification)
		findings[index].VerificationInterrupted = findings[index].VerificationInterrupted && findings[index].Validity == ValidityUnknown
	}

	return ctx.Err()
}

// CombinedValidity preserves unknown results unless a selected endpoint authenticates.
func CombinedValidity(results []TokenVerification) string {
	if len(results) == 0 {
		return ValidityUnsupported
	}
	allInactive := true
	for _, result := range results {
		if result.Validity == ValidityActive {
			return ValidityActive
		}
		allInactive = allInactive && result.Validity == ValidityInactive
	}
	if allInactive {
		return ValidityInactive
	}
	return ValidityUnknown
}

func clearVerificationFindings(findings []Finding) {
	for index := range findings {
		findings[index].rawSecret = ""
		findings[index].verificationPattern = ""
	}
}

func VerifyDestinations(patterns, githubHosts []string) []string {
	if len(patterns) == 0 {
		for pattern := range verificationProviders {
			patterns = append(patterns, pattern)
		}
		patterns = append(patterns, "jwt")
	}
	if len(githubHosts) == 0 {
		githubHosts = []string{"github.com"}
	}
	destinations := make(map[string]struct{})
	for _, pattern := range patterns {
		if pattern == "jwt" {
			destinations["offline JWT expiry check"] = struct{}{}
			continue
		}
		provider, ok := verificationProviders[pattern]
		if !ok {
			continue
		}
		if provider.github {
			for _, host := range githubHosts {
				githubEndpoint, err := githubVerificationURL(host)
				if err != nil {
					continue
				}
				endpoint, err := providerVerificationEndpoint(pattern, githubEndpoint)
				if err != nil {
					continue
				}
				destinations[endpoint] = struct{}{}
			}
			continue
		}
		destinations[provider.url] = struct{}{}
	}
	result := make([]string, 0, len(destinations))
	for destination := range destinations {
		result = append(result, destination)
	}
	slices.Sort(result)
	return result
}

// VerificationDestinationsForFindings returns only endpoints required by findings with secrets.
func VerificationDestinationsForFindings(findings []Finding, githubHosts [][]string) []string {
	destinations := make(map[string]struct{})
	for index := range findings {
		finding := &findings[index]
		if finding.rawSecret == "" || finding.verificationPattern == "" {
			continue
		}
		pattern := finding.verificationPattern
		if pattern == "jwt" {
			destinations["offline JWT expiry check"] = struct{}{}
			continue
		}
		provider, ok := verificationProviders[pattern]
		if !ok {
			continue
		}
		if !provider.github {
			destinations[provider.url] = struct{}{}
			continue
		}
		if index >= len(githubHosts) {
			continue
		}
		for _, host := range githubHosts[index] {
			githubEndpoint, err := githubVerificationURL(host)
			if err != nil {
				continue
			}
			endpoint, err := providerVerificationEndpoint(pattern, githubEndpoint)
			if err == nil {
				destinations[endpoint] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(destinations))
	for destination := range destinations {
		result = append(result, destination)
	}
	slices.Sort(result)
	return result
}

func providerVerificationEndpoint(pattern, githubEndpoint string) (string, error) {
	provider, ok := verificationProviders[pattern]
	if !ok {
		return "", fmt.Errorf("token verification provider is unsupported")
	}
	if !provider.github {
		return provider.url, nil
	}
	if pattern != "github_app_token" {
		return githubEndpoint, nil
	}
	parsed, err := url.Parse(githubEndpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("GitHub verification endpoint is invalid")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/user") + "/installation/repositories"
	return parsed.String(), nil
}

func verifyTokenResultAtWithPolicy(ctx context.Context, client *http.Client, pattern, secret, endpoint string, conservative bool) TokenVerification {
	result := TokenVerification{Endpoint: endpoint, Validity: ValidityUnknown}
	if ctx.Err() != nil {
		return result
	}
	if pattern == "jwt" {
		result.Validity = verifyJWTExpiry(secret, time.Now())
		return result
	}
	provider, ok := verificationProviders[pattern]
	if !ok {
		result.Validity = ValidityUnsupported
		return result
	}
	method := provider.method
	if method == "" {
		method = http.MethodGet
	}
	target := endpoint
	var body io.Reader
	if provider.webhook {
		if !slackWebhookURLPattern.MatchString(secret) {
			result.Detail = "Slack webhook URL is invalid"
			return result
		}
		// An empty JSON object has no text, so Slack rejects it without posting a message.
		target = secret
		body = strings.NewReader("{}")
	}
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		result.Detail = "authentication request could not be created"
		return result
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "gh-secure-kit-secret-verification")
	if provider.github {
		request.Header.Set("Accept", "application/vnd.github+json")
	}
	switch {
	case provider.webhook:
		request.Header.Set("Content-Type", "application/json")
	case provider.basic:
		request.SetBasicAuth(secret, "")
	default:
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	response, err := client.Do(request)
	if err != nil {
		result.Detail = "authentication request could not be completed"
		return result
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			logger.Warn("failed to close token verification response body")
		}
	}()
	if provider.github && pattern != "github_app_token" && response.StatusCode == http.StatusOK {
		result.GitHubUser = decodeGitHubUser(response.Body)
		if result.GitHubUser == nil || strings.Contains(result.GitHubUser.Login, secret) {
			result.GitHubUser = nil
			result.Detail = "GitHub user response is invalid or incomplete"
			return result
		}
	}
	result.Validity = classifyVerificationResponse(ctx, pattern, response)
	// Slack webhook inactive results come only from explicit error codes, so they are not downgraded.
	if conservative && !provider.webhook && response.StatusCode != http.StatusUnauthorized && result.Validity == ValidityInactive {
		result.Validity = ValidityUnknown
	}
	if result.Validity != ValidityActive {
		result.GitHubUser = nil
	}
	return result
}

func decodeGitHubUser(body io.Reader) *GitHubUser {
	data, err := io.ReadAll(io.LimitReader(body, 65537))
	if err != nil || len(data) > 65536 {
		return nil
	}
	var user GitHubUser
	if json.Unmarshal(data, &user) != nil || user.ID <= 0 || user.Login == "" || len(user.Login) > 100 {
		return nil
	}
	for _, char := range user.Login {
		if char != '-' && char != '_' && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
			return nil
		}
	}
	if user.Type != "" && user.Type != "User" && user.Type != "Bot" && user.Type != "Organization" {
		return nil
	}
	return &user
}

func classifyVerificationResponse(ctx context.Context, pattern string, response *http.Response) string {
	if ctx.Err() != nil {
		return ValidityUnknown
	}
	if pattern == "slack_webhook_url" {
		return classifySlackWebhookResponse(response)
	}
	if response.StatusCode == http.StatusUnauthorized {
		// SendGrid returns 401 for valid keys blocked by IP Access Management.
		if pattern == "sendgrid_api_key" {
			return ValidityUnknown
		}
		// OpenAI also returns 401 for IP allowlist and organization membership restrictions.
		if pattern == "openai_api_key" {
			var result struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) == nil &&
				result.Error.Code == "invalid_api_key" {
				return ValidityInactive
			}
			return ValidityUnknown
		}
		return ValidityInactive
	}
	if pattern == "slack_token" && response.StatusCode == http.StatusOK {
		var result struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) != nil {
			return ValidityUnknown
		}
		if result.OK {
			return ValidityActive
		}
		switch result.Error {
		// invalid_auth is also returned for valid tokens used from a disallowed IP address.
		case "token_revoked", "account_inactive", "not_authed", "legacy_custom_bots_deprecated":
			return ValidityInactive
		default:
			return ValidityUnknown
		}
	}
	if pattern == "stripe_api_key" && response.StatusCode == http.StatusForbidden {
		var result struct {
			Error struct {
				Type string `json:"type"`
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) == nil &&
			(result.Error.Type == "permission_error" || result.Error.Code == "permission_error") {
			return ValidityActive
		}
		return ValidityUnknown
	}
	if response.StatusCode == http.StatusOK {
		return ValidityActive
	}
	return ValidityUnknown
}

// classifySlackWebhookResponse maps Slack's plain-text webhook errors. A valid webhook rejects {} with no_text.
func classifySlackWebhookResponse(response *http.Response) string {
	const maxBody = 4096
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return ValidityUnknown
	}
	switch strings.TrimSpace(string(data)) {
	case "no_text":
		if response.StatusCode == http.StatusBadRequest {
			return ValidityActive
		}
	case "no_service", "no_active_hooks", "invalid_token", "no_team", "team_disabled":
		return ValidityInactive
	}
	return ValidityUnknown
}

func ValidateVerificationOptions(verify bool, excludedStatuses []string, githubHosts ...string) error {
	if len(excludedStatuses) > 0 && !verify {
		return fmt.Errorf("excluding findings by status requires verification (--verify, or --hook-verify for hooks)")
	}
	for _, status := range excludedStatuses {
		if !slices.Contains(ValidityStatuses, status) {
			return fmt.Errorf("unsupported excluded status %q, expected one of %s", status, strings.Join(ValidityStatuses, ", "))
		}
	}
	for _, host := range githubHosts {
		if !verify {
			return fmt.Errorf("a verification host requires verification (--verify, or --hook-verify for hooks)")
		}
		if host == "" {
			return fmt.Errorf("verification host must not be empty")
		}
		if _, err := githubVerificationURL(host); err != nil {
			return err
		}
	}
	return nil
}

func ExcludeFindings(findings []Finding, statuses []string) []Finding {
	return slices.DeleteFunc(findings, func(finding Finding) bool {
		return slices.Contains(statuses, finding.Validity)
	})
}
