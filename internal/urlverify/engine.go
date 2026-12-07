package urlverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

const (
	StatusMatched           = "matched"
	StatusNoMatch           = "no_match"
	StatusNotScanned        = "not_scanned"
	StatusFetchError        = "fetch_error"
	StatusInvalidInput      = "invalid_input"
	StatusLineOutOfRange    = "line_out_of_range"
	StatusBinaryUnsupported = "binary_or_unsupported"
	StatusRateLimited       = "rate_limited"
)

var defaultPatternIDs = []string{
	"github_personal_access_token",
	"github_fine_grained_pat",
}

var reservedInputFields = map[string]struct{}{
	"input_index": {}, "input_url": {}, "input": {}, "repository": {}, "path": {},
	"location_index": {},
	"requested_ref":  {}, "resolved_ref": {}, "requested_lines": {}, "matched_lines": {},
	"pattern_id": {}, "token_type": {}, "fingerprint": {}, "detection_status": {},
	"verification_status": {}, "detail": {}, "http_status": {}, "alert_validity": {},
	"timestamp": {},
}

// Engine processes URL records using a host-specific GitHub API client.
type Engine struct {
	Authenticate func(context.Context, string, string) (*HostAuth, error)
	NewAPI       func(string, string) (GitHubAPI, error)

	mu       sync.Mutex
	apis     map[string]*apiEntry
	sanitize *Sanitizer
}

type apiEntry struct {
	done chan struct{}
	api  GitHubAPI
	err  error
}

// NewEngine creates a URL verification engine with secure GitHub defaults.
func NewEngine() *Engine {
	return &Engine{
		Authenticate: GetHostAuth,
		NewAPI:       NewGitHubAPI,
		apis:         make(map[string]*apiEntry),
		sanitize:     NewSanitizer(),
	}
}

// ValidateOptions validates the options supported by the current check implementation.
func ValidateOptions(opts VerifyOptions, urls []string, inputFile, outputFile string) error {
	if len(urls) > 0 && inputFile != "" {
		return fmt.Errorf("--url and --input are mutually exclusive")
	}
	if len(urls) == 0 && inputFile == "" {
		return fmt.Errorf("either --url or --input is required")
	}
	if opts.OutputFormat != "table" && opts.OutputFormat != "json" && opts.OutputFormat != "jsonl" {
		return fmt.Errorf("format must be table, json, or jsonl")
	}
	if opts.ContextLines < 0 {
		return fmt.Errorf("--context must be zero or greater")
	}
	if opts.MaxConcurrency < 1 {
		return fmt.Errorf("--max-concurrency must be a positive integer")
	}
	if opts.VerifyHost != "" && !opts.Verify {
		return fmt.Errorf("--verify-host requires --verify")
	}
	if opts.Verify || opts.VerifyHost != "" {
		return fmt.Errorf("token verification is not implemented yet")
	}
	if outputFile != "" || opts.Overwrite {
		return fmt.Errorf("file output is not implemented yet")
	}
	if opts.ExcludeRepoRegex != "" {
		if _, err := regexp.Compile(opts.ExcludeRepoRegex); err != nil {
			return fmt.Errorf("--exclude-repo must be a valid regular expression")
		}
	}
	if opts.StatusFilter != "" {
		switch opts.StatusFilter {
		case "active", "inactive", "unknown", "unsupported", "not_requested", "not_applicable":
		default:
			return fmt.Errorf("--status is not a supported verification status")
		}
	}
	if _, err := buildScanner(opts.Patterns); err != nil {
		return fmt.Errorf("--pattern contains an unknown pattern ID")
	}
	return nil
}

// Run scans all records and preserves a result entry for every input, including failures.
func (e *Engine) Run(ctx context.Context, records []InputRecord, opts VerifyOptions) ProcessResult {
	e.mu.Lock()
	if e.apis == nil {
		e.apis = make(map[string]*apiEntry)
	}
	if e.sanitize == nil {
		e.sanitize = NewSanitizer()
	}
	if e.Authenticate == nil {
		e.Authenticate = GetHostAuth
	}
	if e.NewAPI == nil {
		e.NewAPI = NewGitHubAPI
	}
	e.mu.Unlock()
	scanner, err := buildScanner(opts.Patterns)
	if err != nil {
		return ProcessResult{Errors: []ErrorRecord{{Error: "invalid pattern selection"}}, ExitCode: 2}
	}
	outcomes := make([]recordOutcome, len(records))
	jobs := make(chan int)
	workers := min(opts.MaxConcurrency, len(records))
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				outcomes[index] = e.processRecord(ctx, scanner, records[index], opts)
			}
		}()
	}

send:
	for index := range records {
		select {
		case <-ctx.Done():
			break send
		case jobs <- index:
		}
	}
	close(jobs)
	group.Wait()

	var result ProcessResult
	for index := range records {
		if outcomes[index].results == nil {
			base := Result{
				InputIndex:         records[index].Index,
				InputURL:           e.sanitize.SanitizeString(records[index].URL),
				InputFields:        e.sanitize.SanitizeMap(records[index].Fields),
				VerificationStatus: "not_requested",
			}
			outcomes[index] = recordFailure(records[index], base, StatusNotScanned, "operation was cancelled", 0)
		}
	}
	for _, outcome := range outcomes {
		result.Results = append(result.Results, outcome.results...)
		result.Errors = append(result.Errors, outcome.errors...)
	}
	if ctx.Err() != nil && len(result.Errors) == 0 {
		result.Errors = append(result.Errors, ErrorRecord{Error: "operation was cancelled"})
	}
	if len(result.Errors) > 0 {
		result.ExitCode = 3
	} else if hasActiveResult(result.Results) {
		result.ExitCode = 1
	}
	return result
}

type recordOutcome struct {
	results []Result
	errors  []ErrorRecord
}

func buildScanner(selected []string) (*localscan.Scanner, error) {
	scanner, err := localscan.NewScanner(nil, true)
	if err != nil {
		return nil, err
	}
	if len(selected) == 0 {
		selected = defaultPatternIDs
	}
	enabled := make(map[string]bool, len(selected))
	for _, id := range selected {
		enabled[id] = true
	}
	found := make(map[string]bool, len(selected))
	for i := range scanner.Patterns {
		scanner.Patterns[i].Enabled = enabled[scanner.Patterns[i].ID]
		if scanner.Patterns[i].Enabled {
			found[scanner.Patterns[i].ID] = true
		}
	}
	for id := range enabled {
		if !found[id] {
			return nil, fmt.Errorf("unknown pattern")
		}
	}
	return scanner, nil
}

func (e *Engine) processRecord(ctx context.Context, scanner *localscan.Scanner, record InputRecord, opts VerifyOptions) recordOutcome {
	base := Result{
		InputIndex:         record.Index,
		InputURL:           e.sanitize.SanitizeString(record.URL),
		InputFields:        e.sanitize.SanitizeMap(record.Fields),
		VerificationStatus: "not_requested",
	}
	if record.RecordError != "" {
		return recordFailure(record, base, StatusInvalidInput, record.RecordError, 0)
	}
	for field := range record.Fields {
		if _, reserved := reservedInputFields[field]; reserved {
			return recordFailure(record, base, StatusInvalidInput, "input field conflicts with a result field", 0)
		}
	}
	parsed, err := ParseURL(record.URL)
	if err != nil {
		return recordFailure(record, base, StatusInvalidInput, "input URL is invalid", 0)
	}
	base.Repository = e.sanitize.SanitizeString(parsed.Owner + "/" + parsed.Repo)

	if opts.ExcludeRepoRegex != "" {
		matches, _ := regexp.MatchString(opts.ExcludeRepoRegex, parsed.Owner+"/"+parsed.Repo)
		if matches {
			base.DetectionStatus = StatusNotScanned
			base.Detail = "repository is excluded"
			return recordOutcome{results: []Result{base}}
		}
	}
	api, err := e.apiForHost(ctx, parsed.Host, opts.Account)
	if err != nil {
		return recordFailure(record, base, StatusFetchError, "authentication is unavailable for the input host", 0)
	}
	if parsed.Type == "alert" {
		return e.processAlert(ctx, scanner, api, record, parsed, base, opts)
	}

	return e.processBlob(ctx, scanner, api, record, parsed, base, opts)
}

func (e *Engine) processBlob(ctx context.Context, scanner *localscan.Scanner, api GitHubAPI, record InputRecord, parsed *ParsedURL, base Result, opts VerifyOptions) recordOutcome {
	var candidates []resolvedCandidate
	for split := 1; split < len(parsed.RefPath); split++ {
		ref := strings.Join(parsed.RefPath[:split], "/")
		path := strings.Join(parsed.RefPath[split:], "/")
		sha, found, status, resolveErr := api.ResolveCommit(ctx, parsed.Owner, parsed.Repo, ref)
		if resolveErr != nil {
			if errors.Is(resolveErr, errAmbiguousRef) {
				return recordFailure(record, base, StatusInvalidInput, "ref has multiple branch, tag, or commit interpretations", 0)
			}
			return recordFailure(record, base, apiFailureStatus(resolveErr), safeAPIError(resolveErr), status)
		}
		if found {
			candidates = append(candidates, resolvedCandidate{ref: ref, path: path, sha: sha})
		}
	}
	if len(candidates) != 1 {
		detail := "ref and path could not be resolved unambiguously"
		if len(candidates) == 0 {
			detail = "ref or file was not found"
			return recordFailure(record, base, StatusFetchError, detail, 404)
		}
		return recordFailure(record, base, StatusInvalidInput, detail, 0)
	}
	candidate := candidates[0]
	base.Path = e.sanitize.SanitizeString(candidate.path)
	base.RequestedRef = e.sanitize.SanitizeString(candidate.ref)
	base.ResolvedRef = e.sanitize.SanitizeString(candidate.sha)
	if parsed.StartLine > 0 {
		base.RequestedLines = fmt.Sprintf("L%d", parsed.StartLine)
		if parsed.LineRange {
			base.RequestedLines = fmt.Sprintf("L%d-L%d", parsed.StartLine, parsed.EndLine)
		}
	}

	content, status, err := api.GetFileContent(ctx, parsed.Owner, parsed.Repo, candidate.sha, candidate.path)
	if err != nil {
		if errors.Is(err, errUnsupportedContent) {
			return recordFailure(record, base, StatusBinaryUnsupported, safeAPIError(err), status)
		}
		return recordFailure(record, base, apiFailureStatus(err), safeAPIError(err), status)
	}
	startLine, fragment, ok := selectLines(content, parsed.StartLine, parsed.EndLine, opts.ContextLines, opts.WholeFile)
	if !ok {
		return recordFailure(record, base, StatusLineOutOfRange, "requested line range is outside the file", 0)
	}
	findings := scanner.ScanFragment(localscan.Fragment{
		Content:  fragment,
		FilePath: candidate.path,
		BaseLine: startLine,
	})
	if len(findings) == 0 {
		base.DetectionStatus = StatusNoMatch
		return recordOutcome{results: []Result{base}}
	}

	output := make([]Result, 0, len(findings))
	for i := range findings {
		finding := findings[i]
		result := base
		result.DetectionStatus = StatusMatched
		result.PatternID = finding.PatternID
		result.TokenType = finding.TokenType
		result.MatchedLines = fmt.Sprintf("L%d", finding.StartLine)
		digest := sha256.Sum256([]byte(finding.Secret))
		result.Fingerprint = hex.EncodeToString(digest[:])
		output = append(output, result)
		findings[i].Secret = ""
		findings[i].Match = ""
	}
	return recordOutcome{results: output}
}

func recordFailure(record InputRecord, base Result, status, detail string, httpStatus int) recordOutcome {
	result := failedResult(base, status, detail, httpStatus)
	return recordOutcome{
		results: []Result{result},
		errors: []ErrorRecord{{
			InputIndex: record.Index,
			InputURL:   base.InputURL,
			Error:      detail,
			HTTPStatus: httpStatus,
		}},
	}
}

func (e *Engine) processAlert(ctx context.Context, scanner *localscan.Scanner, api GitHubAPI, record InputRecord, parsed *ParsedURL, base Result, opts VerifyOptions) recordOutcome {
	metadata, status, err := api.GetSecretScanningAlert(ctx, parsed.Owner, parsed.Repo, parsed.AlertNum)
	if err != nil {
		return recordFailure(record, base, apiFailureStatus(err), safeAPIError(err), status)
	}
	base.AlertValidity = metadata.Validity

	locations, status, err := api.ListSecretScanningAlertLocations(ctx, parsed.Owner, parsed.Repo, parsed.AlertNum)
	outcome := recordOutcome{}
	for index, location := range locations {
		locationBase := base
		locationBase.LocationIndex = index + 1
		locationBase.Path = e.sanitize.SanitizeString(location.Path)
		if location.Type != "commit" {
			locationBase.DetectionStatus = StatusNotScanned
			locationBase.Detail = "alert location type cannot be scanned locally"
			outcome.results = append(outcome.results, locationBase)
			continue
		}
		if !commitIDPattern.MatchString(location.CommitSHA) || !validFilePath(location.Path) ||
			location.StartLine == nil || location.EndLine == nil ||
			*location.StartLine < 1 || *location.EndLine < *location.StartLine {
			locationBase.DetectionStatus = StatusNotScanned
			locationBase.Detail = "alert location does not contain usable commit coordinates"
			outcome.results = append(outcome.results, locationBase)
			continue
		}

		locationBase.ResolvedRef = e.sanitize.SanitizeString(location.CommitSHA)
		locationBase.RequestedLines = fmt.Sprintf("L%d-L%d", *location.StartLine, *location.EndLine)
		content, fileStatus, fetchErr := api.GetFileContent(ctx, parsed.Owner, parsed.Repo, location.CommitSHA, location.Path)
		if fetchErr != nil {
			detectionStatus := StatusFetchError
			if errors.Is(fetchErr, errUnsupportedContent) {
				detectionStatus = StatusBinaryUnsupported
			} else {
				detectionStatus = apiFailureStatus(fetchErr)
			}
			detail := safeAPIError(fetchErr)
			if detectionStatus == StatusBinaryUnsupported {
				detail = "alert location content is unsupported"
			}
			failure := failedResult(locationBase, detectionStatus, detail, fileStatus)
			outcome.results = append(outcome.results, failure)
			outcome.errors = append(outcome.errors, ErrorRecord{
				InputIndex: record.Index,
				InputURL:   base.InputURL,
				Error:      detail,
				HTTPStatus: fileStatus,
			})
			continue
		}

		startLine, fragment, ok := selectLines(content, *location.StartLine, *location.EndLine, opts.ContextLines, opts.WholeFile)
		if !ok {
			detail := "alert location line range is outside the file"
			outcome.results = append(outcome.results, failedResult(locationBase, StatusLineOutOfRange, detail, 0))
			outcome.errors = append(outcome.errors, ErrorRecord{
				InputIndex: record.Index,
				InputURL:   base.InputURL,
				Error:      detail,
			})
			continue
		}
		findings := scanner.ScanFragment(localscan.Fragment{
			Content:  fragment,
			FilePath: location.Path,
			BaseLine: startLine,
		})
		if len(findings) == 0 {
			locationBase.DetectionStatus = StatusNoMatch
			outcome.results = append(outcome.results, locationBase)
			continue
		}
		for i := range findings {
			finding := findings[i]
			result := locationBase
			result.DetectionStatus = StatusMatched
			result.PatternID = finding.PatternID
			result.TokenType = finding.TokenType
			result.MatchedLines = fmt.Sprintf("L%d", finding.StartLine)
			digest := sha256.Sum256([]byte(finding.Secret))
			result.Fingerprint = hex.EncodeToString(digest[:])
			outcome.results = append(outcome.results, result)
			findings[i].Secret = ""
			findings[i].Match = ""
		}
	}
	if err != nil {
		detail := safeAlertLocationsError(err)
		outcome.results = append(outcome.results, failedResult(base, apiFailureStatus(err), detail, status))
		outcome.errors = append(outcome.errors, ErrorRecord{
			InputIndex: record.Index,
			InputURL:   base.InputURL,
			Error:      detail,
			HTTPStatus: status,
		})
	}
	if len(locations) == 0 && err == nil {
		base.DetectionStatus = StatusNotScanned
		base.Detail = "alert has no retrievable locations"
		outcome.results = append(outcome.results, base)
	}
	return outcome
}

func validFilePath(path string) bool {
	if path == "" || len(path) > maxURLLength || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\\x00") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for _, character := range segment {
			if character < 0x20 || character == 0x7f {
				return false
			}
		}
	}
	return true
}

type resolvedCandidate struct {
	ref  string
	path string
	sha  string
}

func (e *Engine) apiForHost(ctx context.Context, host, account string) (GitHubAPI, error) {
	host = NormalizeHost(host)
	cacheKey := host + "\x00" + account
	e.mu.Lock()
	if entry, exists := e.apis[cacheKey]; exists {
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-entry.done:
			return entry.api, entry.err
		}
	}
	entry := &apiEntry{done: make(chan struct{})}
	e.apis[cacheKey] = entry
	e.mu.Unlock()

	authInfo, err := e.Authenticate(ctx, host, account)
	if err == nil && (authInfo == nil || NormalizeHost(authInfo.Host) != host || authInfo.Token == "") {
		err = fmt.Errorf("authentication did not match the requested host")
	}
	if err == nil {
		entry.api, err = e.NewAPI(host, authInfo.Token)
	}
	entry.err = err
	close(entry.done)
	if err != nil {
		e.mu.Lock()
		delete(e.apis, cacheKey)
		e.mu.Unlock()
	}
	return entry.api, entry.err
}

func selectLines(content []byte, requestedStart, requestedEnd, contextLines int, wholeFile bool) (int, string, bool) {
	if !utf8.Valid(content) {
		return 0, "", false
	}
	if len(content) == 0 {
		if requestedStart > 0 && !wholeFile {
			return 0, "", false
		}
		return 1, "", true
	}
	lines := strings.Split(string(content), "\n")
	if lines[len(lines)-1] == "" && strings.HasSuffix(string(content), "\n") {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	if wholeFile || requestedStart == 0 {
		return 1, strings.Join(lines, "\n"), true
	}
	if requestedEnd < requestedStart || requestedEnd > len(lines) {
		return 0, "", false
	}
	start := requestedStart - min(contextLines, requestedStart-1)
	end := requestedEnd + min(contextLines, len(lines)-requestedEnd)
	return start, strings.Join(lines[start-1:end], "\n"), true
}

func failedResult(base Result, status, detail string, httpStatus int) Result {
	base.DetectionStatus = status
	base.Detail = detail
	base.HTTPStatus = httpStatus
	return base
}

func apiFailureStatus(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.RateLimited {
		return StatusRateLimited
	}
	return StatusFetchError
}

func safeAPIError(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.RateLimited {
			return "GitHub API rate limit exceeded"
		}
		return "GitHub API request failed"
	}
	return "repository content could not be fetched"
}

func safeAlertLocationsError(err error) string {
	if errors.Is(err, errAlertLocationLimit) {
		return "alert locations exceed the supported page limit"
	}
	return safeAPIError(err)
}

func hasActiveResult(results []Result) bool {
	for _, result := range results {
		if result.VerificationStatus == "active" || result.AlertValidity == "active" {
			return true
		}
	}
	return false
}
