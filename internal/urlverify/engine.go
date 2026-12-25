package urlverify

import (
	"bytes"
	"context"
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

var reservedInputFields = map[string]struct{}{
	"input_index": {}, "input_url": {}, "input": {}, "repository": {}, "repository_status": {}, "repository_http_status": {}, "path": {},
	"resource_status": {}, "resource_stage": {}, "structured_status": {}, "content_format": {},
	"location_index": {},
	"requested_ref":  {}, "resolved_ref": {}, "requested_lines": {}, "matched_lines": {},
	"pattern_mode": {}, "pattern_ids": {}, "pattern_id": {}, "token_type": {}, "fingerprint": {}, "fingerprint_algorithm": {},
	"fingerprint_key_id": {}, "detection_status": {},
	"fingerprint_basis": {}, "normalize_version": {}, "decode_path": {}, "metadata": {}, "start_column": {},
	"verification_status": {}, "verification": {}, "detail": {}, "http_status": {}, "alert_validity": {},
	"timestamp": {},
}

// Engine processes URL records using a host-specific GitHub API client.
type Engine struct {
	Authenticate   func(context.Context, string, string) (*HostAuth, error)
	NewAPI         func(string, string) (GitHubAPI, error)
	VerifyFindings func(context.Context, []localscan.Finding, [][]string, int) error
	BeforeVerify   func([]string) error

	mu       sync.Mutex
	apis     map[string]*apiEntry
	repos    map[string]*repositoryEntry
	sanitize *Sanitizer
	// detected collects secret values found during a run so copied input
	// fields can be redacted against them before rendering.
	detected []string
}

type repositoryEntry struct {
	done   chan struct{}
	status string
	code   int
}

type apiEntry struct {
	done chan struct{}
	api  GitHubAPI
	err  error
}

// NewEngine creates a URL verification engine with secure GitHub defaults.
func NewEngine() *Engine {
	return &Engine{
		Authenticate:   GetHostAuth,
		NewAPI:         NewGitHubAPI,
		VerifyFindings: localscan.VerifyFindingsWithHostSetsConservative,
		apis:           make(map[string]*apiEntry),
		sanitize:       NewSanitizer(),
	}
}

// ValidateOptions validates the options supported by the verify command.
func ValidateOptions(opts VerifyOptions, urls []string, inputFile, outputFile string) error {
	if len(urls) > 0 && inputFile != "" {
		return fmt.Errorf("--url and --input are mutually exclusive")
	}
	if len(urls) == 0 && inputFile == "" {
		return fmt.Errorf("either --url or --input is required")
	}
	if !isOutputFormat(opts.OutputFormat) {
		return fmt.Errorf("format must be one of %s", OutputFormatHelp)
	}
	if opts.ContextLines < 0 {
		return fmt.Errorf("--context must be zero or greater")
	}
	if opts.MaxConcurrency < 1 {
		return fmt.Errorf("--max-concurrency must be a positive integer")
	}
	if err := validateFingerprintOptions(opts.FingerprintMethod, opts.FingerprintKeyEnv, opts.FingerprintKeyFile); err != nil {
		return err
	}
	if err := localscan.ValidateVerificationOptions(opts.Verify, nil, opts.VerifyHosts...); err != nil {
		return err
	}
	for _, host := range opts.VerifyHosts {
		if !IsValidGitHubHost(context.Background(), host) {
			return fmt.Errorf("--verify-host must be a configured GitHub host")
		}
	}
	if opts.Overwrite && outputFile == "" {
		return fmt.Errorf("--overwrite requires --output")
	}
	if err := ValidateOutputPathWithFingerprintKey(outputFile, inputFile, opts.FingerprintKeyFile, opts.Overwrite); err != nil {
		return err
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
	if opts.AllPatterns && len(opts.Patterns) > 0 {
		return fmt.Errorf("--all-patterns and --pattern are mutually exclusive")
	}
	if err := validateNormalize(opts.FingerprintNormalize); err != nil {
		return err
	}
	_, err := buildScanner(opts)
	return err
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
	if e.VerifyFindings == nil {
		e.VerifyFindings = localscan.VerifyFindingsWithHostSetsConservative
	}
	e.mu.Unlock()
	run := &Engine{
		Authenticate: e.Authenticate, NewAPI: e.NewAPI,
		VerifyFindings: e.VerifyFindings, BeforeVerify: e.BeforeVerify,
		apis: make(map[string]*apiEntry), repos: make(map[string]*repositoryEntry),
		sanitize: NewSanitizer(),
	}
	if opts.MaxConcurrency < 1 {
		return ProcessResult{Errors: []ErrorRecord{{Error: "invalid concurrency limit"}}, ExitCode: 2}
	}
	if err := localscan.ValidateVerificationOptions(opts.Verify, nil, opts.VerifyHosts...); err != nil {
		return ProcessResult{Errors: []ErrorRecord{{Error: err.Error()}}, ExitCode: 2}
	}
	if opts.Fingerprinter == nil {
		var err error
		opts.Fingerprinter, _, err = LoadFingerprinter(opts.FingerprintMethod, opts.FingerprintKeyEnv, opts.FingerprintKeyFile)
		if err != nil {
			return ProcessResult{Errors: []ErrorRecord{{Error: "invalid fingerprint configuration"}}, ExitCode: 2}
		}
		defer opts.Fingerprinter.Clear()
	}
	if err := validateNormalize(opts.FingerprintNormalize); err != nil {
		return ProcessResult{Errors: []ErrorRecord{{Error: err.Error()}}, ExitCode: 2}
	}
	scanner, err := buildScanner(opts)
	if err != nil {
		return ProcessResult{Errors: []ErrorRecord{{Error: err.Error()}}, ExitCode: 2}
	}
	for _, pattern := range scanner.Patterns {
		if pattern.Source == "config" {
			run.sanitize.tokenPatterns = append(run.sanitize.tokenPatterns, pattern.Regex)
		}
		run.sanitize.scanner = scanner.ForRedaction()
	}
	outcomes := make([]recordOutcome, len(records))
	defer clearPendingVerification(outcomes)
	jobs := make(chan int)
	workers := min(opts.MaxConcurrency, len(records))
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				outcomes[index] = run.processRecord(ctx, scanner, records[index], opts)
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
	defer run.clearDetected()

	var result ProcessResult
	for index := range records {
		if outcomes[index].results == nil {
			base := Result{
				InputIndex:         records[index].Index,
				InputURL:           run.sanitize.SanitizeString(records[index].URL),
				InputFields:        run.sanitize.SanitizeMap(records[index].Fields),
				VerificationStatus: verificationStatusForOptions(opts),
				PatternMode:        patternMode(opts),
				RepositoryStatus:   "not_checked",
				ResourceStatus:     "not_scanned",
			}
			outcomes[index] = recordFailure(records[index], base, StatusNotScanned, "operation was cancelled", 0)
		}
	}
	run.redactCopiedInput(records, outcomes)
	run.verifyPending(ctx, outcomes, opts)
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
	pending []pendingVerification
}

type pendingVerification struct {
	host        string
	resultIndex int
	finding     localscan.Finding
}

type verificationTarget struct {
	outcomeIndex int
	pendingIndex int
}

func validateNormalize(mode string) error {
	if mode != "" && mode != "v1" && mode != "none" {
		return fmt.Errorf("--fingerprint-normalize must be v1 or none")
	}
	return nil
}

// knownGitleaksFields lists documented Gitleaks TOML fields that may be named
// in diagnostics. Arbitrary user-defined keys are never echoed back.
var knownGitleaksFields = []string{
	"extend",
	"allowlist",
	"allowlists",
	"rules.allowlist",
	"rules.allowlists",
	"rules.secretGroup",
	"rules.entropy",
	"rules.path",
	"rules.tags",
	"rules.stopwords",
}

func knownUnsupportedGitleaksFields(unsupported []string) []string {
	var fields []string
	seen := make(map[string]bool)
	for _, field := range unsupported {
		for _, known := range knownGitleaksFields {
			if field == known || strings.HasPrefix(field, known+".") {
				if !seen[known] {
					seen[known] = true
					fields = append(fields, known)
				}
				break
			}
		}
	}
	return fields
}

func buildScanner(opts VerifyOptions) (*localscan.Scanner, error) {
	scanner, err := localscan.BuildScannerWithGitleaks(".", opts.ConfigFile, opts.GitleaksConfigFile, true)
	if err != nil {
		var unsupported *localscan.UnsupportedGitleaksFieldsError
		if errors.As(err, &unsupported) {
			fields := knownUnsupportedGitleaksFields(unsupported.Fields)
			if len(fields) > 0 {
				return nil, fmt.Errorf("unsupported Gitleaks configuration field(s): %s", strings.Join(fields, ", "))
			}
			return nil, fmt.Errorf("unsupported Gitleaks configuration field(s)")
		}
		return nil, fmt.Errorf("could not load secret scanning patterns or allowlist from configuration")
	}
	selected := opts.Patterns
	if len(selected) != 0 {
		if opts.AllPatterns {
			return nil, fmt.Errorf("--all-patterns and --pattern are mutually exclusive")
		}
		enabled := make(map[string]bool, len(selected))
		for _, id := range selected {
			enabled[id] = true
		}
		for i := range scanner.Patterns {
			scanner.Patterns[i].Enabled = enabled[scanner.Patterns[i].ID]
			delete(enabled, scanner.Patterns[i].ID)
		}
		if len(enabled) > 0 {
			return nil, fmt.Errorf("--pattern contains an unknown pattern ID")
		}
	}
	if opts.ScanOptions != nil {
		if err := scanner.Configure(*opts.ScanOptions); err != nil {
			return nil, err
		}
	}
	scanner.Verify = opts.Verify
	return scanner, nil
}

func patternMode(opts VerifyOptions) string {
	if len(opts.Patterns) == 0 {
		return "all"
	}
	return "selected"
}

func scannedPatternIDs(scanner *localscan.Scanner) []string {
	var ids []string
	for _, pattern := range scanner.Patterns {
		if pattern.Enabled {
			ids = append(ids, pattern.ID)
		}
	}
	return ids
}

func verificationStatusForOptions(opts VerifyOptions) string {
	if opts.Verify {
		return "not_applicable"
	}
	return "not_requested"
}

func (e *Engine) appendFinding(outcome *recordOutcome, base Result, finding *localscan.Finding, host string, opts VerifyOptions) {
	result := base
	result.DetectionStatus = StatusMatched
	result.PatternID = finding.PatternID
	result.TokenType = finding.TokenType
	if finding.StartLine > 0 {
		result.MatchedLines = fmt.Sprintf("L%d", finding.StartLine)
	}
	result.StartColumn, result.DecodePath = finding.StartColumn, finding.DecodePath
	if finding.Metadata != nil {
		result.Metadata = &localscan.KeyMetadata{
			ClientEmail:  e.sanitize.SanitizeString(finding.Metadata.ClientEmail),
			PrivateKeyID: escapeControls(finding.Metadata.PrivateKeyID),
		}
	}
	result.FingerprintBasis = finding.FingerprintBasis
	result.Detail = joinDetails(result.Detail, finding.Detail)
	normalize := opts.FingerprintNormalize != "none"
	secret := finding.FingerprintValue(normalize)
	fingerprinter := opts.Fingerprinter
	if secret == "" {
		result.FingerprintAlgorithm = FingerprintNone
		if algorithm, _ := fingerprinter.Metadata(); algorithm != FingerprintNone && finding.Detail == "" {
			result.Detail = joinDetails(result.Detail, "complete private key is unavailable for fingerprinting")
		}
	} else {
		result.Fingerprint, result.FingerprintAlgorithm, result.FingerprintKeyID = fingerprinter.Calculate(secret)
		if result.Fingerprint != "" && result.FingerprintBasis == "" {
			result.FingerprintBasis = "value"
			result.NormalizeVersion = "none"
			if normalize {
				result.NormalizeVersion = "v1"
			}
		}
	}
	if opts.Verify && finding.ContentFormat != "" {
		result.VerificationStatus = localscan.ValidityUnsupported
	} else if opts.Verify {
		result.VerificationStatus = localscan.ValidityUnknown
		pendingFinding := finding.ForVerification()
		outcome.pending = append(outcome.pending, pendingVerification{
			host:        host,
			resultIndex: len(outcome.results),
			finding:     pendingFinding,
		})
	}
	e.recordDetected(finding)
	outcome.results = append(outcome.results, result)
	*finding = localscan.Finding{}
}

// recordDetected remembers a detected secret value for copied-field redaction.
func (e *Engine) recordDetected(finding *localscan.Finding) {
	if finding.Secret == "" {
		return
	}
	e.mu.Lock()
	e.detected = append(e.detected, finding.Secret)
	e.mu.Unlock()
}

func (e *Engine) clearDetected() {
	e.mu.Lock()
	for index := range e.detected {
		e.detected[index] = ""
	}
	e.detected = nil
	e.mu.Unlock()
}

// redactCopiedInput re-sanitizes the copied input URL and fields of every
// record against the secret values detected anywhere in the run, so a value
// detected in context (e.g. "password": "...") is not exposed through another
// field that copies it without that context.
func (e *Engine) redactCopiedInput(records []InputRecord, outcomes []recordOutcome) {
	e.mu.Lock()
	detected := append([]string(nil), e.detected...)
	e.mu.Unlock()
	if len(detected) == 0 {
		return
	}
	sanitizer := e.sanitize.withLiterals(detected)
	defer func() {
		for index := range detected {
			detected[index] = ""
		}
		sanitizer.literals = nil
		sanitizer.exactLiterals = nil
	}()
	for index := range outcomes {
		outcome := &outcomes[index]
		inputURL := sanitizer.SanitizeString(records[index].URL)
		// Sanitize the copied fields once per record and share the read-only
		// map across that record's result rows to avoid duplicating large values.
		var inputFields map[string]any
		if len(outcome.results) > 0 {
			inputFields = sanitizer.SanitizeMap(records[index].Fields)
		}
		for resultIndex := range outcome.results {
			outcome.results[resultIndex].InputURL = inputURL
			outcome.results[resultIndex].InputFields = inputFields
			redactDerivedFields(sanitizer, &outcome.results[resultIndex])
		}
		for errorIndex := range outcome.errors {
			outcome.errors[errorIndex].InputURL = inputURL
		}
	}
}

// redactDerivedFields applies detected-literal redaction to fields derived
// from the input URL or scanned content.
func redactDerivedFields(sanitizer *Sanitizer, result *Result) {
	result.Repository = sanitizer.redactLiteral(result.Repository)
	result.Path = sanitizer.redactLiteral(result.Path)
	result.RequestedRef = sanitizer.redactLiteral(result.RequestedRef)
	result.ResolvedRef = sanitizer.redactLiteral(result.ResolvedRef)
	result.DecodePath = sanitizer.redactLiteral(result.DecodePath)
	result.Detail = sanitizer.redactLiteral(result.Detail)
	if result.Metadata != nil {
		metadata := *result.Metadata
		metadata.ClientEmail = sanitizer.redactLiteral(metadata.ClientEmail)
		metadata.PrivateKeyID = sanitizer.redactLiteral(metadata.PrivateKeyID)
		result.Metadata = &metadata
	}
}

func joinDetails(first, second string) string {
	if first == "" {
		return second
	}
	if second == "" {
		return first
	}
	return first + "; " + second
}

func (e *Engine) verifyPending(ctx context.Context, outcomes []recordOutcome, opts VerifyOptions) {
	var (
		targets  []verificationTarget
		findings []localscan.Finding
		hosts    [][]string
	)
	for outcomeIndex := range outcomes {
		for pendingIndex, pending := range outcomes[outcomeIndex].pending {
			selected := []string{pending.host}
			if len(opts.VerifyHosts) > 0 {
				selected = make([]string, len(opts.VerifyHosts))
				for index, host := range opts.VerifyHosts {
					selected[index] = NormalizeHost(host)
				}
			}
			targets = append(targets, verificationTarget{outcomeIndex: outcomeIndex, pendingIndex: pendingIndex})
			findings = append(findings, pending.finding)
			hosts = append(hosts, selected)
		}
	}
	if len(targets) == 0 {
		return
	}
	defer func() {
		for index := range findings {
			findings[index] = localscan.Finding{}
		}
	}()

	destinations := localscan.VerificationDestinationsForFindings(findings, hosts)
	if len(destinations) > 0 && e.BeforeVerify != nil {
		if err := e.BeforeVerify(destinations); err != nil {
			e.markVerificationFailure(outcomes, targets, findings, "verification destination warning could not be written", false)
			return
		}
	}

	checkedHosts := make(map[string]bool)
	for _, selectedHost := range opts.VerifyHosts {
		host := NormalizeHost(selectedHost)
		if checkedHosts[host] {
			continue
		}
		checkedHosts[host] = true
		authInfo, err := e.Authenticate(ctx, host, opts.Account)
		if err == nil && (authInfo == nil || NormalizeHost(authInfo.Host) != host || authInfo.Token == "") {
			err = fmt.Errorf("verification host authentication did not match")
		}
		if authInfo != nil {
			*authInfo = HostAuth{}
		}
		if err != nil {
			e.markVerificationFailure(outcomes, targets, findings, "verification host authentication is unavailable", false)
			return
		}
	}

	err := e.VerifyFindings(ctx, findings, hosts, opts.MaxConcurrency)
	for index, target := range targets {
		outcome := &outcomes[target.outcomeIndex]
		pending := outcome.pending[target.pendingIndex]
		status := findings[index].Validity
		if status == "" {
			status = localscan.ValidityUnknown
		}
		outcome.results[pending.resultIndex].VerificationStatus = status
		outcome.results[pending.resultIndex].Verification = findings[index].Verification
		outcome.pending[target.pendingIndex].finding = localscan.Finding{}
	}
	if err != nil {
		detail := "token verification could not be completed"
		interruptedOnly := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if interruptedOnly {
			detail = "token verification was interrupted"
		}
		e.markVerificationFailure(outcomes, targets, findings, detail, interruptedOnly)
	}
}

func (e *Engine) markVerificationFailure(outcomes []recordOutcome, targets []verificationTarget, findings []localscan.Finding, detail string, interruptedOnly bool) {
	seen := make(map[int]struct{})
	for index, target := range targets {
		if interruptedOnly && !findings[index].VerificationInterrupted {
			continue
		}
		outcome := &outcomes[target.outcomeIndex]
		pending := outcome.pending[target.pendingIndex]
		status := findings[index].Validity
		if status == "" {
			status = localscan.ValidityUnknown
		}
		outcome.results[pending.resultIndex].VerificationStatus = status
		if status == localscan.ValidityUnknown {
			row := &outcome.results[pending.resultIndex]
			row.Detail = joinDetails(row.Detail, detail)
		}
		if _, exists := seen[target.outcomeIndex]; exists {
			continue
		}
		seen[target.outcomeIndex] = struct{}{}
		result := outcome.results[pending.resultIndex]
		outcome.errors = append(outcome.errors, ErrorRecord{
			InputIndex: result.InputIndex,
			InputURL:   result.InputURL,
			Error:      detail,
		})
	}
	for index := range findings {
		findings[index] = localscan.Finding{}
	}
}

func clearPendingVerification(outcomes []recordOutcome) {
	for outcomeIndex := range outcomes {
		for pendingIndex := range outcomes[outcomeIndex].pending {
			outcomes[outcomeIndex].pending[pendingIndex].finding = localscan.Finding{}
		}
	}
}

func (e *Engine) processRecord(ctx context.Context, scanner *localscan.Scanner, record InputRecord, opts VerifyOptions) recordOutcome {
	base := Result{
		InputIndex:         record.Index,
		InputURL:           e.sanitize.SanitizeString(record.URL),
		InputFields:        e.sanitize.SanitizeMap(record.Fields),
		VerificationStatus: verificationStatusForOptions(opts),
		PatternMode:        patternMode(opts),
		RepositoryStatus:   "not_checked",
		ResourceStatus:     "not_scanned",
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
	if errors.Is(err, ErrCommitURL) {
		return recordFailure(record, base, StatusInvalidInput, ErrCommitURL.Error(), 0)
	}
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
		base.ResourceStatus = "fetch_error"
		base.ResourceStage = "repository"
		if opts.CheckRepository {
			base.RepositoryStatus = "api_error"
		}
		var staged *stageError
		if errors.As(err, &staged) && staged.stage == "authentication" {
			base.ResourceStatus = "authentication_error"
			if opts.CheckRepository {
				base.RepositoryStatus = "authentication_error"
			}
		}
		return recordFailure(record, base, StatusFetchError, "GitHub API client is unavailable for the input host", 0)
	}
	if opts.CheckRepository {
		base.RepositoryStatus, base.RepositoryHTTPStatus = e.checkRepository(ctx, api, parsed, opts.Account)
	}
	var outcome recordOutcome
	if parsed.Type == "alert" {
		outcome = e.processAlert(ctx, scanner, api, record, parsed, base, opts)
	} else {
		outcome = e.processBlob(ctx, scanner, api, record, parsed, base, opts)
	}
	if opts.CheckRepository && base.RepositoryStatus != "exists" && base.RepositoryStatus != "archived" {
		outcome.errors = append(outcome.errors, ErrorRecord{
			InputIndex: record.Index, InputURL: base.InputURL,
			Error: "repository status could not be determined", HTTPStatus: base.RepositoryHTTPStatus,
		})
	}
	return outcome
}

func (e *Engine) checkRepository(ctx context.Context, api GitHubAPI, parsed *ParsedURL, account string) (string, int) {
	key := strings.ToLower(NormalizeHost(parsed.Host)+"\x00"+parsed.Owner+"\x00"+parsed.Repo) + "\x00" + account
	e.mu.Lock()
	if entry, ok := e.repos[key]; ok {
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return "api_error", 0
		case <-entry.done:
			return entry.status, entry.code
		}
	}
	entry := &repositoryEntry{done: make(chan struct{})}
	e.repos[key] = entry
	e.mu.Unlock()
	archived, code, err := api.GetRepository(ctx, parsed.Owner, parsed.Repo)
	entry.code = code
	switch {
	case err == nil && archived:
		entry.status = "archived"
	case err == nil:
		entry.status = "exists"
	default:
		entry.status = repositoryFailureStatus(err, code)
	}
	close(entry.done)
	return entry.status, entry.code
}

func repositoryFailureStatus(err error, code int) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.RateLimited {
		return "rate_limited"
	}
	switch code {
	case 401:
		return "authentication_error"
	case 403, 404:
		return "not_found_or_no_access"
	default:
		return "api_error"
	}
}

func (e *Engine) processBlob(ctx context.Context, scanner *localscan.Scanner, api GitHubAPI, record InputRecord, parsed *ParsedURL, base Result, opts VerifyOptions) recordOutcome {
	var candidates []resolvedCandidate
	for split := 1; split < len(parsed.RefPath); split++ {
		ref := strings.Join(parsed.RefPath[:split], "/")
		path := strings.Join(parsed.RefPath[split:], "/")
		sha, found, status, resolveErr := api.ResolveCommit(ctx, parsed.Owner, parsed.Repo, ref)
		if resolveErr != nil {
			if errors.Is(resolveErr, errAmbiguousRef) {
				base.ResourceStatus = "ambiguous_ref"
				return recordFailure(record, base, StatusInvalidInput, "ref has multiple branch, tag, or commit interpretations", 0)
			}
			base.ResourceStatus = resourceFailureStatus(resolveErr, status)
			var staged *stageError
			if errors.As(resolveErr, &staged) {
				base.ResourceStage = staged.stage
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
			base.ResourceStatus = "ref_unresolved"
			detail = "ref could not be resolved through the GitHub API"
			return recordFailure(record, base, StatusFetchError, detail, 404)
		}
		base.ResourceStatus = "ambiguous_ref"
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
		base.ResourceStage = "contents"
		base.ResourceStatus = resourceFailureStatus(err, status)
		if errors.Is(err, errUnsupportedContent) {
			base.ResourceStatus = "binary_or_unsupported"
			return recordFailure(record, base, StatusBinaryUnsupported, safeAPIError(err), status)
		}
		return recordFailure(record, base, apiFailureStatus(err), safeAPIError(err), status)
	}
	var outcome recordOutcome
	if e.appendBinaryResult(&outcome, scanner, base, candidate.path, candidate.sha, content, status, opts) {
		return outcome
	}
	startLine, fragment, ok := selectLines(content, parsed.StartLine, parsed.EndLine, opts.ContextLines, opts.WholeFile)
	if !ok {
		base.ResourceStage = "scan"
		base.ResourceStatus = "fetch_error"
		return recordFailure(record, base, StatusLineOutOfRange, "requested line range is outside the file", 0)
	}
	findings, structuredStatus, detail := scanContent(scanner, content, candidate.path, candidate.sha, startLine, fragment)
	base.PatternIDs = scannedPatternIDs(scanner)
	base.ResourceStatus = "content_scanned"
	base.StructuredStatus = structuredStatus
	base.Detail = detail
	if len(findings) == 0 {
		base.DetectionStatus = StatusNoMatch
		return recordOutcome{results: []Result{base}}
	}

	outcome.results = make([]Result, 0, len(findings))
	for i := range findings {
		e.appendFinding(&outcome, base, &findings[i], parsed.Host, opts)
	}
	return outcome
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
		base.ResourceStatus = resourceFailureStatus(err, status)
		base.ResourceStage = "alert_metadata"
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
			locationBase.ResourceStage = "contents"
			locationBase.ResourceStatus = resourceFailureStatus(fetchErr, fileStatus)
			detectionStatus := apiFailureStatus(fetchErr)
			if errors.Is(fetchErr, errUnsupportedContent) {
				detectionStatus = StatusBinaryUnsupported
				locationBase.ResourceStatus = "binary_or_unsupported"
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

		if e.appendBinaryResult(&outcome, scanner, locationBase, location.Path, location.CommitSHA, content, fileStatus, opts) {
			continue
		}
		startLine, fragment, ok := selectLines(content, *location.StartLine, *location.EndLine, opts.ContextLines, opts.WholeFile)
		if !ok {
			locationBase.ResourceStage = "scan"
			locationBase.ResourceStatus = "fetch_error"
			detail := "alert location line range is outside the file"
			outcome.results = append(outcome.results, failedResult(locationBase, StatusLineOutOfRange, detail, 0))
			outcome.errors = append(outcome.errors, ErrorRecord{
				InputIndex: record.Index,
				InputURL:   base.InputURL,
				Error:      detail,
			})
			continue
		}
		findings, structuredStatus, detail := scanContent(scanner, content, location.Path, location.CommitSHA, startLine, fragment)
		locationBase.PatternIDs = scannedPatternIDs(scanner)
		locationBase.ResourceStatus = "content_scanned"
		locationBase.StructuredStatus = structuredStatus
		locationBase.Detail = detail
		if len(findings) == 0 {
			locationBase.DetectionStatus = StatusNoMatch
			outcome.results = append(outcome.results, locationBase)
			continue
		}
		for i := range findings {
			e.appendFinding(&outcome, locationBase, &findings[i], parsed.Host, opts)
		}
	}
	if err != nil {
		base.ResourceStatus = resourceFailureStatus(err, status)
		base.ResourceStage = "alert_locations"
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

func (e *Engine) appendBinaryResult(outcome *recordOutcome, scanner *localscan.Scanner, base Result, path, commit string, content []byte, httpStatus int, opts VerifyOptions) bool {
	if format := localscan.ClassifyKeyFile(path, content); format != "" {
		base.ContentFormat = format
		base.ResourceStatus = "content_classified"
		base.PatternIDs = scannedPatternIDs(scanner)
		findings := scanner.ScanKeyFile(localscan.Fragment{FilePath: path, CommitSHA: commit}, content, format)
		if len(findings) == 0 {
			base.DetectionStatus = StatusNoMatch
			outcome.results = append(outcome.results, base)
		}
		for i := range findings {
			e.appendFinding(outcome, base, &findings[i], "", opts)
		}
		return true
	}
	if bytes.IndexByte(content, 0) < 0 && utf8.Valid(content) {
		return false
	}
	base.ResourceStatus = StatusBinaryUnsupported
	base.ResourceStage = "contents"
	const detail = "binary file format is unsupported"
	outcome.results = append(outcome.results, failedResult(base, StatusBinaryUnsupported, detail, httpStatus))
	outcome.errors = append(outcome.errors, ErrorRecord{
		InputIndex: base.InputIndex,
		InputURL:   base.InputURL,
		Error:      detail,
		HTTPStatus: httpStatus,
	})
	return true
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

func scanContent(scanner *localscan.Scanner, content []byte, path, commit string, startLine int, selected string) ([]localscan.Finding, string, string) {
	return scanner.ScanContentWithDetail(localscan.Fragment{Content: string(content), FilePath: path, CommitSHA: commit}, []localscan.LineRange{
		{Start: startLine, End: startLine + strings.Count(selected, "\n")},
	})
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
	if err != nil {
		err = &stageError{stage: "authentication", err: err}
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

func resourceFailureStatus(err error, status int) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.RateLimited {
		return "rate_limited"
	}
	if status == 401 {
		return "authentication_error"
	}
	return "fetch_error"
}

func safeAPIError(err error) string {
	if errors.Is(err, errFileTooLarge) {
		return "file exceeds the supported size limit"
	}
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
