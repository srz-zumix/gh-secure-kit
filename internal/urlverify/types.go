package urlverify

import "time"

// InputRecord represents a single input from the URL or JSON/JSONL file.
type InputRecord struct {
	Index      int                   `json:"-"` // 1-based input index
	URL        string                `json:"url"`
	OriginalID string                `json:"-"` // Input source ID for error reporting
	Fields     map[string]interface{} `json:"-"` // Original input fields for preservation
}

// Result represents a single verification result.
type Result struct {
	InputIndex       int    `json:"input_index"`
	InputURL         string `json:"input_url"`
	Repository       string `json:"repository,omitempty"`
	Path             string `json:"path,omitempty"`
	RequestedRef     string `json:"requested_ref,omitempty"`
	ResolvedRef      string `json:"resolved_ref,omitempty"` // Commit SHA
	RequestedLines   string `json:"requested_lines,omitempty"`
	MatchedLines     string `json:"matched_lines,omitempty"`
	PatternID        string `json:"pattern_id,omitempty"`
	TokenType        string `json:"token_type,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	DetectionStatus  string `json:"detection_status"` // matched, no_match, not_scanned, fetch_error, invalid_input, line_out_of_range, binary_or_unsupported, rate_limited
	VerificationStatus string `json:"verification_status"` // active, inactive, unknown, unsupported, not_requested, not_applicable
	Detail           string `json:"detail,omitempty"`
	HTTPStatus       int    `json:"http_status,omitempty"`
	AlertValidity    string `json:"alert_validity,omitempty"` // From Secret Scanning API
	Timestamp        time.Time `json:"timestamp,omitempty"`
}

// ErrorRecord represents a per-record error.
type ErrorRecord struct {
	InputIndex int
	InputURL   string
	Error      string
	HTTPStatus int
}

// ProcessResult contains the aggregated results from verification.
type ProcessResult struct {
	Results   []Result
	Errors    []ErrorRecord
	ExitCode  int
}

// ParsedURL represents a validated and parsed GitHub URL.
type ParsedURL struct {
	Host       string
	Owner      string
	Repo       string
	Type       string // "blob" or "alert"
	Ref        string
	Path       string
	StartLine  int
	EndLine    int
	AlertNum   int
	QueryParam map[string]string
}

// VerifyOptions contains configuration for verification.
type VerifyOptions struct {
	URLColumn      string
	OutputFormat   string
	ContextLines   int
	WholeFile      bool
	Patterns       []string
	ExcludeRepoRegex string
	StatusFilter   string
	Verify         bool
	VerifyHost     string
	Account        string
	MaxConcurrency int
	Overwrite      bool
}
