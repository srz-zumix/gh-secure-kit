package urlverify

import "time"

// InputRecord represents a single input from the URL or JSON/JSONL file.
type InputRecord struct {
	Index       int                    `json:"-"` // 1-based input index
	URL         string                 `json:"url"`
	OriginalID  string                 `json:"-"` // Input source ID for error reporting
	Fields      map[string]interface{} `json:"-"` // Original input fields for preservation
	RecordError string                 `json:"-"` // Safe per-record parse or validation error
}

// Result represents a single verification result.
type Result struct {
	InputIndex         int                    `json:"input_index"`
	InputURL           string                 `json:"input_url"`
	InputFields        map[string]interface{} `json:"input,omitempty"`
	Repository         string                 `json:"repository,omitempty"`
	LocationIndex      int                    `json:"location_index,omitempty"`
	Path               string                 `json:"path,omitempty"`
	RequestedRef       string                 `json:"requested_ref,omitempty"`
	ResolvedRef        string                 `json:"resolved_ref,omitempty"`
	RequestedLines     string                 `json:"requested_lines,omitempty"`
	MatchedLines       string                 `json:"matched_lines,omitempty"`
	PatternID          string                 `json:"pattern_id,omitempty"`
	TokenType          string                 `json:"token_type,omitempty"`
	Fingerprint        string                 `json:"fingerprint,omitempty"`
	DetectionStatus    string                 `json:"detection_status"`
	VerificationStatus string                 `json:"verification_status"`
	Detail             string                 `json:"detail,omitempty"`
	HTTPStatus         int                    `json:"http_status,omitempty"`
	AlertValidity      string                 `json:"alert_validity,omitempty"`
	Timestamp          *time.Time             `json:"timestamp,omitempty"`
}

// AlertMetadata contains allowlisted metadata from a Secret Scanning alert.
type AlertMetadata struct {
	Validity string
}

// AlertLocation contains only the fields needed to scan a commit location.
type AlertLocation struct {
	Type      string
	CommitSHA string
	Path      string
	StartLine *int
	EndLine   *int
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
	Results  []Result
	Errors   []ErrorRecord
	ExitCode int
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
	LineRange  bool
	AlertNum   int
	QueryParam map[string]string
	RefPath    []string
}

// VerifyOptions contains configuration for verification.
type VerifyOptions struct {
	URLColumn        string
	OutputFormat     string
	ContextLines     int
	WholeFile        bool
	Patterns         []string
	ExcludeRepoRegex string
	StatusFilter     string
	Verify           bool
	VerifyHost       string
	Account          string
	MaxConcurrency   int
	Overwrite        bool
}
