package localscan

import "time"

// Finding represents a single secret detected in a scanned fragment.
type Finding struct {
	PatternID        string              `json:"pattern_id"`
	TokenType        string              `json:"token_type"`
	DisplayName      string              `json:"display_name"`
	Commit           string              `json:"commit,omitempty"`
	Author           string              `json:"author,omitempty"`
	Date             time.Time           `json:"date,omitempty"`
	File             string              `json:"file"`
	StartLine        int                 `json:"start_line"`
	Match            string              `json:"match"`
	Secret           string              `json:"secret"`
	Source           string              `json:"source,omitempty"`
	SessionID        string              `json:"session_id,omitempty"`
	SessionName      string              `json:"session_name,omitempty"`
	Workspace        string              `json:"workspace,omitempty"`
	Validity         string              `json:"validity,omitempty"`
	Verification     []TokenVerification `json:"verification,omitempty"`
	StartColumn      int                 `json:"start_column,omitempty"`
	DecodePath       string              `json:"decode_path,omitempty"`
	Metadata         *KeyMetadata        `json:"metadata,omitempty"`
	ContentFormat    string              `json:"content_format,omitempty"`
	FingerprintBasis string              `json:"fingerprint_basis,omitempty"`
	Detail           string              `json:"detail,omitempty"`
	// VerificationInterrupted distinguishes cancelled checks from inconclusive responses.
	VerificationInterrupted bool `json:"-"`
	matchHash               [32]byte
	verificationPattern     string
	rawSecret               string
	pemValue                string
	pemLegacy               string
	pemMatch                bool
	awsMatch                bool
	fileHash                string
	noFingerprint           bool
	blockValue              bool
	curlPassword            bool
	urlQueryValue           bool
	startOffset             int
	endOffset               int
	// allowProbe is the first line of the unredacted match, used to confirm
	// that an allow comment's line physically holds the finding.
	allowProbe string
}

type KeyMetadata struct {
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id,omitempty"`
}

// TokenVerification describes authentication at one verification endpoint.
type TokenVerification struct {
	Endpoint   string      `json:"endpoint"`
	Validity   string      `json:"validity"`
	GitHubUser *GitHubUser `json:"github_user,omitempty"`
	Detail     string      `json:"detail,omitempty"`
}

// GitHubUser contains only account identifiers from an authenticated /user response.
type GitHubUser struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
	Type  string `json:"type,omitempty"`
}

// ForVerification retains only the fields used by the provider verifier.
func (f Finding) ForVerification() Finding {
	return Finding{rawSecret: f.rawSecret, verificationPattern: f.verificationPattern}
}
