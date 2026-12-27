package localscan

import "time"

// Fragment is a unit of content to scan for secrets, e.g. a diff chunk, a
// whole file, or a git blob.
type Fragment struct {
	Content   string
	FilePath  string
	CommitSHA string
	Author    string
	Date      time.Time
	// BaseLine is the file line number of Content's first line. It is used
	// for commit diff fragments that hold only an added hunk; zero means the
	// content starts at file line 1.
	BaseLine int
	// Line, when positive, is reported as the line of every finding in this
	// fragment (e.g. the JSONL line a decoded string value came from).
	Line int
	// partialSource marks content holding only part of a file (e.g. an added
	// diff hunk), whose comments cannot be located reliably.
	partialSource bool
	// sourceLine is the original source line of a decoded structured value,
	// so allowlist stopwords (e.g. in a trailing comment) still apply.
	sourceLine string
	// Source and SessionID identify the Copilot log a fragment came from.
	Source         string
	SessionID      string
	SessionName    string
	Workspace      string
	DecodePath     string
	lines          []LineRange
	keyFormat      string
	sourceColumn   int
	columnOffset   int
	scalarSelected bool
	literalBase64  bool
	// structuredLiteral marks parsed JSON/YAML scalars, whose values are not shell expressions.
	structuredLiteral bool
	// scalarStart is the offset of the decoded scalar in Content; quotes
	// before it are synthetic serialization, not shell quoting.
	scalarStart   int
	blockPosition func(int) (int, int)
	blockShift    int
	blockValue    bool
	curlSpans     []valueSpan
	curlPrepared  bool
	curlValue     string
	credentialKey string
	// genericExemptKey excludes generic findings whose assignment key matches exactly.
	genericExemptKey string
	issues           *contentIssues
}

type LineRange struct{ Start, End int }

// Source produces the fragments to be scanned for a given target selection
// (unpushed commits, staged changes, uncommitted changes, a rev range, or
// plain files on disk).
type Source interface {
	Fragments() ([]Fragment, error)
}

// FragmentStreamer is an optional Source capability that yields fragments one
// at a time instead of returning them all at once, so a large scan does not
// retain every fragment in memory. yield is called synchronously for each
// fragment; the producer must not keep a fragment after yield returns, and it
// stops and returns yield's error unchanged as soon as yield reports one.
type FragmentStreamer interface {
	StreamFragments(yield func(Fragment) error) error
}
