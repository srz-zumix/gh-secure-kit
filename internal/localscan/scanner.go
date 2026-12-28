package localscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

// Scanner detects secrets within fragments using a set of patterns and an
// allowlist.
type Scanner struct {
	Patterns   []Pattern
	Allowlist  *Allowlist
	ShowSecret bool
	Verify     bool
	options    ScanOptions
}

// NewScanner builds a Scanner from the builtin patterns merged with any
// user-defined patterns and allowlist entries from cfg.
func NewScanner(cfg *Config, showSecret bool) (*Scanner, error) {
	patterns := BuiltinPatterns()

	if cfg != nil {
		for _, cp := range cfg.Patterns {
			if cp.ID == "" {
				return nil, fmt.Errorf("pattern config entry is missing required field %q", "id")
			}
			if cp.Regex == "" {
				return nil, fmt.Errorf("pattern %q is missing required field %q", cp.ID, "regex")
			}
			re, err := regexp.Compile(cp.Regex)
			if err != nil {
				return nil, fmt.Errorf("failed to compile pattern %q: %w", cp.ID, err)
			}
			if cp.SecretGroup < 0 || (re.SubexpIndex("secret") < 0 && cp.SecretGroup > re.NumSubexp()) {
				return nil, fmt.Errorf("pattern %q has an invalid secret_group", cp.ID)
			}
			if cp.MinLength < 0 || cp.Entropy < 0 || math.IsNaN(cp.Entropy) || math.IsInf(cp.Entropy, 0) {
				return nil, fmt.Errorf("pattern %q has an invalid min_length or entropy", cp.ID)
			}
			// display_name is optional and defaults to the pattern id.
			displayName := cp.DisplayName
			if displayName == "" {
				displayName = cp.ID
			}
			p := Pattern{
				ID:          cp.ID,
				TokenType:   cp.TokenType,
				DisplayName: displayName,
				Regex:       re,
				Keywords:    cp.Keywords,
				SecretGroup: cp.SecretGroup,
				Entropy:     cp.Entropy,
				MinLength:   cp.MinLength,
				StopWords:   cp.StopWords,
				Source:      "config",
				Enabled:     true,
			}
			patterns = replaceOrAppendPattern(patterns, p)
		}
	}

	allow := &Allowlist{}
	if cfg != nil {
		for _, r := range cfg.Allowlist.Regexes {
			re, err := regexp.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("failed to compile allowlist regex %q: %w", r, err)
			}
			allow.Regexes = append(allow.Regexes, re)
		}
		for _, scoped := range cfg.Allowlist.PathRegexes {
			if scoped.Path == "" {
				return nil, fmt.Errorf("allowlist path regex is missing a path")
			}
			if scoped.Regex == "" {
				return nil, fmt.Errorf("allowlist path regex for %q is empty", scoped.Path)
			}
			if _, err := filepath.Match(scoped.Path, ""); err != nil {
				return nil, fmt.Errorf("invalid allowlist path pattern %q: %w", scoped.Path, err)
			}
			re, err := regexp.Compile(scoped.Regex)
			if err != nil {
				return nil, fmt.Errorf("failed to compile allowlist path regex for %q: %w", scoped.Path, err)
			}
			allow.PathRegexes = append(allow.PathRegexes, PathRegex{Path: scoped.Path, Regex: re})
		}
		allow.Paths = cfg.Allowlist.Paths
		allow.Commits = cfg.Allowlist.Commits
		allow.StopWords = cfg.Allowlist.StopWords
	}

	return &Scanner{Patterns: patterns, Allowlist: allow, ShowSecret: showSecret, options: ScanOptions{DecodeDepth: DefaultDecodeDepth}}, nil
}

// ForRedaction keeps configured detectors but ignores scan selection and allowlists.
func (s *Scanner) ForRedaction() *Scanner {
	patterns := slices.Clone(s.Patterns)
	for i := range patterns {
		patterns[i].Enabled = true
	}
	// Never decode less deeply than the scan, so encoded secrets it reports stay redacted.
	options := ScanOptions{DecodeDepth: max(DefaultDecodeDepth, s.options.DecodeDepth)}
	// Keep a more permissive configured entropy so redaction never misses
	// values the scan itself reports; the default threshold still applies otherwise.
	if s.options.GenericEntropySet && s.options.GenericEntropy < DefaultGenericEntropy {
		options.GenericEntropy = s.options.GenericEntropy
		options.redactionEntropy = true
	}
	return &Scanner{Patterns: patterns, options: options}
}

// replaceOrAppendPattern overrides a builtin pattern with the same ID, or
// appends p as a new pattern.
func replaceOrAppendPattern(patterns []Pattern, p Pattern) []Pattern {
	for i, existing := range patterns {
		if existing.ID == p.ID {
			patterns[i] = p
			return patterns
		}
	}
	return append(patterns, p)
}

// redactMetadata redacts matches of all enabled patterns in fragment
// metadata (e.g. session name, workspace) unless ShowSecret is set.
// When a PEM match spans multiple lines or contains escaped newlines, the
// whole field is masked so that the rest of the secret is not exposed.
func (s *Scanner) redactMetadata(v string) string {
	if v == "" || s.ShowSecret {
		return v
	}
	return s.redactAuxiliary(v)
}

func (s *Scanner) redactAuxiliary(v string) string {
	if ContainsCompletePrivateKey(v) || ContainsCurlCredential(v) || containsContextualSecret(v, true) {
		return strings.Repeat("*", len(v))
	}
	generic := s.builtinPattern(GenericAPIKey)
	if generic != nil {
		// Inline-code values can absorb nested credentials, so mask the whole field.
		// Check against the original text: redacting nested matches first can lower
		// the enclosing value's entropy and leave the rest of the field visible.
		for _, span := range contextualValues(v) {
			if span.inlineCode && s.acceptsGeneric(*generic, span.key, v[span.start:span.end]) {
				return strings.Repeat("*", len(v))
			}
		}
	}
	for _, pattern := range s.Patterns {
		if !pattern.Enabled || pattern.Regex == nil {
			continue
		}
		for _, m := range pattern.Regex.FindAllString(v, -1) {
			if strings.Contains(m, "\n") || (strings.HasPrefix(m, "-----BEGIN ") && strings.Contains(m, `\n`)) {
				return strings.Repeat("*", len(v))
			}
		}
		v = pattern.Regex.ReplaceAllStringFunc(v, redact)
	}
	if p := generic; p != nil {
		spans := contextualValues(v)
		slices.SortFunc(spans, func(a, b valueSpan) int { return b.start - a.start })
		for _, span := range spans {
			value := v[span.start:span.end]
			if s.acceptsGeneric(*p, span.key, value) {
				// Inline-code values can absorb nested credentials, so mask the whole field.
				if span.inlineCode {
					return strings.Repeat("*", len(v))
				}
				v = v[:span.start] + redact(value) + v[span.end:]
			}
		}
	}
	return v
}

func (s *Scanner) builtinPattern(id string) *Pattern {
	for i := range s.Patterns {
		p := &s.Patterns[i]
		if p.ID == id && p.Enabled && p.Source == "builtin" {
			return p
		}
	}
	return nil
}

// ScanFragment scans a single fragment against all enabled patterns and
// returns any findings that are not covered by the allowlist.
// splitPatterns returns copies of the scanner restricted to builtin and
// configured patterns respectively.
func (s *Scanner) splitPatterns() (*Scanner, *Scanner) {
	builtin, configured := *s, *s
	builtin.Patterns, configured.Patterns = nil, nil
	for _, p := range s.Patterns {
		if p.Source == "builtin" {
			builtin.Patterns = append(builtin.Patterns, p)
		} else {
			configured.Patterns = append(configured.Patterns, p)
		}
	}
	return &builtin, &configured
}

func (s *Scanner) ScanFragment(frag Fragment) []Finding {
	return s.scanFragmentContent(frag, frag.Content, nil, nil)
}

func (s *Scanner) scanFragmentBytes(frag Fragment, content []byte) []Finding {
	return s.scanFragmentContent(frag, "", content, nil)
}

func (s *Scanner) scanFragmentContent(frag Fragment, stringContent string, byteContent []byte, excludesGoExpression func(int, int) bool) []Finding {
	byteMode := byteContent != nil
	name := s.redactMetadata(frag.SessionName)
	workspace := s.redactMetadata(frag.Workspace)
	var findings []Finding
	var dedicated []valueSpan
	generic := s.builtinPattern(GenericAPIKey)
	curl := s.builtinPattern(CurlBasicAuth)
	if byteMode && bytes.Contains(byteContent, []byte("://")) {
		stringContent = string(byteContent)
	}
	urlSpans, querySpans := urlQueryValues(stringContent)
	curlSpans := frag.curlSpans
	if !frag.curlPrepared {
		if byteMode && bytes.Contains(byteContent, []byte("curl")) {
			stringContent = string(byteContent)
		}
		if frag.curlValue != "" {
			curlSpans = curlPasswords(frag.curlValue)
			if len(curlSpans) != 0 {
				offset := strings.Index(stringContent, frag.curlValue)
				if offset < 0 {
					curlSpans = nil
				}
				for i := range curlSpans {
					curlSpans[i].start += offset
					curlSpans[i].end += offset
				}
			}
		} else {
			curlSpans = curlPasswords(stringContent)
		}
	}
	if curl != nil {
		for _, span := range curlSpans {
			if f, ok := s.curlFinding(frag, *curl, stringContent, span); ok {
				findings = append(findings, f)
			}
		}
	}
	for _, p := range s.Patterns {
		if !p.Enabled || p.Regex == nil {
			continue
		}
		if len(p.Keywords) > 0 {
			if byteMode {
				if !containsAnyKeywordBytes(byteContent, p.Keywords) {
					continue
				}
			} else if !containsAnyKeyword(stringContent, p.Keywords) {
				continue
			}
		}
		var locs [][]int
		group := p.secretGroup()
		switch {
		case byteMode && group > 0:
			locs = p.Regex.FindAllSubmatchIndex(byteContent, -1)
		case group > 0:
			locs = p.Regex.FindAllStringSubmatchIndex(stringContent, -1)
		case byteMode:
			locs = p.Regex.FindAllIndex(byteContent, -1)
		default:
			locs = p.Regex.FindAllStringIndex(stringContent, -1)
		}
		if p.pemHeader != nil {
			before := len(locs)
			switch {
			case byteMode && bytes.Contains(byteContent, []byte("-----END ")):
				locs = addWrappedPEMMatches(p, locs, string(byteContent))
			case !byteMode:
				locs = addWrappedPEMMatches(p, locs, stringContent)
			}
			if len(locs) != before {
				slices.SortFunc(locs, func(a, b []int) int { return a[0] - b[0] })
			}
		}
		lineNumber, lineCountedTo := 1, 0
		for _, loc := range locs {
			loc = loc[2*group : 2*group+2]
			if loc[0] < 0 || (group > 0 && loc[0] == loc[1]) {
				continue
			}
			for lineCountedTo < loc[0] {
				var current byte
				if byteMode {
					current = byteContent[lineCountedTo]
				} else {
					current = stringContent[lineCountedTo]
				}
				if current == '\n' {
					lineNumber++
				}
				lineCountedTo++
			}
			var matched string
			var matchedBytes []byte
			if byteMode {
				matchedBytes = byteContent[loc[0]:loc[1]]
				matched = string(matchedBytes)
			} else {
				matched = stringContent[loc[0]:loc[1]]
			}
			if !p.accepts(matched) || p.Source == "builtin" && overlapsSortedValues(querySpans, loc[0], loc[1]) {
				continue
			}
			// BaseLine carries the file line of the fragment's first line
			// (used for commit diff fragments that hold only added hunks);
			// zero means the fragment content starts at file line 1.
			base := frag.BaseLine
			if base <= 0 {
				base = 1
			}
			f := Finding{
				PatternID:   p.ID,
				TokenType:   p.TokenType,
				DisplayName: p.DisplayName,
				Commit:      frag.CommitSHA,
				Author:      frag.Author,
				Date:        frag.Date,
				File:        frag.FilePath,
				StartLine:   base + lineNumber - 1,
				Match:       matched,
				Secret:      matched,
				Source:      frag.Source,
				SessionID:   frag.SessionID,
				SessionName: name,
				Workspace:   workspace,
				DecodePath:  frag.DecodePath,
				startOffset: loc[0],
				endOffset:   loc[1],
				allowProbe:  s.allowProbe(matched),
			}
			if frag.Line > 0 {
				f.StartLine = frag.Line
			}
			allowed := false
			if byteMode {
				column := loc[0] - lineStartAtBytes(byteContent, loc[0])
				f.StartColumn = fragmentColumn(frag, column)
				allowed = s.Allowlist.allowedBytes(f, matchedBytes, lineAtBytes(byteContent, loc[0]), column)
			} else {
				column := loc[0] - lineStartAt(stringContent, loc[0])
				f.StartColumn = fragmentColumn(frag, column)
				allowed = s.Allowlist.Allowed(f, matched, lineAt(stringContent, loc[0]), column)
			}
			if allowed {
				continue
			}
			f.matchHash = sha256.Sum256([]byte(matched))
			if p.pemHeader != nil {
				f.pemMatch = true
				var remaining string
				if byteMode {
					remaining = string(byteContent[loc[0]:])
				} else {
					remaining = stringContent[loc[0]:]
				}
				canonical, legacy := completePEM(remaining)
				if canonical != "" {
					f.matchHash = sha256.Sum256([]byte(canonical))
				}
				if s.ShowSecret {
					f.pemValue, f.pemLegacy = canonical, legacy
					if frag.DecodePath == "" {
						f.pemLegacy = strings.ReplaceAll(f.pemLegacy, "\r\n", "\n")
					}
				}
			}
			f.awsMatch = p.Source == "builtin" && p.ID == "aws_secret_access_key"
			if s.Verify && p.Source == "builtin" && !overlapsValue(curlSpans, loc[0], loc[1]) {
				f.verificationPattern = p.ID
				f.rawSecret = matched
			}
			if !s.ShowSecret {
				// Redact both Match and Secret so JSON output never leaks
				// the raw value when --show-secret is not set.
				redacted := redact(matched)
				if overlapsValue(curlSpans, loc[0], loc[1]) {
					redacted = "[REDACTED]"
				}
				f.Match = redacted
				f.Secret = redacted
			}
			findings = append(findings, f)
			if generic != nil && p.Source == "builtin" {
				dedicated = append(dedicated, valueSpan{start: loc[0], end: loc[1]})
			}
		}
	}
	if generic != nil {
		if byteMode && stringContent == "" && containsAnyKeywordBytes(byteContent, genericKeywords) {
			stringContent = string(byteContent)
		}
		if excludesGoExpression == nil {
			goContext := newGoSourceContext(frag.FilePath, stringContent)
			excludesGoExpression = goContext.excludes
		}
		// Clone so sorting below cannot reorder querySpans through a shared backing array.
		spans := slices.Clone(querySpans)
		if frag.credentialKey != "" {
			value := strings.TrimSpace(stringContent)
			if value != "" && len(querySpans) == 0 {
				start := strings.Index(stringContent, value)
				spans = []valueSpan{{start: start, end: start + len(value), key: frag.credentialKey}}
			}
		} else {
			spans = append(spans, contextualAssignments(stringContent, urlSpans, frag.scalarStart)...)
		}
		// Accept generic inline-code values first so assignments nested in them collapse into one finding.
		slices.SortStableFunc(spans, func(a, b valueSpan) int {
			if a.inlineCode == b.inlineCode {
				return 0
			}
			if a.inlineCode {
				return -1
			}
			return 1
		})
		var acceptedInline []valueSpan
		for _, span := range spans {
			// acceptedInline is ordered and non-overlapping, so binary search finds the only candidate.
			if !span.inlineCode {
				i := sort.Search(len(acceptedInline), func(i int) bool { return acceptedInline[i].end >= span.end })
				if i < len(acceptedInline) && acceptedInline[i].start <= span.start {
					continue
				}
			}
			if frag.genericExemptKey != "" && span.key == frag.genericExemptKey {
				continue
			}
			if !span.query && excludesGoExpression(span.start, span.end) {
				continue
			}
			value := stringContent[span.start:span.end]
			if frag.issues != nil && (len(value) > maxGenericSafetyBytes ||
				len(value) > maxGenericValueLength && credentialKey(span.key)) &&
				!s.Allowlist.Allowed(Finding{File: frag.FilePath, Commit: frag.CommitSHA}, value, lineAt(stringContent, span.start), span.start-lineStartAt(stringContent, span.start)) {
				if len(value) > maxGenericSafetyBytes {
					frag.issues.oversizedGeneric = true
				} else {
					frag.issues.oversizedLiteral = true
				}
			}
			accepted := false
			if span.query {
				accepted = s.acceptsQueryValue(*generic, span.key, value)
			} else {
				accepted = s.acceptsGenericValue(*generic, span.key, value, frag.structuredLiteral)
			}
			if !accepted || overlapsValue(dedicated, span.start, span.end) ||
				!span.query && overlapsSortedValues(querySpans, span.start, span.end) ||
				(curl != nil && overlapsValue(curlSpans, span.start, span.end)) {
				continue
			}
			line, column := fragmentLine(frag, strings.Count(stringContent[:span.start], "\n")+1), span.start-lineStartAt(stringContent, span.start)
			if f, ok := s.makeFinding(*generic, frag, value, lineAt(stringContent, span.start), line, column); ok {
				// Inline-code values can absorb nested credentials, so mask them fully.
				if !s.ShowSecret && (credentialKey(span.key) || span.inlineCode) {
					f.Match, f.Secret = "[REDACTED]", "[REDACTED]"
				}
				if span.inlineCode {
					acceptedInline = append(acceptedInline, span)
				}
				f.startOffset, f.endOffset = span.start, span.end
				f.urlQueryValue = span.query
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func overlapsValue(spans []valueSpan, start, end int) bool {
	return slices.ContainsFunc(spans, func(other valueSpan) bool { return other.start < end && start < other.end })
}

func (s *Scanner) curlFinding(frag Fragment, p Pattern, content string, span valueSpan) (Finding, bool) {
	line := fragmentLine(frag, strings.Count(content[:span.start], "\n")+1)
	column := span.start - lineStartAt(content, span.start)
	f, ok := s.makeFinding(p, frag, content[span.start:span.end], lineAt(content, span.start), line, column)
	if !s.ShowSecret {
		f.Match, f.Secret = "[REDACTED]", "[REDACTED]"
	}
	f.startOffset, f.endOffset = span.start, span.end
	f.curlPassword = true
	return f, ok
}

func (s *Scanner) makeFinding(p Pattern, frag Fragment, value, lineText string, line, column int) (Finding, bool) {
	f := Finding{
		PatternID: p.ID, TokenType: p.TokenType, DisplayName: p.DisplayName,
		Commit: frag.CommitSHA, Author: frag.Author, Date: frag.Date, File: frag.FilePath,
		StartLine: line, StartColumn: fragmentColumn(frag, column), Match: value, Secret: value, Source: frag.Source,
		SessionID: frag.SessionID, SessionName: s.redactMetadata(frag.SessionName), Workspace: s.redactMetadata(frag.Workspace),
		DecodePath: frag.DecodePath, allowProbe: s.allowProbe(value),
	}
	if s.Allowlist.Allowed(f, value, lineText, column) {
		return Finding{}, false
	}
	f.matchHash = sha256.Sum256([]byte(value))
	if !s.ShowSecret {
		f.Match, f.Secret = redact(value), redact(value)
	}
	return f, true
}

func fragmentLine(f Fragment, relative int) int {
	if f.Line > 0 {
		return f.Line
	}
	return max(f.BaseLine, 1) + relative - 1
}

func fragmentColumn(f Fragment, byteIndex int) int {
	if f.sourceColumn == 0 {
		return byteIndex + 1
	}
	if f.columnOffset >= 0 && byteIndex >= f.columnOffset {
		return f.sourceColumn + byteIndex - f.columnOffset
	}
	return f.sourceColumn
}

// Scan collects the fragments produced by src and returns every finding
// detected by the scanner. It keeps command handlers free of scan
// orchestration logic.
func Scan(src Source, scanner *Scanner) ([]Finding, error) {
	// Gate the per-fragment bookkeeping used only for the debug summary so it
	// allocates nothing and does no extra work when debug logging is disabled.
	debugEnabled := slog.Default().Enabled(context.Background(), slog.LevelDebug)
	var findings []Finding
	var commits, files map[string]struct{}
	if debugEnabled {
		commits = make(map[string]struct{})
		files = make(map[string]struct{})
	}
	fragmentCount := 0
	type findingKey struct {
		file, commit, pattern string
		matchHash             [32]byte
		line, column          int
	}
	seen := make(map[findingKey]struct{})
	handle := func(frag Fragment) error {
		fragmentCount++
		fragFindings, _ := scanner.ScanContent(frag, frag.lines)
		if debugEnabled {
			logger.Debug("scanned fragment", "commit", frag.CommitSHA, "file", frag.FilePath, "base_line", frag.BaseLine, "findings", len(fragFindings))
			if frag.CommitSHA != "" {
				commits[frag.CommitSHA] = struct{}{}
			}
			if frag.FilePath != "" {
				files[frag.FilePath] = struct{}{}
			}
		}
		for _, finding := range fragFindings {
			key := findingKey{file: finding.File, commit: finding.Commit, pattern: finding.PatternID, matchHash: finding.matchHash}
			if finding.blockValue {
				key.line, key.column = finding.StartLine, finding.StartColumn
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			findings = append(findings, finding)
		}
		return nil
	}

	// Prefer streaming so the source can release each fragment's content as it
	// is scanned instead of holding the whole run in memory at once.
	if streamer, ok := src.(FragmentStreamer); ok {
		logger.Debug("streaming fragments", "patterns", len(scanner.Patterns))
		if err := streamer.StreamFragments(handle); err != nil {
			return nil, err
		}
	} else {
		fragments, err := src.Fragments()
		if err != nil {
			return nil, err
		}
		logger.Debug("scanning fragments", "fragments", len(fragments), "patterns", len(scanner.Patterns))
		for _, frag := range fragments {
			if err := handle(frag); err != nil {
				return nil, err
			}
		}
	}
	if debugEnabled {
		logger.Debug("scan completed", "fragments", fragmentCount, "commits", len(commits), "files", len(files), "findings", len(findings))
	}
	return findings, nil
}

func containsAnyKeyword(content string, keywords []string) bool {
	lower := strings.ToLower(content)
	for _, keyword := range keywords {
		if strings.Contains(lower, strings.ToLower(keyword)) {
			return true
		}
	}
	return false
}

// keywordChunkSize bounds the lowercased copy made by containsAnyKeywordBytes.
const keywordChunkSize = 1 << 20

// containsAnyKeywordBytes reports whether content contains any keyword,
// case-insensitively like containsAnyKeyword, while lowercasing only a bounded
// chunk at a time. Chunks overlap so matches spanning a boundary are found.
func containsAnyKeywordBytes(content []byte, keywords []string) bool {
	lowerKeywords := make([][]byte, 0, len(keywords))
	overlap := 0
	for _, keyword := range keywords {
		lk := []byte(strings.ToLower(keyword))
		if len(lk) == 0 {
			return true
		}
		lowerKeywords = append(lowerKeywords, lk)
		// Lowercasing can change a rune's encoded length, so allow for the
		// widest UTF-8 rune per keyword byte when sizing the overlap.
		if n := len(lk) * utf8.UTFMax; n > overlap {
			overlap = n
		}
	}
	for start := 0; start < len(content); {
		end := start + keywordChunkSize + overlap
		if end >= len(content) {
			end = len(content)
		} else {
			for end < len(content) && !utf8.RuneStart(content[end]) {
				end++
			}
		}
		lower := bytes.ToLower(content[start:end])
		for _, lk := range lowerKeywords {
			if bytes.Contains(lower, lk) {
				return true
			}
		}
		if end == len(content) {
			break
		}
		start += keywordChunkSize
		for start < len(content) && !utf8.RuneStart(content[start]) {
			start++
		}
	}
	return false
}

// lineAt returns the full line of content containing byte offset idx.
// lineStartAt returns the byte offset of the start of the line containing idx.
func lineStartAt(content string, idx int) int {
	return lineStartAtBytes([]byte(content), idx)
}

func lineStartAtBytes(content []byte, idx int) int {
	if idx < 0 || idx > len(content) {
		return 0
	}
	return bytes.LastIndexByte(content[:idx], '\n') + 1
}

func lineAt(content string, idx int) string {
	return string(lineAtBytes([]byte(content), idx))
}

func lineAtBytes(content []byte, idx int) []byte {
	if idx < 0 || idx > len(content) {
		return nil
	}
	start := lineStartAtBytes(content, idx)
	end := bytes.IndexByte(content[idx:], '\n')
	if end < 0 {
		return content[start:]
	}
	return content[start : idx+end]
}

// redact masks the middle of a secret, keeping a few characters on each end
// for identification purposes.
func redact(secret string) string {
	if len(secret) <= 8 {
		return strings.Repeat("*", len(secret))
	}
	return secret[:4] + strings.Repeat("*", len(secret)-8) + secret[len(secret)-4:]
}
