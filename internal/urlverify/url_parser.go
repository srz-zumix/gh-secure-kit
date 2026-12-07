package urlverify

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ParseURL validates and parses a GitHub URL for blob or alert access.
// Supported formats:
// - https://HOST/OWNER/REPO/blob/REF/PATH[#LSTART[-LEND]]
// - https://HOST/OWNER/REPO/security/secret-scanning/NUMBER
func ParseURL(urlStr string) (*ParsedURL, error) {
	if urlStr == "" {
		return nil, fmt.Errorf("URL is empty")
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}

	// Validate scheme
	if u.Scheme != "https" {
		return nil, fmt.Errorf("URL scheme must be https, got %s", u.Scheme)
	}

	// Normalize host (remove port, userinfo)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("URL host is empty")
	}

	// Check for userinfo (should not be present)
	if u.User != nil {
		return nil, fmt.Errorf("URL must not contain userinfo")
	}

	// Parse path
	pathParts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(pathParts) < 3 {
		return nil, fmt.Errorf("URL path is too short")
	}

	owner := pathParts[0]
	repo := pathParts[1]

	if owner == "" || repo == "" {
		return nil, fmt.Errorf("URL owner or repo is empty")
	}

	// Determine URL type (blob or alert)
	if len(pathParts) >= 4 && pathParts[2] == "blob" {
		return parseBlobURL(host, owner, repo, pathParts[3:], u)
	}

	if len(pathParts) >= 5 && pathParts[2] == "security" && pathParts[3] == "secret-scanning" {
		return parseAlertURL(host, owner, repo, pathParts[4:], u)
	}

	return nil, fmt.Errorf("URL type not supported: path=%s", u.Path)
}

func parseBlobURL(host, owner, repo string, parts []string, u *url.URL) (*ParsedURL, error) {
	if len(parts) < 2 {
		return nil, fmt.Errorf("blob URL requires ref and path")
	}

	ref := parts[0]
	path := strings.Join(parts[1:], "/")

	if ref == "" {
		return nil, fmt.Errorf("ref is empty")
	}

	if path == "" {
		return nil, fmt.Errorf("path is empty")
	}

	startLine := 0
	endLine := 0

	// Parse line anchor: #LSTART or #LSTART-LEND
	if u.Fragment != "" {
		lineRange := parseLineAnchor(u.Fragment)
		if lineRange != nil {
			startLine = lineRange.Start
			endLine = lineRange.End
		}
	}

	result := &ParsedURL{
		Host:       host,
		Owner:      owner,
		Repo:       repo,
		Type:       "blob",
		Ref:        ref,
		Path:       path,
		StartLine:  startLine,
		EndLine:    endLine,
		QueryParam: parseQuery(u),
	}

	return result, nil
}

func parseAlertURL(host, owner, repo string, parts []string, u *url.URL) (*ParsedURL, error) {
	if len(parts) < 1 || parts[0] == "" {
		return nil, fmt.Errorf("alert URL requires alert number")
	}

	alertNum, err := strconv.Atoi(parts[0])
	if err != nil || alertNum <= 0 {
		return nil, fmt.Errorf("alert number must be a positive integer")
	}

	result := &ParsedURL{
		Host:       host,
		Owner:      owner,
		Repo:       repo,
		Type:       "alert",
		AlertNum:   alertNum,
		QueryParam: parseQuery(u),
	}

	return result, nil
}

// LineRange represents start and end line numbers.
type LineRange struct {
	Start int
	End   int
}

// parseLineAnchor parses a line anchor like "L10" or "L10-L20".
// Note: This parser assumes the fragment is properly encoded without slashes.
func parseLineAnchor(fragment string) *LineRange {
	// Remove query-style parameters if present
	if idx := strings.Index(fragment, "&"); idx >= 0 {
		fragment = fragment[:idx]
	}

	// Match pattern: L<number> or L<number>-L<number>
	re := regexp.MustCompile(`^L(\d+)(?:-L(\d+))?$`)
	matches := re.FindStringSubmatch(fragment)
	if len(matches) == 0 {
		return nil
	}

	startLine, _ := strconv.Atoi(matches[1])
	if startLine <= 0 {
		return nil
	}

	endLine := startLine
	if len(matches) > 2 && matches[2] != "" {
		end, _ := strconv.Atoi(matches[2])
		if end > 0 && end >= startLine {
			endLine = end
		}
	}

	return &LineRange{Start: startLine, End: endLine}
}

// parseQuery extracts query parameters, ignoring display-only params.
func parseQuery(u *url.URL) map[string]string {
	result := make(map[string]string)
	for key, values := range u.Query() {
		if len(values) > 0 {
			result[key] = values[0]
		}
	}
	return result
}

// NormalizeHost normalizes a GitHub host.
func NormalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.ToLower(host)
	return strings.TrimSuffix(host, "/")
}

