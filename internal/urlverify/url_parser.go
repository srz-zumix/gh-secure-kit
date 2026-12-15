package urlverify

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	lineAnchorPattern  = regexp.MustCompile(`^L([0-9]+)(?:-L([0-9]+))?$`)
	alertNumberPattern = regexp.MustCompile(`^[0-9]+$`)
)

const (
	maxURLLength       = 8192
	maxURLPathSegments = 128
)

// ErrCommitURL reports that a commit page URL was given instead of a blob URL.
var ErrCommitURL = errors.New("commit URLs are not supported; use a blob URL such as https://HOST/OWNER/REPO/blob/<commit-sha>/<path>")

// ParseURL validates and parses a GitHub blob or Secret Scanning alert URL.
func ParseURL(rawURL string) (*ParsedURL, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("URL is empty")
	}
	if len(rawURL) > maxURLLength {
		return nil, fmt.Errorf("URL exceeds the supported size limit")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("URL is malformed")
	}
	if u.Scheme != "https" || u.Opaque != "" {
		return nil, fmt.Errorf("URL must use HTTPS")
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL must not contain userinfo")
	}
	host, err := normalizeURLAuthority(u)
	if err != nil {
		return nil, err
	}

	escapedPath := u.EscapedPath()
	if !strings.HasPrefix(escapedPath, "/") || strings.HasPrefix(escapedPath, "//") || strings.HasSuffix(escapedPath, "/") {
		return nil, fmt.Errorf("URL path is invalid")
	}
	escapedParts := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	if len(escapedParts) > maxURLPathSegments {
		return nil, fmt.Errorf("URL path exceeds the supported number of segments")
	}
	if len(escapedParts) < 3 || escapedParts[0] == "" || escapedParts[1] == "" {
		return nil, fmt.Errorf("URL path must include an owner and repository")
	}
	parts := make([]string, len(escapedParts))
	for i, part := range escapedParts {
		parts[i], err = decodePathSegment(part)
		if err != nil {
			return nil, err
		}
	}
	owner, repo := parts[0], parts[1]

	if len(parts) >= 4 && parts[2] == "blob" {
		return parseBlobURL(host, owner, repo, parts[3:], u.Fragment)
	}
	if len(parts) == 5 && parts[2] == "security" && parts[3] == "secret-scanning" {
		return parseAlertURL(host, owner, repo, parts[4])
	}
	if len(parts) >= 3 && parts[2] == "commit" {
		return nil, ErrCommitURL
	}
	return nil, fmt.Errorf("URL path is not a supported blob or alert URL")
}

func normalizeURLAuthority(u *url.URL) (string, error) {
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.ContainsAny(hostname, " \t\r\n") {
		return "", fmt.Errorf("URL host is invalid")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("URL port is invalid")
		}
		if n == 443 && hostname == "github.com" {
			port = ""
		}
	}
	if port != "" {
		return net.JoinHostPort(hostname, port), nil
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]", nil
	}
	return strings.TrimSuffix(hostname, "."), nil
}

func decodePathSegment(segment string) (string, error) {
	decoded, err := url.PathUnescape(segment)
	if err != nil || decoded == "" || decoded == "." || decoded == ".." {
		return "", fmt.Errorf("URL contains an invalid path segment")
	}
	if strings.ContainsAny(decoded, "/\\") || strings.ContainsRune(decoded, 0) {
		return "", fmt.Errorf("URL contains an encoded path separator")
	}
	for _, r := range decoded {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("URL contains a control character")
		}
	}
	return decoded, nil
}

func parseBlobURL(host, owner, repo string, refPath []string, fragment string) (*ParsedURL, error) {
	if len(refPath) < 2 {
		return nil, fmt.Errorf("blob URL requires a ref and file path")
	}
	startLine, endLine := 0, 0
	lineRange := false
	var err error
	if fragment != "" {
		matches := lineAnchorPattern.FindStringSubmatch(fragment)
		if len(matches) == 0 {
			return nil, fmt.Errorf("blob URL line anchor is invalid")
		}
		startLine, err = strconv.Atoi(matches[1])
		if err != nil {
			return nil, fmt.Errorf("blob URL line range is invalid")
		}
		endLine = startLine
		if len(matches) > 2 && matches[2] != "" {
			lineRange = true
			endLine, err = strconv.Atoi(matches[2])
			if err != nil {
				return nil, fmt.Errorf("blob URL line range is invalid")
			}
		}
		if startLine < 1 || endLine < startLine {
			return nil, fmt.Errorf("blob URL line range is invalid")
		}
	}

	return &ParsedURL{
		Host:      host,
		Owner:     owner,
		Repo:      repo,
		Type:      "blob",
		Ref:       refPath[0],
		Path:      strings.Join(refPath[1:], "/"),
		StartLine: startLine,
		EndLine:   endLine,
		LineRange: lineRange,
		RefPath:   append([]string(nil), refPath...),
	}, nil
}

func parseAlertURL(host, owner, repo, rawNumber string) (*ParsedURL, error) {
	if !alertNumberPattern.MatchString(rawNumber) {
		return nil, fmt.Errorf("alert number must be a positive integer")
	}
	alertNumber, err := strconv.Atoi(rawNumber)
	if err != nil || alertNumber <= 0 {
		return nil, fmt.Errorf("alert number must be a positive integer")
	}
	return &ParsedURL{
		Host:     host,
		Owner:    owner,
		Repo:     repo,
		Type:     "alert",
		AlertNum: alertNumber,
	}, nil
}

// NormalizeHost normalizes a hostname while preserving a non-default port.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if parsed, err := url.Parse("//" + host); err == nil && parsed.Hostname() != "" {
		port := parsed.Port()
		if port == "443" && parsed.Hostname() == "github.com" {
			port = ""
		}
		if port != "" {
			return net.JoinHostPort(parsed.Hostname(), port)
		}
		if strings.Contains(parsed.Hostname(), ":") {
			return "[" + parsed.Hostname() + "]"
		}
		return parsed.Hostname()
	}
	return host
}
