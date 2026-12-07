package urlverify

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// HostAuth represents authentication information for a GitHub host.
type HostAuth struct {
	Host  string
	Token string
	User  string
}

// GetHostAuth retrieves authentication token for a specific host using `gh auth token`.
// If account is specified, it uses that account; otherwise, it uses the default active account.
func GetHostAuth(ctx context.Context, host string, account string) (*HostAuth, error) {
	host = NormalizeHost(host)

	var args []string
	args = append(args, "auth", "token")
	args = append(args, "--hostname", host)
	if account != "" {
		args = append(args, "--user", account)
	}

	cmd := exec.CommandContext(ctx, "gh", args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to get auth token for %s: %w", host, err)
	}

	token := strings.TrimSpace(string(output))
	if token == "" {
		return nil, fmt.Errorf("no auth token available for %s", host)
	}

	return &HostAuth{
		Host:  host,
		Token: token,
	}, nil
}

// GetDefaultHost returns the default GitHub host.
func GetDefaultHost(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "gh", "config", "get", "host")
	output, err := cmd.Output()
	if err != nil {
		// Fall back to github.com if config is not set
		return "github.com", nil
	}

	host := strings.TrimSpace(string(output))
	if host == "" {
		return "github.com", nil
	}

	return host, nil
}

// IsValidGitHubHost checks if a host is a valid, authenticated GitHub host.
// Valid hosts are github.com or any GHES host with available authentication.
func IsValidGitHubHost(ctx context.Context, host string) bool {
	host = NormalizeHost(host)

	// Always allow github.com
	if host == "github.com" {
		return true
	}

	// For other hosts, check if they have authentication configured
	_, err := GetHostAuth(ctx, host, "")
	return err == nil
}
