package urlverify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/cli/go-gh/v2/pkg/auth"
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
	return getHostAuth(ctx, host, account, "")
}

// GetHostAuthExcludingEnv retrieves host authentication without passing a named environment variable to gh.
func GetHostAuthExcludingEnv(ctx context.Context, host string, account, excludedEnv string) (*HostAuth, error) {
	return getHostAuth(ctx, host, account, excludedEnv)
}

func getHostAuth(ctx context.Context, host string, account, excludedEnv string) (*HostAuth, error) {
	host = NormalizeHost(host)
	if !IsKnownHost(host, auth.KnownHosts()) {
		return nil, fmt.Errorf("host is not configured in gh authentication")
	}

	var args []string
	args = append(args, "auth", "token")
	args = append(args, "--hostname", host)
	if account != "" {
		args = append(args, "--user", account)
	}

	cmd := exec.CommandContext(ctx, "gh", args...)
	if excludedEnv != "" {
		cmd.Env = environmentWithout(os.Environ(), excludedEnv)
	}
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to get authentication for configured host")
	}

	token := strings.TrimSpace(string(output))
	if token == "" {
		return nil, fmt.Errorf("no authentication token available for configured host")
	}

	return &HostAuth{
		Host:  host,
		Token: token,
		User:  account,
	}, nil
}

func environmentWithout(environment []string, name string) []string {
	if name == "" {
		return environment
	}
	filtered := make([]string, 0, len(environment))
	for _, entry := range environment {
		separator := strings.IndexByte(entry, '=')
		if separator < 0 {
			filtered = append(filtered, entry)
			continue
		}
		entryName := entry[:separator]
		matches := entryName == name
		if runtime.GOOS == "windows" {
			matches = strings.EqualFold(entryName, name)
		}
		if !matches {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

// IsKnownHost reports whether host appears in gh's configured host inventory.
func IsKnownHost(host string, hosts []string) bool {
	host = NormalizeHost(host)
	for _, known := range hosts {
		if NormalizeHost(known) == host {
			return true
		}
	}
	return false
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

	return IsKnownHost(host, auth.KnownHosts())
}
