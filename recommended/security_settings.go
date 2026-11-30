package recommended

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/cli/go-gh/v2/pkg/repository"
	"github.com/google/go-github/v93/github"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
)

type securityDefaultConfiguration struct {
	DefaultForNewRepos string                     `json:"default_for_new_repos"`
	Configuration      map[string]json.RawMessage `json:"configuration"`
}

func getSecuritySettings(ctx context.Context, g *gh.GitHubClient, path string, result any) error {
	client := g.GetClient()
	req, err := client.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("create security settings request: %w", err)
	}
	if _, err := client.Do(req, result); err != nil {
		return fmt.Errorf("get security settings: %w", err)
	}
	return nil
}

// getRepositoryWithSecurityAnalysis fetches the repository once and returns
// both the typed metadata and the raw security_and_analysis object, so the
// Advanced Security checks do not need a second request.
func getRepositoryWithSecurityAnalysis(ctx context.Context, g *gh.GitHubClient, repo repository.Repository) (*github.Repository, map[string]json.RawMessage, error) {
	var raw json.RawMessage
	path := fmt.Sprintf("repos/%s/%s", url.PathEscape(repo.Owner), url.PathEscape(repo.Name))
	if err := getSecuritySettings(ctx, g, path, &raw); err != nil {
		return nil, nil, err
	}
	var repoInfo github.Repository
	if err := json.Unmarshal(raw, &repoInfo); err != nil {
		return nil, nil, fmt.Errorf("decode repository: %w", err)
	}
	var response struct {
		SecurityAndAnalysis map[string]json.RawMessage `json:"security_and_analysis"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, nil, fmt.Errorf("decode repository security_and_analysis: %w", err)
	}
	return &repoInfo, response.SecurityAndAnalysis, nil
}

// getSecurityDefaults fetches the organization default code security
// configurations once and returns both the typed and raw representations.
func getSecurityDefaults(ctx context.Context, g *gh.GitHubClient, repo repository.Repository) ([]*github.CodeSecurityConfigurationWithDefaultForNewRepos, []securityDefaultConfiguration, error) {
	var raw json.RawMessage
	path := fmt.Sprintf("orgs/%s/code-security/configurations/defaults", url.PathEscape(repo.Owner))
	if err := getSecuritySettings(ctx, g, path, &raw); err != nil {
		return nil, nil, err
	}
	var typed []*github.CodeSecurityConfigurationWithDefaultForNewRepos
	if err := json.Unmarshal(raw, &typed); err != nil {
		return nil, nil, fmt.Errorf("decode default code security configurations: %w", err)
	}
	var defaults []securityDefaultConfiguration
	if err := json.Unmarshal(raw, &defaults); err != nil {
		return nil, nil, fmt.Errorf("decode default code security configurations: %w", err)
	}
	return typed, defaults, nil
}

func getAIScanSettings(ctx context.Context, g *gh.GitHubClient, repo repository.Repository, scope Scope) (map[string]json.RawMessage, error) {
	var path string
	if scope == ScopeOrganization {
		path = fmt.Sprintf("orgs/%s/code-scanning/ai-scan", url.PathEscape(repo.Owner))
	} else {
		path = fmt.Sprintf("repos/%s/%s/code-scanning/ai-scan", url.PathEscape(repo.Owner), url.PathEscape(repo.Name))
	}
	var settings map[string]json.RawMessage
	if err := getSecuritySettings(ctx, g, path, &settings); err != nil {
		return nil, err
	}
	return settings, nil
}

func fatalSecuritySettingsError(err error) bool {
	return isAccessDenied(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func securityStringField(object map[string]json.RawMessage, field string) (string, bool) {
	raw, ok := object[field]
	if !ok {
		return "", false
	}
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return "", false
	}
	return *value, true
}

func repositorySecurityStatus(analysis map[string]json.RawMessage, field string) (string, bool) {
	raw, ok := analysis[field]
	if !ok {
		return "", false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return "", false
	}
	return securityStringField(object, "status")
}
