package automatedsecurityfixes

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewStatusCmd returns the automated-security-fixes status command.
func NewStatusCmd() *cobra.Command {
	var owner string
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Get the status of automated security fixes for a repository",
		Long:  "Get the status of automated security fixes for a repository, including whether it is enabled and paused. Output defaults to a field/value table; use --format json, markdown, or md to change the format. --jq and --template require --format json.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			repository, err := parser.Repository(parser.RepositoryInput(repo), parser.RepositoryOwner(owner))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}
			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}
			status, err := gh.GetAutomatedSecurityFixes(cmd.Context(), client, repository)
			if err != nil {
				return fmt.Errorf("failed to get automated security fixes status: %w", err)
			}
			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderRepositorySecurityFeatureStatus(status)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&owner, "owner", "o", "", "The organization name")
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
