package securityadvisories

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/renderoutput"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewGetCmd returns the security-advisories get command.
func NewGetCmd() *cobra.Command {
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "get <ghsa-id>",
		Short: "Get a repository security advisory",
		Long:  "Get a repository security advisory by its GHSA identifier.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ghsaID := args[0]

			repository, err := parser.Repository(parser.RepositoryInput(repo))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			advisory, err := gh.GetRepositorySecurityAdvisory(ctx, client, repository, ghsaID)
			if err != nil {
				return fmt.Errorf("failed to get repository security advisory: %w", err)
			}

			return renderoutput.RenderDetail(render.NewRenderer(renderOptions), advisory, (*render.Renderer).RenderRepositorySecurityAdvisory)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
