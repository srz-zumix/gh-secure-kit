package sarif

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewGetCmd returns the code-scanning sarif get command
func NewGetCmd() *cobra.Command {
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "get <sarif-id>",
		Short: "Get information about a SARIF upload",
		Long:  "Gets information about a SARIF upload, including the processing status and the URL of the analysis.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sarifID := args[0]

			repository, err := parser.Repository(parser.RepositoryInput(repo))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			upload, err := gh.GetSARIF(ctx, client, repository, sarifID)
			if err != nil {
				return fmt.Errorf("failed to get SARIF upload info: %w", err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderSARIFUpload(upload)
		},
	}
	cmd.Flags().StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
