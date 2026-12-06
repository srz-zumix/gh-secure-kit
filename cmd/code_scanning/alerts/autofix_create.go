package alerts

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewAutofixCreateCmd returns the code-scanning alerts autofix create command.
func NewAutofixCreateCmd() *cobra.Command {
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "create <alert-number>",
		Short: "Create an autofix for a code scanning alert",
		Long: `Create an autofix for a code scanning alert.

Returns 200 OK if an autofix already exists, or 202 Accepted if a new one is being generated.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			alertNumber, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid alert number %q: %w", args[0], err)
			}

			repository, err := parser.Repository(parser.RepositoryInput(repo))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			autofix, err := gh.CreateCodeScanningAutofix(ctx, client, repository, alertNumber)
			if err != nil {
				return fmt.Errorf("failed to create autofix for code scanning alert #%d: %w", alertNumber, err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderCodeScanningAutofix(autofix)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
