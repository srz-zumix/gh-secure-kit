package codeql

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewGetCmd returns the code-scanning codeql get command
func NewGetCmd() *cobra.Command {
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "get <language>",
		Short: "Get a CodeQL database",
		Long:  "Gets a CodeQL database for a language in a repository.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			language := args[0]

			repository, err := parser.Repository(parser.RepositoryInput(repo))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			database, err := gh.GetCodeQLDatabase(ctx, client, repository, language)
			if err != nil {
				return fmt.Errorf("failed to get CodeQL database: %w", err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderCodeQLDatabase(database)
		},
	}
	cmd.Flags().StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
