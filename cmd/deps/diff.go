package deps

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewDiffCmd returns the deps diff command
func NewDiffCmd() *cobra.Command {
	var repo string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "diff <basehead>",
		Short: "Show dependency diff between two commits, tags, or branches",
		Long:  "Show dependency changes between two commits, tags, or branches using the GitHub dependency-graph compare API.\nThe basehead argument must be in the format <base>...<head> (e.g. main...feature/branch).",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			basehead := args[0]
			if parts := strings.Split(basehead, "..."); len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return fmt.Errorf("invalid <basehead> %q: expected <base>...<head>", basehead)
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
			changes, err := gh.GetRepositoryDependencyGraphDiff(ctx, client, repository, basehead)
			if err != nil {
				return fmt.Errorf("failed to get dependency diff: %w", err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderDependencyChanges(changes, nil)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
