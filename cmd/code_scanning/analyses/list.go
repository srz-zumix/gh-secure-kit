package analyses

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewListCmd returns the code-scanning analyses list command
func NewListCmd() *cobra.Command {
	var repo string
	var sarifID string
	var ref string
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List code scanning analyses",
		Long:  "Lists the details of all code scanning analyses for a repository, starting with the most recent.",
		RunE: func(cmd *cobra.Command, args []string) error {
			repository, err := parser.Repository(parser.RepositoryInput(repo))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			listOpts := &gh.ListCodeScanningAnalysesOptions{
				SARIFID: sarifID,
				Ref:     ref,
			}

			ctx := cmd.Context()
			analyses, err := gh.ListCodeScanningAnalyses(ctx, client, repository, listOpts)
			if err != nil {
				return fmt.Errorf("failed to list code scanning analyses: %w", err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderCodeScanningAnalyses(analyses)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo'")
	f.StringVar(&sarifID, "sarif-id", "", "Filter analyses belonging to the same SARIF upload")
	f.StringVar(&ref, "ref", "", "Filter by Git ref (branch or tag)")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
