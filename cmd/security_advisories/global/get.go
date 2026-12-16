package globaladvisories

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/renderoutput"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewGetCmd returns the security-advisories global get command.
func NewGetCmd() *cobra.Command {
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "get <ghsa-id>",
		Short: "Get a global security advisory",
		Long:  "Get a global security advisory from the GitHub Advisory Database by its GHSA identifier.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ghsaID := args[0]

			client, err := gh.NewGitHubClient()
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			advisory, err := gh.GetGlobalSecurityAdvisory(ctx, client, ghsaID)
			if err != nil {
				return fmt.Errorf("failed to get global security advisory: %w", err)
			}

			return renderoutput.RenderDetail(render.NewRenderer(renderOptions), advisory, (*render.Renderer).RenderGlobalSecurityAdvisory)
		},
	}
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
