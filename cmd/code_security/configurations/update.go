package configurations

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewUpdateCmd returns the code-security configurations update command
func NewUpdateCmd() *cobra.Command {
	var owner string
	var renderOptions render.RendererOptions
	configOpts := &gh.CodeSecurityConfigurationOptions{}

	cmd := &cobra.Command{
		Use:   "update <configuration-id>",
		Short: "Update a code security configuration",
		Long:  "Update a code security configuration in an organization. Only specified fields are sent.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid configuration id %q: %w", args[0], err)
			}
			repository, err := parser.Repository(parser.RepositoryOwner(owner))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(repository)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			ctx := cmd.Context()
			c, err := gh.UpdateCodeSecurityConfiguration(ctx, client, repository, id, configOpts)
			if err != nil {
				return fmt.Errorf("failed to update code security configuration: %w", err)
			}

			renderer := render.NewRenderer(renderOptions)
			return renderer.RenderCodeSecurityConfiguration(c)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&owner, "owner", "o", "", "The organization name")
	addConfigFeatureFlags(cmd, configOpts)
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)
	return cmd
}
