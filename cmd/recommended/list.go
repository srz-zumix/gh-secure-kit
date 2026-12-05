package recommended

import (
	"fmt"

	"github.com/cli/cli/v2/pkg/cmdutil"
	"github.com/spf13/cobra"
	catalog "github.com/srz-zumix/gh-secure-kit/recommended"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewListCmd returns the recommended list command
func NewListCmd() *cobra.Command {
	var scope string
	var severity string
	var fixableOnly bool
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the catalog of recommended GitHub security rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			filter := catalog.Filter{
				Scope:       catalog.Scope(scope),
				MinSeverity: catalog.Severity(severity),
				OnlyFixable: fixableOnly,
			}
			rules := filter.Apply(catalog.AllRules())
			if err := catalog.RenderRules(renderOptions, rules); err != nil {
				return fmt.Errorf("failed to render rules: %w", err)
			}
			return nil
		},
	}
	f := cmd.Flags()
	cmdutil.StringEnumFlag(cmd, &scope, "scope", "", "", []string{string(catalog.ScopeRepository), string(catalog.ScopeOrganization)}, "Only list rules for this scope")
	cmdutil.StringEnumFlag(cmd, &severity, "severity", "", "", catalog.Severities, "Only list rules at or above this severity")
	f.BoolVar(&fixableOnly, "fixable-only", false, "Only list rules that can be fixed with 'recommended apply'")
	if err := cmdflags.AddRendererFormatFlags(cmd, &renderOptions); err != nil {
		cmd.PreRunE = func(*cobra.Command, []string) error {
			return fmt.Errorf("failed to configure output format: %w", err)
		}
	}
	return cmd
}
