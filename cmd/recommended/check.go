package recommended

import (
	"fmt"
	"strings"

	"github.com/cli/cli/v2/pkg/cmdutil"
	"github.com/spf13/cobra"
	catalog "github.com/srz-zumix/gh-secure-kit/recommended"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/gh"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewCheckCmd returns the recommended check command
func NewCheckCmd() *cobra.Command {
	var owner string
	var repo string
	var severity string
	var status string
	var ruleIDs []string
	var ignoreIDs []string
	var configFile string
	var fixableOnly bool
	var exitCode bool
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check a repository or organization against recommended GitHub security settings",
		Long: `Check a repository or organization against recommended GitHub security
settings, inspired by microsoft/ghqr.

Use --repo to check a single repository against repository-scoped rules.
Use --owner to check an organization against organization-scoped rules.
--repo and --owner are mutually exclusive.
Use --config to load ignored rule IDs and ignored targets from a YAML configuration.
By default, .gh-secure-kit-recommended.yml is loaded from the current directory
if present. Configured ignore IDs are combined with explicit --ignore flags.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if unknown := catalog.UnknownRuleIDs(append(append([]string{}, ruleIDs...), ignoreIDs...)); len(unknown) > 0 {
				return fmt.Errorf("unknown rule ID(s): %s", strings.Join(unknown, ", "))
			}
			cfg, err := catalog.ResolveConfig(configFile)
			if err != nil {
				return fmt.Errorf("failed to load recommended configuration: %w", err)
			}
			targetIgnores, err := cfg.TargetIgnores()
			if err != nil {
				return fmt.Errorf("failed to load recommended configuration: %w", err)
			}

			target, err := parser.Repository(parser.RepositoryInput(repo), parser.RepositoryOwner(owner))
			if err != nil {
				return fmt.Errorf("failed to parse repository: %w", err)
			}

			client, err := gh.NewGitHubClientWithRepo(target)
			if err != nil {
				return fmt.Errorf("failed to create GitHub client: %w", err)
			}

			filter := catalog.Filter{
				MinSeverity: catalog.Severity(severity),
				IDs:         ruleIDs,
				IgnoreIDs:   append(append([]string{}, ignoreIDs...), cfg.IgnoreIDs()...),
				OnlyFixable: fixableOnly,
			}

			ctx := cmd.Context()
			var results []catalog.Result
			if target.Name != "" {
				filter.Scope = catalog.ScopeRepository
				rules := filter.Apply(catalog.AllRules())
				results, _, err = catalog.EvaluateRepository(ctx, client, target, rules, targetIgnores)
				if err != nil {
					return fmt.Errorf("failed to check repository '%s/%s': %w", target.Owner, target.Name, err)
				}
			} else {
				filter.Scope = catalog.ScopeOrganization
				rules := filter.Apply(catalog.AllRules())
				results, _, err = catalog.EvaluateOrganization(ctx, client, target, rules, targetIgnores)
				if err != nil {
					return fmt.Errorf("failed to check organization '%s': %w", target.Owner, err)
				}
			}

			displayed := results
			if status != "" {
				filtered := make([]catalog.Result, 0, len(results))
				for _, res := range results {
					if string(res.Status) == status {
						filtered = append(filtered, res)
					}
				}
				displayed = filtered
			}

			if err := catalog.RenderResults(renderOptions, displayed); err != nil {
				return fmt.Errorf("failed to render results: %w", err)
			}

			// --exit-code reflects every evaluated rule, so the cosmetic --status
			// display filter must not hide failures from the exit status.
			if exitCode {
				for _, res := range results {
					if res.Status == catalog.StatusFail {
						cmd.SilenceUsage = true
						return fmt.Errorf("one or more recommended settings checks failed")
					}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&owner, "owner", "o", "", "The organization name (checks organization-scoped rules)")
	f.StringVarP(&repo, "repo", "R", "", "The repository in the format 'owner/repo' (checks repository-scoped rules)")
	cmdutil.StringEnumFlag(cmd, &severity, "severity", "", "", catalog.Severities, "Only show findings at or above this severity")
	cmdutil.StringEnumFlag(cmd, &status, "status", "", "", catalog.Statuses, "Only show findings with this status")
	f.StringArrayVar(&ruleIDs, "rule", nil, "Only evaluate the given rule ID (can be specified multiple times); default: all rules")
	f.StringArrayVar(&ignoreIDs, "ignore", nil, "Skip the given rule ID (can be specified multiple times)")
	f.StringVar(&configFile, "config", "", "Path to a recommended configuration file (default: auto-discover .gh-secure-kit-recommended.yml in the current directory)")
	f.BoolVar(&fixableOnly, "fixable-only", false, "Only show rules that can be fixed with 'recommended apply'")
	f.BoolVar(&exitCode, "exit-code", false, "Exit with status 1 if any rule fails; default: always exit 0")
	if err := cmdflags.AddRendererFormatFlags(cmd, &renderOptions); err != nil {
		cmd.PreRunE = func(*cobra.Command, []string) error {
			return fmt.Errorf("failed to configure output format: %w", err)
		}
	}
	cmd.MarkFlagsMutuallyExclusive("owner", "repo")
	return cmd
}
