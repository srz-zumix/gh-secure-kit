package hook

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

// NewDedupeCmd returns the secret-scanning local hook dedupe command
func NewDedupeCmd() *cobra.Command {
	var path string

	cmd := &cobra.Command{
		Use:   "dedupe [pre-commit|pre-push]...",
		Short: "Remove duplicate local secret scanning git hooks",
		Long: `Remove duplicate installations so that each git hook event runs the scan only once.
Every supported hook is checked when no hook name is given.
A managed repository-local Git config registration identical to the global one is removed.
A managed hook file or 'hook install --merge' block is removed only when
its scan commands match an active managed config registration for that event
and its directory resolves to the common Git directory's 'hooks' subdirectory;
other hook content is kept.
Hook files are kept when Git cannot run config-based hooks or the registration is disabled.
Unmanaged hook files and registrations are never changed.`,
		ValidArgs: localscan.HookNames,
		Args:      cobra.OnlyValidArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			names, err := localscan.ResolveHookNames(args)
			if err != nil {
				return err
			}
			actions, err := localscan.DedupeHooks(path, names)
			for _, a := range actions {
				logger.Info("removed duplicate git hook", "hook", a.Hook, "target", a.Target, "reason", a.Reason)
			}
			if err != nil {
				return fmt.Errorf("failed to remove duplicate git hooks: %w", err)
			}
			if len(actions) == 0 {
				logger.Info("no duplicate git hooks found")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&path, "path", ".", "The repository path to remove duplicate hooks from")

	return cmd
}
