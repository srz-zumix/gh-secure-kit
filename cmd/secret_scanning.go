package cmd

import (
	"github.com/spf13/cobra"
	secretscanning "github.com/srz-zumix/gh-secure-kit/cmd/secret_scanning"
)

func init() {
	rootCmd.AddCommand(NewSecretScanningCmd())
}

// NewSecretScanningCmd returns the secret-scanning parent command
func NewSecretScanningCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret-scanning",
		Short: "Manage secret scanning and scan content for secrets",
		Long:  "Manage secret scanning alerts and configurations, and scan local content, dangling commits, and GitHub Actions logs.",
	}
	cmd.AddCommand(secretscanning.NewActionsCmd())
	cmd.AddCommand(secretscanning.NewAlertsCmd())
	cmd.AddCommand(secretscanning.NewDanglingCommitsCmd())
	cmd.AddCommand(secretscanning.NewLocalCmd())
	cmd.AddCommand(secretscanning.NewPushProtectionCmd())
	cmd.AddCommand(secretscanning.NewScanHistoryCmd())
	cmd.AddCommand(secretscanning.NewVerifyCmd())
	cmd.AddCommand(secretscanning.NewEnableCmd())
	cmd.AddCommand(secretscanning.NewDisableCmd())
	return cmd
}
