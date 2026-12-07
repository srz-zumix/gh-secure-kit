package secretscanning

import (
	"github.com/spf13/cobra"
	verifycmd "github.com/srz-zumix/gh-secure-kit/cmd/secret_scanning/verify"
)

// NewVerifyCmd returns the secret-scanning verify command
func NewVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify file URLs and Secret Scanning alert URLs for secrets",
		Long:  "Verify GitHub file URLs (blob) and Secret Scanning alert URLs to detect and optionally verify secrets contained within them. URLs can be provided directly or via JSON/JSONL input files.",
	}
	cmd.AddCommand(verifycmd.NewCheckCmd())
	return cmd
}
