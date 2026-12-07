package secretscanning

import (
	"github.com/spf13/cobra"
	verifycmd "github.com/srz-zumix/gh-secure-kit/cmd/secret_scanning/verify"
)

// NewVerifyCmd returns the secret-scanning verify command
func NewVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Scan GitHub blob and Secret Scanning alert URLs",
	}
	cmd.AddCommand(verifycmd.NewCheckCmd())
	return cmd
}
