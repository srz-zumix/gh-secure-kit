package secretscanning

import (
	"github.com/spf13/cobra"
	verifycmd "github.com/srz-zumix/gh-secure-kit/cmd/secret_scanning/verify"
)

// NewVerifyCmd returns the secret-scanning verify command
func NewVerifyCmd() *cobra.Command {
	return verifycmd.NewVerifyCmd()
}
