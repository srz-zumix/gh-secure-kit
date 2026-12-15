/*
Copyright © 2025 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"errors"
	"os"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/urlverify"
	"github.com/srz-zumix/gh-secure-kit/version"
	"github.com/srz-zumix/go-gh-extension/pkg/actions"
	"github.com/srz-zumix/go-gh-extension/pkg/gh/guardrails"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

var (
	logLevel string
	readOnly bool
)

var rootCmd = &cobra.Command{
	Use:     "gh-secure-kit",
	Short:   "A tool to manage GitHub security-related dependencies and workflows",
	Long:    `gh-secure-kit is a tool to manage GitHub security-related dependencies and workflows.`,
	Version: version.Version,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		logger.SetLogLevel(logLevel)
		guardrails.NewGuardrail(guardrails.ReadOnlyOption(readOnly))
	},
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		var exitError *urlverify.ExitCodeError
		if errors.As(err, &exitError) && exitError.Code >= 1 && exitError.Code <= 3 {
			os.Exit(exitError.Code)
		}
		os.Exit(1)
	}
}

func init() {
	if actions.IsRunsOn() {
		rootCmd.SetErrPrefix(actions.GetErrorPrefix())
	}
	logger.AddCmdFlag(rootCmd, rootCmd.PersistentFlags(), &logLevel, "log-level", "L")
	rootCmd.PersistentFlags().BoolVar(&readOnly, "read-only", false, "Run in read-only mode (prevent write operations)")
}
