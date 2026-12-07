package verify

import (
	"context"
	"fmt"
	"slices"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/urlverify"
)

// NewCheckCmd returns the secret-scanning verify check command.
func NewCheckCmd() *cobra.Command {
	var (
		urls           []string
		inputFile      string
		urlColumn      string
		outputFile     string
		format         string
		contextLines   int
		wholeFile      bool
		patterns       []string
		excludeRepo    string
		statusFilter   string
		verify         bool
		verifyHost     string
		account        string
		maxConcurrency int
		overwrite      bool
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Scan GitHub blob and Secret Scanning alert URLs",
		Long: `Scan GitHub blob URLs using built-in local patterns and alert URLs using
GitHub-provided validity plus local scans of commit locations. Local matches do
not confirm the exact secret reported by an alert.

URLs are fetched from their authenticated GitHub host. Token verification and
file output are not implemented yet. Matched values are never included in
output; fingerprints are SHA-256 digests and may permit guessing low-entropy
values.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck(cmd.Context(), cmd, &urlverify.VerifyOptions{
				URLColumn:        urlColumn,
				OutputFormat:     format,
				ContextLines:     contextLines,
				WholeFile:        wholeFile,
				Patterns:         patterns,
				ExcludeRepoRegex: excludeRepo,
				StatusFilter:     statusFilter,
				Verify:           verify,
				VerifyHost:       verifyHost,
				Account:          account,
				MaxConcurrency:   maxConcurrency,
				Overwrite:        overwrite,
			}, urls, inputFile, outputFile)
		},
	}

	flags := cmd.Flags()
	flags.StringArrayVar(&urls, "url", nil, "GitHub blob or Secret Scanning alert URL to scan (repeatable)")
	flags.StringVar(&inputFile, "input", "", "Input file in JSON array or JSONL format")
	flags.StringVar(&urlColumn, "url-column", "url", "JSON field containing the URL (default: url)")
	flags.StringVar(&outputFile, "output", "", "Write results to a file (not implemented yet)")
	flags.StringVar(&format, "format", "table", "Output format: table, json, or jsonl")
	flags.IntVar(&contextLines, "context", 0, "Include surrounding lines around a blob or alert-location range")
	flags.BoolVar(&wholeFile, "whole-file", false, "Scan the whole file instead of the selected URL or alert-location lines")
	flags.StringArrayVar(&patterns, "pattern", nil, "Built-in pattern ID to scan (repeatable)")
	flags.StringVar(&excludeRepo, "exclude-repo", "", "Do not scan repositories matching this regular expression")
	flags.StringVar(&statusFilter, "status", "", "Show only results with this verification status")
	flags.BoolVar(&verify, "verify", false, "Verify detected tokens (not implemented yet)")
	flags.StringVar(&verifyHost, "verify-host", "", "Host for token verification (requires --verify; not implemented yet)")
	flags.StringVar(&account, "account", "", "Authenticated gh account to use on each host")
	flags.IntVar(&maxConcurrency, "max-concurrency", 4, "Maximum concurrent input records")
	flags.BoolVar(&overwrite, "overwrite", false, "Allow overwriting output files (not implemented yet)")
	return cmd
}

func runCheck(ctx context.Context, cmd *cobra.Command, opts *urlverify.VerifyOptions, urls []string, inputFile, outputFile string) error {
	if opts.OutputFormat == "" {
		opts.OutputFormat = "table"
	}
	if err := urlverify.ValidateOptions(*opts, urls, inputFile, outputFile); err != nil {
		cmd.SilenceUsage = true
		return err
	}

	var (
		records []urlverify.InputRecord
		err     error
	)
	if inputFile != "" {
		records, err = (&urlverify.FileInputReader{FilePath: inputFile, URLColumn: opts.URLColumn}).Read()
	} else {
		records, err = (&urlverify.URLInputReader{URLs: urls}).Read()
	}
	if err != nil {
		cmd.SilenceUsage = true
		return fmt.Errorf("failed to read input records")
	}

	result := urlverify.NewEngine().Run(ctx, records, *opts)
	if opts.StatusFilter != "" {
		result.Results = slices.DeleteFunc(result.Results, func(item urlverify.Result) bool {
			return item.VerificationStatus != opts.StatusFilter
		})
	}
	if err := urlverify.RenderResults(cmd.OutOrStdout(), opts.OutputFormat, result.Results); err != nil {
		cmd.SilenceUsage = true
		return err
	}
	if len(result.Errors) > 0 {
		cmd.SilenceUsage = true
		return fmt.Errorf("%d processing error(s) occurred", len(result.Errors))
	}
	if result.ExitCode == 1 {
		cmd.SilenceUsage = true
		return fmt.Errorf("GitHub reports an active Secret Scanning alert")
	}
	return nil
}
