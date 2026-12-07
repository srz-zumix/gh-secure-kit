package verify

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/urlverify"
)

// NewCheckCmd returns the secret-scanning verify check command
func NewCheckCmd() *cobra.Command {
	var (
		urls             []string
		inputFile        string
		urlColumn        string
		outputFile       string
		format           string
		contextLines     int
		wholeFile        bool
		patterns         []string
		excludeRepo      string
		statusFilter     string
		verify           bool
		verifyHost       string
		account          string
		maxConcurrency   int
		overwrite        bool
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check URLs for secrets without verification",
		Long: `Check GitHub file URLs and Secret Scanning alert URLs to detect secrets.

URLs can be provided directly with --url (multiple times) or via JSON/JSONL file with --input.

By default, results are displayed as a table. Use --format to change the output format.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck(cmd.Context(), &urlverify.VerifyOptions{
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

	// URL input options (mutually exclusive)
	cmd.Flags().StringSliceVar(&urls, "url", nil, "URL to check (can be used multiple times)")
	cmd.Flags().StringVar(&inputFile, "input", "", "Input file (JSON array or JSONL)")

	// URL parsing options
	cmd.Flags().StringVar(&urlColumn, "url-column", "url", "JSON field name for URL (default: url)")

	// Output options
	cmd.Flags().StringVar(&outputFile, "output", "", "Output file (default: stdout)")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table, json, jsonl (default: table)")

	// Scan options
	cmd.Flags().IntVar(&contextLines, "context", 0, "Context lines before/after match (default: 0)")
	cmd.Flags().BoolVar(&wholeFile, "whole-file", false, "Scan entire file ignoring line restrictions")
	cmd.Flags().StringSliceVar(&patterns, "pattern", nil, "Pattern IDs to detect (default: GitHub PAT patterns)")
	cmd.Flags().StringVar(&excludeRepo, "exclude-repo", "", "Regular expression to exclude repositories")
	cmd.Flags().StringVar(&statusFilter, "status", "", "Filter by verification_status")

	// Verification options
	cmd.Flags().BoolVar(&verify, "verify", false, "Verify detected tokens")
	cmd.Flags().StringVar(&verifyHost, "verify-host", "", "Host for token verification (default: input URL host)")
	cmd.Flags().StringVar(&account, "account", "", "GitHub account for authentication")

	// Performance options
	cmd.Flags().IntVar(&maxConcurrency, "max-concurrency", 4, "Maximum concurrent requests (default: 4)")

	// Output options
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "Overwrite existing output file")

	return cmd
}

func runCheck(ctx interface{}, opts *urlverify.VerifyOptions, urls []string, inputFile, outputFile string) error {
	// Validate mutually exclusive options
	if len(urls) > 0 && inputFile != "" {
		return fmt.Errorf("--url and --input are mutually exclusive")
	}

	if len(urls) == 0 && inputFile == "" {
		return fmt.Errorf("either --url or --input is required")
	}

	// Set default format
	if opts.OutputFormat == "" {
		opts.OutputFormat = "table"
	}

	// Validate format
	if opts.OutputFormat != "table" && opts.OutputFormat != "json" && opts.OutputFormat != "jsonl" {
		return fmt.Errorf("invalid format: %s", opts.OutputFormat)
	}

	// TODO: Implement verification logic
	fmt.Fprintf(os.Stderr, "verify check command is not yet implemented\n")

	return nil
}
