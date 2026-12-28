package verify

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
	"github.com/srz-zumix/gh-secure-kit/internal/urlverify"
)

// NewVerifyCmd returns the secret-scanning verify command.
func NewVerifyCmd() *cobra.Command {
	var (
		urls                 []string
		inputFile            string
		urlColumn            string
		outputFile           string
		format               string
		contextLines         int
		wholeFile            bool
		patterns             []string
		allPatterns          bool
		configFile           string
		gitleaksConfigFile   string
		scanOptions          localscan.ScanOptions
		checkRepository      bool
		excludeRepo          string
		statusFilter         string
		verify               bool
		verifyHosts          []string
		account              string
		maxConcurrency       int
		overwrite            bool
		fingerprint          string
		fingerprintKeyEnv    string
		fingerprintKeyFile   string
		fingerprintNormalize string
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Scan GitHub blob and Secret Scanning alert URLs",
		Long: `Scan GitHub blob URLs using built-in and configured patterns and alert URLs using
GitHub-provided validity plus local scans of commit locations. Local matches do
not confirm the exact secret reported by an alert. All enabled patterns are
scanned by default; use --pattern to select specific IDs. A no_match
result applies only to the selected patterns and scanned range.

URLs are fetched from their authenticated GitHub host using the API only.
Commit page URLs are not accepted; specify each file as
https://HOST/OWNER/REPO/blob/<commit-sha>/<path> instead.
Text and DER-encoded PKCS#12 files up to 8 MiB are supported. Recognized
PKCS#12 and JKS containers are reported without decrypting or verifying them.
--check-repository reports repository status independently of content retrieval.
With --verify, supported credentials authenticate requests to their providers' official APIs.
GitHub user tokens authenticate a read-only GET /user request on the input URL's host,
returning the account login, ID, and type. Installation tokens use GET /installation/repositories
instead and do not return a user. Repeat --verify-host HOST to select one or more
configured GitHub hosts instead; only the selected hosts are checked.
Other providers retain their fixed endpoints. Credentials are used in authentication
headers (Slack webhook URLs as the request URL), not uploaded as file contents. Use --verify to triage leaked credentials:
it confirms whether a detected credential is still live and, for GitHub tokens,
which account owns it, so the credential can be revoked. This is the same kind of
check GitHub secret scanning validity checks perform; each credential is sent only
to the provider that issued it, using read-only requests. Verification is disabled by default. Matched values are
never included in output. Use --fingerprint hmac-sha256 with a key supplied
through --fingerprint-key-env or --fingerprint-key-file to prevent offline
guessing without the key. Fingerprints are omitted by default; explicitly
selected SHA-256 fingerprints may permit guessing low-entropy values.
Use --allow-comments or --allow-gitleaks-comments to ignore local findings on
lines annotated with "secure-kit:allow <pattern-id>" or "gitleaks:allow" line
comments in the fetched file. Both are disabled by default and do not change
alert metadata reported by GitHub.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				cmd.SilenceUsage = true
				return &urlverify.ExitCodeError{Code: 2, Message: "unexpected positional arguments"}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			scanOptions.GenericEntropySet = cmd.Flags().Changed("generic-entropy")
			return runVerify(cmd.Context(), cmd, &urlverify.VerifyOptions{
				URLColumn:            urlColumn,
				OutputFormat:         format,
				ContextLines:         contextLines,
				WholeFile:            wholeFile,
				Patterns:             patterns,
				AllPatterns:          allPatterns,
				ConfigFile:           configFile,
				GitleaksConfigFile:   gitleaksConfigFile,
				ScanOptions:          &scanOptions,
				CheckRepository:      checkRepository,
				ExcludeRepoRegex:     excludeRepo,
				StatusFilter:         statusFilter,
				Verify:               verify,
				VerifyHosts:          verifyHosts,
				Account:              account,
				MaxConcurrency:       maxConcurrency,
				Overwrite:            overwrite,
				FingerprintMethod:    fingerprint,
				FingerprintKeyEnv:    fingerprintKeyEnv,
				FingerprintKeyFile:   fingerprintKeyFile,
				FingerprintNormalize: fingerprintNormalize,
			}, urls, inputFile, outputFile)
		},
	}
	cmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 2, Message: "invalid command flags"}
	})

	flags := cmd.Flags()
	scanOptions.AddFlags(flags)
	scanOptions.AddCommentFlags(flags)
	flags.StringArrayVar(&urls, "url", nil, "GitHub blob or Secret Scanning alert URL to scan (repeatable)")
	flags.StringVar(&inputFile, "input", "", "Input file in JSON array or JSONL format")
	flags.StringVar(&urlColumn, "url-column", "url", "JSON field containing the URL (default: url)")
	flags.StringVar(&outputFile, "output", "", "Write results to a file")
	flags.StringVar(&format, "format", "table", "Output format: "+urlverify.OutputFormatHelp)
	flags.IntVar(&contextLines, "context", 0, "Include surrounding lines around a blob or alert-location range")
	flags.BoolVar(&wholeFile, "whole-file", false, "Scan the whole file instead of the selected URL or alert-location lines")
	flags.StringArrayVar(&patterns, "pattern", nil, "Built-in or configured pattern ID to scan (repeatable)")
	flags.BoolVar(&allPatterns, "all-patterns", false, "Scan with all enabled patterns, the default (exclusive with --pattern)")
	flags.StringVar(&configFile, "config", "", "Path to a secret scanning config file (default: auto-discover in the current directory)")
	flags.StringVar(&gitleaksConfigFile, "gitleaks-config", "", "Path to a Gitleaks TOML config file containing supported custom rules")
	flags.BoolVar(&checkRepository, "check-repository", false, "Check repository status once per repository")
	flags.StringVar(&excludeRepo, "exclude-repo", "", "Do not scan repositories matching this regular expression")
	flags.StringVar(&statusFilter, "status", "", "Show only results with this verification status")
	flags.BoolVar(&verify, "verify", false, "Check the validity of detected values")
	flags.StringArrayVar(&verifyHosts, "verify-host", nil, "Configured GitHub hostname to authenticate against; repeatable, checks only selected hosts (default: input URL host; requires --verify)")
	flags.StringVar(&account, "account", "", "Authenticated gh account to use on each host")
	flags.IntVar(&maxConcurrency, "max-concurrency", 4, "Maximum concurrent input records and token verifications")
	flags.BoolVar(&overwrite, "overwrite", false, "Allow overwriting output files")
	flags.StringVar(&fingerprint, "fingerprint", urlverify.FingerprintNone, "Fingerprint method: sha256, hmac-sha256, or none")
	flags.StringVar(&fingerprintKeyEnv, "fingerprint-key-env", "", "Environment variable containing the HMAC fingerprint key")
	flags.StringVar(&fingerprintKeyFile, "fingerprint-key-file", "", "File containing the HMAC fingerprint key")
	flags.StringVar(&fingerprintNormalize, "fingerprint-normalize", "v1", "Fingerprint value normalization: v1 or none")
	return cmd
}

func runVerify(ctx context.Context, cmd *cobra.Command, opts *urlverify.VerifyOptions, urls []string, inputFile, outputFile string) error {
	if opts.OutputFormat == "" {
		opts.OutputFormat = "table"
	}
	if err := urlverify.ValidateOptions(*opts, urls, inputFile, outputFile); err != nil {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 2, Message: err.Error()}
	}
	fingerprinter, warnKeyPermissions, err := urlverify.LoadFingerprinter(
		opts.FingerprintMethod, opts.FingerprintKeyEnv, opts.FingerprintKeyFile)
	if err != nil {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 2, Message: err.Error()}
	}
	defer fingerprinter.Clear()
	opts.Fingerprinter = fingerprinter
	if warnKeyPermissions {
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "warning: fingerprint key file has permissions for group or others"); err != nil {
			cmd.SilenceUsage = true
			return &urlverify.ExitCodeError{Code: 3, Message: "failed to write fingerprint key warning"}
		}
	}

	var records []urlverify.InputRecord
	if inputFile != "" {
		records, err = (&urlverify.FileInputReader{FilePath: inputFile, URLColumn: opts.URLColumn}).Read()
	} else {
		records, err = (&urlverify.URLInputReader{URLs: urls}).Read()
	}
	if err != nil {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 2, Message: "failed to read input records"}
	}

	engine := urlverify.NewEngine()
	engine.Authenticate = func(ctx context.Context, host, account string) (*urlverify.HostAuth, error) {
		return urlverify.GetHostAuthExcludingEnv(ctx, host, account, opts.FingerprintKeyEnv)
	}
	engine.BeforeVerify = func(destinations []string) error {
		if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "Authentication verification endpoints (detected credentials are used in HTTPS authentication headers, or as the request URL for Slack webhooks; JWT expiry is checked offline): %s\n", strings.Join(destinations, ", ")); err != nil {
			return fmt.Errorf("failed to write verification destination warning")
		}
		return nil
	}
	result := engine.Run(ctx, records, *opts)
	if result.ExitCode == 2 {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 2, Message: "invalid verification options"}
	}
	if opts.StatusFilter != "" {
		result.Results = slices.DeleteFunc(result.Results, func(item urlverify.Result) bool {
			return item.VerificationStatus != opts.StatusFilter
		})
	}
	if outputFile == "" {
		_, keyID := fingerprinter.Metadata()
		if err := urlverify.RenderResultsWithFingerprint(cmd.OutOrStdout(), opts.OutputFormat, result.Results, opts.FingerprintMethod, keyID); err != nil {
			cmd.SilenceUsage = true
			return &urlverify.ExitCodeError{Code: 3, Message: "failed to write results"}
		}
	} else {
		_, keyID := fingerprinter.Metadata()
		if err := urlverify.WriteResultsFileWithFingerprint(outputFile, inputFile, opts.FingerprintKeyFile, opts.Overwrite, opts.OutputFormat, result.Results, opts.FingerprintMethod, keyID); err != nil {
			cmd.SilenceUsage = true
			return &urlverify.ExitCodeError{Code: 3, Message: err.Error()}
		}
	}
	if result.ExitCode == 3 || len(result.Errors) > 0 {
		cmd.SilenceUsage = true
		message := "processing failed"
		if len(result.Errors) > 0 {
			message = fmt.Sprintf("%d processing error(s) occurred", len(result.Errors))
		}
		return &urlverify.ExitCodeError{Code: 3, Message: message}
	}
	if result.ExitCode == 1 {
		cmd.SilenceUsage = true
		return &urlverify.ExitCodeError{Code: 1, Message: "GitHub reports an active Secret Scanning alert or an active token"}
	}
	return nil
}
