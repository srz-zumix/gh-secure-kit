package local

import (
	"fmt"
	"time"

	"github.com/cli/cli/v2/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
	"github.com/srz-zumix/gh-secure-kit/internal/renderoutput"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/copilotext"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewCopilotCmd returns the secret-scanning local copilot command
func NewCopilotCmd() *cobra.Command {
	var (
		sources            []string
		paths              []string
		sessions           []string
		since              string
		configFile         string
		gitleaksConfigFile string
		showSecret         bool
		verify             bool
		verifyHosts        []string
		exclude            []string
		scanOptions        localscan.ScanOptions
	)
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "copilot",
		Short: "Scan GitHub Copilot session logs for secrets",
		Long: `Scan GitHub Copilot session logs on this machine for secrets using built-in and user-defined patterns.
By default the Copilot CLI session state (cli-sessions) and logs (cli-logs), and the VS Code chat sessions (vscode-chat) and Copilot Chat debug logs and transcripts (vscode-debug) are scanned; select a subset with --source.
The Copilot CLI directory follows COPILOT_HOME (default ~/.copilot) and VS Code is looked up under the user configuration directory (Code/User).
Use --path to scan other directories or files instead, for example the logs of VS Code Insiders.
JSON and JSON Lines files are decoded before scanning, so escaped values such as multi-line private keys are detected; the reported line is the line of the JSON(L) file.
Use --since to skip files not modified recently and --session to keep only sessions whose ID starts with the given prefix.
With --show-secret the full secret is printed; when this command is run by an agent, that output is recorded in the new session log.
With --verify, supported credentials authenticate requests to their providers' official APIs to check validity. Verification is disabled by default; JWT expiry is checked offline.
GitHub user tokens authenticate a read-only GET /user request, returning the account login, ID, and type. Installation tokens use GET /installation/repositories instead and do not return a user.
GitHub.com is the default GitHub verification host. Use --verify-host HOST with --verify to check only that host; repeat the flag to check multiple hosts. Other providers retain their fixed endpoints.
Credentials are used in authentication headers (Slack webhook URLs as the request URL), not uploaded as file contents. Detected values remain masked unless --show-secret is set. Use it to triage leaked credentials: it confirms whether a detected credential is still live and, for GitHub tokens, which account owns it, so the credential can be revoked. This is the same kind of check GitHub secret scanning validity checks perform; each credential is sent only to the provider that issued it, using read-only requests.
Use --exclude with --verify to omit findings with selected statuses from output and the exit-status decision. Accepts active, inactive, unknown, and unsupported; separate multiple values with commas or repeat the flag. By default, no statuses are excluded.
Exits with status 1 if any non-excluded secret is found.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := localscan.ValidateVerificationOptions(verify, exclude, verifyHosts...); err != nil {
				return err
			}
			target := copilotext.LogOptions{
				Sources:         sources,
				Paths:           paths,
				SessionPrefixes: sessions,
			}
			if cmd.Flags().Changed("since") {
				t, err := parser.ParseTime(since)
				if err != nil {
					return fmt.Errorf("failed to parse --since %q: %w", since, err)
				}
				target.Since = t
			}

			scanner, err := localscan.BuildScannerWithGitleaks(".", configFile, gitleaksConfigFile, showSecret)
			if err != nil {
				return err
			}
			scanner.Verify = verify
			scanOptions.GenericEntropySet = cmd.Flags().Changed("generic-entropy")
			if err := scanner.Configure(scanOptions); err != nil {
				return fmt.Errorf("failed to configure scan: %w", err)
			}

			logger.Debug("scanning copilot session logs for secrets", "sources", sources, "paths", paths, "sessions", sessions, "since", target.Since.Format(time.RFC3339))

			findings, err := localscan.Scan(localscan.NewCopilotSource(target), scanner)
			if err != nil {
				return fmt.Errorf("failed to scan copilot session logs: %w", err)
			}
			if verify {
				if err := localscan.VerifyFindings(cmd.Context(), findings, verifyHosts...); err != nil {
					return fmt.Errorf("failed to verify detected secrets: %w", err)
				}
			}

			findings = localscan.ExcludeFindings(findings, exclude)

			if err := renderoutput.RenderDetail(render.NewRenderer(renderOptions), findings, localscan.RenderCopilotFindings); err != nil {
				return fmt.Errorf("failed to render findings: %w", err)
			}

			if len(findings) > 0 {
				cmd.SilenceUsage = true
				return fmt.Errorf("found %d secret(s)", len(findings))
			}
			return nil
		},
	}

	f := cmd.Flags()
	scanOptions.AddFlags(f)
	cmdutil.StringSliceEnumFlag(cmd, &sources, "source", "", nil, copilotext.LogSources, "Comma-separated log locations to scan (default: all)")
	f.StringArrayVar(&paths, "path", nil, "Directory or file to scan instead of the default locations (can be repeated)")
	f.StringArrayVar(&sessions, "session", nil, "Scan only sessions whose ID starts with this prefix (can be repeated)")
	f.StringVar(&since, "since", "", `Scan only files modified since this time: an RFC3339 timestamp, a date (2006-01-02), or a period such as "7d", "2w", "24h"`)
	f.StringVar(&configFile, "config", "", "Path to a local secret scanning config file (default: auto-discover .gh-secure-kit-secret-scanning.yml in the current directory)")
	f.StringVar(&gitleaksConfigFile, "gitleaks-config", "", "Path to a Gitleaks TOML config file containing supported custom rules")
	f.BoolVar(&showSecret, "show-secret", false, "Show the full matched secret value instead of a redacted form")
	f.BoolVar(&verify, "verify", false, "Check the validity of detected values")
	f.StringArrayVar(&verifyHosts, "verify-host", nil, "GitHub hostname to authenticate against, optionally with a port; repeatable, checks only selected hosts (default: github.com; requires --verify)")
	cmdutil.StringSliceEnumFlag(cmd, &exclude, "exclude", "", nil, localscan.ValidityStatuses, "Exclude findings with these statuses from output and exit status (comma-separated or repeated; requires --verify)")
	cmd.MarkFlagsMutuallyExclusive("source", "path")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)

	return cmd
}
