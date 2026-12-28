// Package local implements the "secret-scanning local" commands, which scan
// local git content for secrets without requiring GitHub push protection.
package local

import (
	"fmt"
	"path/filepath"

	"github.com/cli/cli/v2/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
	"github.com/srz-zumix/gh-secure-kit/internal/renderoutput"
	"github.com/srz-zumix/go-gh-extension/pkg/cmdflags"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
	"github.com/srz-zumix/go-gh-extension/pkg/parser"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// NewCheckCmd returns the secret-scanning local check command
func NewCheckCmd() *cobra.Command {
	var (
		unpushed           bool
		staged             bool
		uncommitted        bool
		revRange           string
		rev                string
		remote             string
		noAPI              bool
		noGit              bool
		path               string
		configFile         string
		gitleaksConfigFile string
		usePatternCfg      bool
		owner              string
		repo               string
		showSecret         bool
		verify             bool
		verifyHosts        []string
		exclude            []string
		maxCommits         int
		scanOptions        localscan.ScanOptions
	)
	var renderOptions render.RendererOptions

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Scan local git content for secrets",
		Long: `Scan local git content for secrets using built-in and user-defined patterns.
Exactly one target must be selected: --unpushed (default), --staged, --uncommitted, --rev-range, or --no-git.
With --rev-range, commits that are missing from the local repository are read through the GitHub API instead, so a shallow CI checkout can scan a range without cloning the whole history; pass --no-api to disable it.
The repository is taken from --repo, or inferred from the git remotes of --path.
This is an independent reimplementation and does not use GitHub's official secret scanning patterns.
With --verify, supported credentials authenticate requests to their providers' official APIs to check validity. Verification is disabled by default; JWT expiry is checked offline.
GitHub user tokens authenticate a read-only GET /user request, returning the account login, ID, and type. Installation tokens use GET /installation/repositories instead and do not return a user.
GitHub.com is the default GitHub verification host. Use --verify-host HOST with --verify to check only that host; repeat the flag to check multiple hosts. Other providers retain their fixed endpoints.
Credentials are used in authentication headers (Slack webhook URLs as the request URL), not uploaded as file contents. Detected values remain masked unless --show-secret is set. Use it to triage leaked credentials: it confirms whether a detected credential is still live and, for GitHub tokens, which account owns it, so the credential can be revoked. This is the same kind of check GitHub secret scanning validity checks perform; each credential is sent only to the provider that issued it, using read-only requests.
Use --exclude with --verify to omit findings with selected statuses from output and the exit-status decision. Accepts active, inactive, unknown, and unsupported; separate multiple values with commas or repeat the flag. By default, no statuses are excluded.
Use --allow-comments to ignore findings of the pattern named by a "secure-kit:allow <pattern-id>" line comment, and --allow-gitleaks-comments to ignore every finding on a line with a "gitleaks:allow" line comment. Both are disabled by default and apply only to the line holding the comment, in Go, JSONC, YAML, Python, shell and TOML files whose complete content is scanned.
Exits with status 1 if any non-excluded secret is found.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := localscan.ValidateVerificationOptions(verify, exclude, verifyHosts...); err != nil {
				return err
			}
			mode := localscan.TargetUnpushed
			switch {
			case staged:
				mode = localscan.TargetStaged
			case uncommitted:
				mode = localscan.TargetUncommitted
			case cmd.Flags().Changed("rev-range"):
				if revRange == "" {
					return fmt.Errorf("--rev-range requires a value in \"A..B\" or \"B\" form")
				}
				mode = localscan.TargetRevRange
			case noGit:
				mode = localscan.TargetNoGit
			case cmd.Flags().Changed("unpushed") && !unpushed:
				return fmt.Errorf("no scan target selected: --unpushed=false requires one of --staged, --uncommitted, --rev-range or --no-git")
			}

			// --rev and --remote only refine the unpushed target.
			if mode != localscan.TargetUnpushed {
				if cmd.Flags().Changed("rev") {
					return fmt.Errorf("--rev only applies to the --unpushed target")
				}
				if cmd.Flags().Changed("remote") {
					return fmt.Errorf("--remote only applies to the --unpushed target")
				}
			}
			if cmd.Flags().Changed("rev") && rev == "" {
				return fmt.Errorf("--rev requires a revision")
			}
			if cmd.Flags().Changed("remote") && remote == "" {
				return fmt.Errorf("--remote requires a remote name")
			}

			// --owner only feeds the pattern configuration, and --repo feeds
			// it too unless it is consumed by the API in a rev-range fallback
			// scan. Reject these flags when they would otherwise be silent
			// no-ops instead of quietly ignoring them.
			if cmd.Flags().Changed("owner") && !usePatternCfg {
				return fmt.Errorf("--owner has no effect without --pattern-config")
			}
			if cmd.Flags().Changed("repo") && !usePatternCfg && (mode != localscan.TargetRevRange || noAPI) {
				return fmt.Errorf("--repo has no effect without --pattern-config outside a --rev-range API scan")
			}

			absPath, err := filepath.Abs(path)
			if err != nil {
				return fmt.Errorf("failed to resolve path %q: %w", path, err)
			}

			target := localscan.Target{
				Mode:       mode,
				RepoPath:   absPath,
				RevRange:   revRange,
				Rev:        rev,
				Remote:     remote,
				MaxCommits: maxCommits,
			}

			var source localscan.Source
			switch {
			case mode == localscan.TargetNoGit:
				source = localscan.NewDirSource(target)
			case mode == localscan.TargetRevRange && !noAPI:
				source = localscan.NewFallbackSource(
					localscan.NewGitSource(target),
					localscan.NewAPISource(cmd.Context(), target, repo),
				)
			default:
				source = localscan.NewGitSource(target)
			}

			scanner, err := localscan.BuildScannerWithGitleaks(absPath, configFile, gitleaksConfigFile, showSecret)
			if err != nil {
				return err
			}
			scanner.Verify = verify
			scanOptions.GenericEntropySet = cmd.Flags().Changed("generic-entropy")
			if err := scanner.Configure(scanOptions); err != nil {
				return fmt.Errorf("failed to configure scan: %w", err)
			}

			// --repo is also used to select the repository read through the
			// API, and --owner/--repo for the pattern configuration, so the
			// pattern configuration needs its own opt-in.
			if usePatternCfg {
				if err := applyPatternConfig(cmd, scanner, owner, repo); err != nil {
					return err
				}
			}

			logger.Debug("scanning local content for secrets", "mode", mode, "path", absPath, "rev-range", revRange, "rev", rev, "remote", remote)

			findings, err := localscan.Scan(source, scanner)
			if err != nil {
				return fmt.Errorf("failed to collect scan targets: %w", err)
			}
			if verify {
				if err := localscan.VerifyFindings(cmd.Context(), findings, verifyHosts...); err != nil {
					return fmt.Errorf("failed to verify detected secrets: %w", err)
				}
			}

			findings = localscan.ExcludeFindings(findings, exclude)

			if err := renderoutput.RenderDetail(render.NewRenderer(renderOptions), findings, localscan.RenderLocalFindings); err != nil {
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
	scanOptions.AddCommentFlags(f)
	f.BoolVar(&unpushed, "unpushed", true, "Scan commits reachable from HEAD but not pushed to any remote (default)")
	f.BoolVar(&staged, "staged", false, "Scan changes currently staged in the index")
	f.BoolVar(&uncommitted, "uncommitted", false, "Scan modified and untracked files in the worktree")
	f.StringVar(&revRange, "rev-range", "", `Scan an explicit revision range, in "A..B" or "B" form`)
	f.BoolVar(&noGit, "no-git", false, "Scan files under --path directly, without using git")
	cmd.MarkFlagsMutuallyExclusive("unpushed", "staged", "uncommitted", "rev-range", "no-git")

	f.StringVar(&rev, "rev", "", "With --unpushed, scan commits reachable from this revision (instead of HEAD) but not from the destination remote; used by the pre-push hook")
	f.StringVar(&remote, "remote", "", "With --unpushed, exclude only this remote's tracking branches (instead of every remote); used by the pre-push hook")
	f.BoolVar(&noAPI, "no-api", false, "Do not read missing commits and changed files through the GitHub API")

	f.StringVarP(&path, "path", "C", ".", "The repository or directory path to scan")
	f.StringVar(&configFile, "config", "", "Path to a local secret scanning config file (default: auto-discover .gh-secure-kit-secret-scanning.yml)")
	f.StringVar(&gitleaksConfigFile, "gitleaks-config", "", "Path to a Gitleaks TOML config file containing supported custom rules")
	f.BoolVar(&usePatternCfg, "pattern-config", false, "Filter patterns using the organization's secret scanning pattern configuration")
	f.StringVarP(&owner, "owner", "o", "", "The organization name, used with --pattern-config")
	f.StringVarP(&repo, "repo", "R", "", "The [HOST/]OWNER/REPO repository, used with --pattern-config and to read commits through the GitHub API")
	f.BoolVar(&showSecret, "show-secret", false, "Show the full matched secret value instead of a redacted form")
	f.BoolVar(&verify, "verify", false, "Check the validity of detected values")
	f.StringArrayVar(&verifyHosts, "verify-host", nil, "GitHub hostname to authenticate against, optionally with a port; repeatable, checks only selected hosts (default: github.com; requires --verify)")
	cmdutil.StringSliceEnumFlag(cmd, &exclude, "exclude", "", nil, localscan.ValidityStatuses, "Exclude findings with these statuses from output and exit status (comma-separated or repeated; requires --verify)")
	f.IntVar(&maxCommits, "max-commits", 1000, "Maximum number of commits to scan for --unpushed and --rev-range")
	cmd.MarkFlagsMutuallyExclusive("owner", "repo")
	cmdflags.AddRendererFormatFlags(cmd, &renderOptions)

	return cmd
}

// applyPatternConfig narrows the scanner's patterns using the pattern
// configuration of the organization selected by --owner or --repo.
func applyPatternConfig(cmd *cobra.Command, scanner *localscan.Scanner, owner, repo string) error {
	repository, err := parser.Repository(parser.RepositoryInput(repo), parser.RepositoryOwner(owner))
	if err != nil {
		return fmt.Errorf("failed to parse repository: %w", err)
	}
	return localscan.ApplyPatternConfig(cmd.Context(), scanner, repository)
}
