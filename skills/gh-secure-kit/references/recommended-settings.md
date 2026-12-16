# Recommended Security Settings

## Contents

- [Recommended](#recommended)
  - [Check a repository or organization against recommended settings (gh secure-kit recommended check)](#check-a-repository-or-organization-against-recommended-settings-gh-secure-kit-recommended-check)
  - [Apply fixes for failing recommendations (gh secure-kit recommended apply)](#apply-fixes-for-failing-recommendations-gh-secure-kit-recommended-apply)
  - [Generate an ignore configuration from current recommendations (gh secure-kit recommended golden)](#generate-an-ignore-configuration-from-current-recommendations-gh-secure-kit-recommended-golden)
  - [List the catalog of recommended rules (gh secure-kit recommended list)](#list-the-catalog-of-recommended-rules-gh-secure-kit-recommended-list)
  - [Show detailed documentation for a rule (gh secure-kit recommended explain)](#show-detailed-documentation-for-a-rule-gh-secure-kit-recommended-explain)

## Recommended

Checks and applies a catalog of GitHub security best-practice recommendations, inspired by [microsoft/ghqr](https://github.com/microsoft/ghqr). Each rule has detailed documentation (similar to ShellCheck's wiki) embedded in the extension and viewable with `recommended explain <ID>`; see [docs/rules](../../../docs/rules/README.md) for the full catalog.

The catalog includes suspended owners and members using Enterprise Server
timestamps or Enterprise Cloud EMU login patterns (GSK521/GSK522),
runner groups allowing public repositories (GSK523), and active
webhook transport and signing checks (GSK144/GSK145 for repositories,
GSK524/GSK525 for organizations). Unavailable metadata is skipped rather than
treated as safe. GSK523 can disable public repository access; inherited groups
require enterprise-level changes. Suspended user and webhook checks are read-only.

The read-only Require lockfile checks (GSK146 for repositories and GSK526 for
organizations) require a single active policy covering all workflows and, for
organizations, all repositories. Applicable inherited policies count; multiple
partial policies do not. They skip when Actions is disabled or policy coverage
cannot be determined, and do not inspect or create lockfiles.

The read-only Advanced Security checks (GSK147-GSK155, GSK527-GSK550) inspect
repository security settings, organization default security configurations for
new repositories, and AI Scan settings. Disabled applicable settings fail;
unavailable, unsupported, or `not_set` settings skip. GSK147-GSK151 skip for
user-owned repositories because GitHub reports those settings as `disabled`
even though they cannot be configured there. Organization defaults
do not establish the effective settings of existing repositories; organization
AI Scan checks report the stored organization setting, while enterprise policy
and repository opt-outs can affect actual use. Review license costs, AI credit
budgets, and runner usage before enabling features. Secret validity checks send
supported detected credentials to their issuers. These checks do not change
settings automatically.

Dependabot malware alert enablement is not exposed by a supported public API,
so it cannot be checked here; verify it in the repository's Advanced Security
settings. See [GitHub's malware alert instructions](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/configure-malware-alerts).

`check`, `apply`, and `golden` accept an optional `--config <path>` YAML file.
When omitted, they load `.gh-secure-kit-recommended.yml` from the current
directory if present; otherwise, no configured rules are ignored. Explicitly
specified missing files, invalid YAML, unknown rule IDs, and invalid target
patterns cause an error.
Configured ignore IDs are combined with repeated `--ignore` flags for evaluation.
Rule IDs are case-insensitive. The configuration currently supports `ignore`.
An entry is either a rule ID, which ignores the whole rule, or a rule ID mapped
to a list of regular expressions, which ignores only the targets (for example,
ruleset or environment names) whose whole name matches one of them. A rule
whose findings are all ignored is reported as `skip`. Per-target ignores
are available for GSK119-GSK122, GSK131, GSK135-GSK137, GSK144, GSK145,
GSK521-GSK525, and GSK527-GSK548; the target of each rule is listed in
[docs/rules/README.md](../../../docs/rules/README.md).

```yaml
ignore:
  - GSK101 # Dependabot alerts not enabled
  - GSK102 # Dependabot enabled but no dependabot.yml found
  - GSK131: # Branch protection can be bypassed
      - release-bot-.*
      - legacy ruleset
```

### Check a repository or organization against recommended settings (gh secure-kit recommended check)

```sh
gh secure-kit recommended check --repo <owner/repo> [flags]
gh secure-kit recommended check --owner <org> [flags]
```

Check a repository or organization against recommended GitHub security settings. Use `--repo` to check repository-scoped rules, or `--owner` to check organization-scoped rules. `--repo` and `--owner` are mutually exclusive; if neither is given, the current repository is used.

The organization 2FA rule (`GSK501`) reports `skip` for Enterprise Managed
Users (EMU), where MFA must be enforced in the identity provider. EMU is
identified by an organization owner's underscore-containing login on
GitHub.com, or by a `*.ghe.com` host. This uses existing owner data without
additional API requests. If owner data is unavailable on GitHub.com, the
normal 2FA check is retained. GitHub Enterprise Server is excluded from
EMU detection.

If the target cannot be retrieved, or a settings request returns HTTP 401
or 403, the command normally exits with an error without reporting check
results, regardless of `--exit-code`. A repository code scanning response
explicitly indicating that Code Security is disabled is treated as feature
state instead. Verify the active account with `gh auth status` and its
permissions for the target host, repository, or organization.

Table output always includes a `Settings URL` column; the cell is filled only
when a rule has a known GitHub settings page and is empty otherwise. Links use
the target's GitHub host, including GitHub Enterprise Server. JSON output
includes `settings_url` only for rules with a known settings page and omits the
field otherwise.

```sh
# Check the current repository
gh secure-kit recommended check

# Check a specific repository, only high severity and above
gh secure-kit recommended check --repo octo-org/octo-repo --severity high

# Check an organization
gh secure-kit recommended check --owner octo-org

# Only show fixable findings, and exit 1 if anything fails
gh secure-kit recommended check --fixable-only --exit-code

# Check only specific rules, ignoring others
gh secure-kit recommended check --rule GSK101 --rule GSK102
gh secure-kit recommended check --ignore GSK105

# Only show failing findings
gh secure-kit recommended check --status fail
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | `""` | Optional YAML configuration path; default: auto-discover `.gh-secure-kit-recommended.yml` in the current directory |
| `--exit-code` | | `false` | Exit with status 1 if any rule fails; default: rule failures do not affect exit status |
| `--fixable-only` | | `false` | Only show rules that can be fixed with `recommended apply` |
| `--format` | | `""` | Format: json/markdown/md; default: table |
| `--ignore` | | | Skip the given rule ID (can be specified multiple times) |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (checks organization-scoped rules) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' (checks repository-scoped rules) |
| `--rule` | | | Only evaluate the given rule ID (can be specified multiple times); default: all rules |
| `--severity` | | `""` | Only show findings at or above this severity {critical\|high\|medium\|low\|info} |
| `--status` | | `""` | Only show findings with this status {pass\|fail\|skip} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Apply fixes for failing recommendations (gh secure-kit recommended apply)

```sh
gh secure-kit recommended apply --repo <owner/repo> [flags]
gh secure-kit recommended apply --owner <org> [flags]
```

Evaluate recommended GitHub security settings and apply the fix for every failing rule that supports automated remediation. Use `--repo` to fix a single repository, or `--owner` to fix an organization. `--repo` and `--owner` are mutually exclusive; if neither is given, the current repository is used. Output includes only fixes that were applied, fixes that would be applied with `--dryrun`, and failed fix attempts; run `recommended check` to see the full list of findings. Use `--dryrun` to report the fixes that would be applied, without changing anything. Branch-protection fixes create or update the repository-owned `gh-secure-kit/branch-protection` ruleset. GSK110 requires pull requests before merging; each additional selected rule adds only its own requirement. If only one repository member exists, the one-approval rule uses a separate review Ruleset with the owner exempted as a bypass actor. GSK116 remains manual because required check names cannot be inferred. Refuses to run when `--read-only` is set, unless `--dryrun` is also given.

Results include the same settings links as `recommended check` in the
`Settings URL` column and the optional JSON `settings_url` field.

```sh
# Apply all fixable recommendations to the current repository
gh secure-kit recommended apply

# Apply fixes to a specific repository
gh secure-kit recommended apply --repo octo-org/octo-repo

# Apply organization-scoped fixes
gh secure-kit recommended apply --owner octo-org

# Apply the fix for a single rule only
gh secure-kit recommended apply --owner octo-org --rule GSK503

# Show what would be applied, without changing anything
gh secure-kit recommended apply --dryrun
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | `""` | Optional YAML configuration path; default: auto-discover `.gh-secure-kit-recommended.yml` in the current directory |
| `--dryrun` | `-n` | `false` | Report the fixes that would be applied, without changing anything |
| `--format` | | `""` | Format: json/markdown/md; default: table |
| `--ignore` | | | Skip the given rule ID (can be specified multiple times) |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (applies organization-scoped fixes) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' (applies repository-scoped fixes) |
| `--rule` | | | Only include the given rule ID (can be specified multiple times); default: all rules |
| `--severity` | | `""` | Only include findings at or above this severity {critical\|high\|medium\|low\|info} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Generate an ignore configuration from current recommendations (gh secure-kit recommended golden)

```sh
gh secure-kit recommended golden [flags]
```

Evaluate recommended GitHub security settings and output a YAML configuration
that ignores currently failing rules, accepting the current state as a baseline.
Use optional `--repo` for a repository or `--owner` for an organization; these
flags are mutually exclusive. If neither is given, the current repository is used.
Output defaults to the `--config` path, or `.gh-secure-kit-recommended.yml` in the
current directory when `--config` is omitted. Optional `--output <path>` selects
another file; `--output -` writes to stdout. Existing output paths require
`--overwrite` (default: `false`); otherwise, the command fails before evaluation.
Files are written only after evaluation succeeds. No GitHub settings are changed.

Existing configured ignore IDs are retained by default. With `--prune`, existing
ignored rules are re-evaluated and only IDs confirmed to pass are removed.
Existing IDs that are failing, skipped, unevaluated, out of scope, or excluded
from evaluation by filters or `--ignore` remain in the configuration. New skip
results are not added. `--ignore` only skips evaluation; it does not add IDs that
are not already in the configuration.
Output IDs are uppercase, deduplicated, and sorted; no ignores produces
`ignore: []`.
For rules that support per-target ignores, a failing rule whose findings are all
attributable to targets adds one exact-match pattern per new target instead of
ignoring the whole rule. With `--prune`, patterns that match no failing target
are removed when target evaluation is complete. For default security
configuration rules, existing patterns are retained if any relevant
configuration is unknown or has a disabled prerequisite.
Each ignored ID includes the rule's title as an inline YAML comment.

```sh
gh secure-kit recommended golden
gh secure-kit recommended check --status fail --exit-code
gh secure-kit recommended golden --prune --overwrite
gh secure-kit recommended golden --output -
gh secure-kit recommended golden --owner octo-org --output org-recommended.yml
gh secure-kit recommended check --owner octo-org --config org-recommended.yml
gh secure-kit recommended golden --owner octo-org --config org-recommended.yml --overwrite
```

Use `--overwrite`, not shell redirection, when updating the input configuration:
redirecting stdout to that same file would truncate it before it is read.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | `""` | Optional YAML configuration path; default: auto-discover `.gh-secure-kit-recommended.yml` in the current directory |
| `--fixable-only` | | `false` | Only evaluate rules that can be fixed with `recommended apply` |
| `--ignore` | | | Skip the given rule ID without adding it to the configuration (repeatable) |
| `--output` | | `""` | Optional output path; default: `--config` path or `.gh-secure-kit-recommended.yml`; `-` writes to stdout |
| `--overwrite` | | `false` | Allow replacing an existing output file |
| `--owner` | `-o` | `""` | Optional organization name (evaluates organization-scoped rules) |
| `--prune` | | `false` | Re-evaluate existing ignored rules and remove only those that pass |
| `--repo` | `-R` | `""` | Optional repository in 'owner/repo' format; default: current repository |
| `--rule` | | | Only evaluate the given rule ID (repeatable); default: all rules |
| `--severity` | | `""` | Optional minimum severity {critical\|high\|medium\|low\|info}; default: all severities |

### List the catalog of recommended rules (gh secure-kit recommended list)

```sh
gh secure-kit recommended list [flags]
```

List the catalog of recommended GitHub security rules, with their severity, scope, category, and whether they can be automatically fixed.

```sh
# List all rules
gh secure-kit recommended list

# List only organization-scoped rules
gh secure-kit recommended list --scope organization

# List only fixable rules at or above medium severity
gh secure-kit recommended list --fixable-only --severity medium
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--fixable-only` | | `false` | Only list rules that can be fixed with `recommended apply` |
| `--format` | | `""` | Format: json/markdown/md; default: table |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--scope` | | `""` | Only list rules for this scope {repository\|organization} |
| `--severity` | | `""` | Only list rules at or above this severity {critical\|high\|medium\|low\|info} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Show detailed documentation for a rule (gh secure-kit recommended explain)

```sh
gh secure-kit recommended explain <ID>
```

Show detailed documentation for a recommended rule, similar to `shellcheck --wiki`.

```sh
# Show detailed documentation for rule GSK101
gh secure-kit recommended explain GSK101
```
