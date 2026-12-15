---
name: gh-secure-kit
description: gh-secure-kit is a GitHub CLI extension for security-related dependency management and workflow analysis. Use it to scan GitHub blob and Secret Scanning alert URLs and Actions job logs for secrets, lint workflows, analyze workflow dependencies, list SBOM packages, Git submodules, and Unity package manifests, and check/apply recommended GitHub security settings — all directly from the command line via `gh secure-kit`.
---

# gh-secure-kit

A GitHub CLI extension (`gh secure-kit`) to manage and inspect GitHub security-related dependencies and workflows.
It supports secret scanning of GitHub blob and Secret Scanning alert URLs and Actions job logs, workflow
linting and dependency analysis, SBOM-based package listing, Git submodule
listing, Unity package inspection, and checking/applying recommended GitHub
security settings.

## Prerequisites

### Installation

```sh
gh extension install srz-zumix/gh-secure-kit
```

### Authentication

`gh secure-kit` uses the `gh` CLI's authentication. Ensure you are authenticated before using the extension:

```sh
gh auth login
gh auth status
```

## CLI Structure

```
gh secure-kit                      # Root command
├── actions                        # GitHub Actions security subcommands
│   ├── lint                       # Lint workflow/action YAML files
│   └── workflow                   # List action deps from workflow YAML
├── advanced-security              # GitHub Advanced Security subcommands
│   ├── disable                    # Disable GitHub Advanced Security for an org
│   └── enable                     # Enable GitHub Advanced Security for an org
├── audit-log                      # Organization audit log subcommands
│   └── credentials                # Detect credential-related operations (SSH keys, PATs, SSO, OAuth/GitHub Apps)
├── dependabot                     # Dependabot management subcommands
│   ├── alerts                     # Dependabot alerts subcommands
│   │   ├── disable                # Disable Dependabot alerts for an org
│   │   ├── enable                 # Enable Dependabot alerts for an org
│   │   ├── get                    # Get a single Dependabot alert
│   │   ├── list                   # List Dependabot alerts
│   │   └── update                 # Update a Dependabot alert
│   ├── repository-access          # Dependabot repository access subcommands
│   │   ├── list                   # List accessible repositories
│   │   ├── set-default-level      # Set default access level
│   │   └── update                 # Update repository access list
│   └── security-updates           # Dependabot security updates subcommands
│       ├── disable                # Disable Dependabot security updates for an org
│       └── enable                 # Enable Dependabot security updates for an org
├── code-quality                   # Code quality subcommands
│   └── setup                      # Code quality setup subcommands
│       ├── get                    # Get code quality setup configuration
│       └── update                 # Update code quality setup configuration
├── code-scanning                  # Code scanning subcommands
│   ├── alerts                     # Code scanning alerts subcommands
│   │   ├── autofix                # Code scanning autofix subcommands
│   │   │   ├── commit             # Commit an autofix
│   │   │   ├── create             # Create an autofix
│   │   │   └── get                # Get autofix status
│   │   ├── get                    # Get a single code scanning alert
│   │   ├── instances              # List instances of a code scanning alert
│   │   ├── list                   # List code scanning alerts
│   │   └── update                 # Update a code scanning alert
│   ├── analyses                   # Code scanning analyses subcommands
│   │   ├── delete                 # Delete a code scanning analysis
│   │   ├── get                    # Get a code scanning analysis
│   │   └── list                   # List code scanning analyses
│   ├── codeql                     # CodeQL database subcommands
│   │   ├── delete                 # Delete a CodeQL database by language
│   │   ├── get                    # Get a CodeQL database by language
│   │   ├── list                   # List CodeQL databases
│   │   └── variant-analyses       # CodeQL variant analysis subcommands
│   │       ├── create             # Create a CodeQL variant analysis
│   │       ├── get                # Get the summary of a CodeQL variant analysis
│   │       └── repo-status        # Get a repository's analysis status in a variant analysis
│   ├── default-setup              # Code scanning default setup subcommands
│   │   ├── disable                # Disable code scanning default setup for an org
│   │   ├── enable                 # Enable code scanning default setup for an org
│   │   ├── get                    # Get a repository's default setup configuration
│   │   └── update                 # Update a repository's default setup configuration
│   └── sarif                      # SARIF upload subcommands
│       ├── get                    # Get SARIF upload info
│       └── upload                 # Upload SARIF data
├── code-security                  # Code security subcommands
│   └── configurations             # Code security configurations subcommands
│       ├── list                   # List configurations
│       ├── get                    # Get a configuration by ID
│       ├── create                 # Create a configuration
│       ├── update                 # Update a configuration
│       ├── delete                 # Delete a configuration
│       ├── attach                 # Attach a configuration to repositories
│       ├── detach                 # Detach configurations from repositories
│       ├── defaults               # List default configurations
│       ├── set-default            # Set a default configuration
│       ├── repositories           # List repositories attached to a configuration
│       └── repo-config            # Get repository's attached configuration
├── deps                           # Dependency management subcommands
│   ├── diff                       # Show dependency diff between two commits or branches
│   ├── disable                    # Disable dependency graph for an org
│   ├── enable                     # Enable dependency graph for an org
│   ├── list                       # List dependency packages (SBOM)
│   ├── snapshot                   # Create a dependency graph snapshot
│   ├── actions                    # GitHub Actions dependency subcommands
│   │   ├── graph                  # Graph Actions dependencies
│   │   └── list                   # List Actions packages from SBOM
│   ├── sbom                       # SBOM report subcommands
│   │   ├── generate-report        # Request generation of an SBOM report
│   │   └── fetch-report           # Fetch a previously generated SBOM report
│   ├── submodule                  # Git submodule subcommands
│   │   └── list                   # List repository submodules
│   └── unity                      # Unity project subcommands
│       └── list                   # List Unity package dependencies
├── secret-scanning                # Secret scanning subcommands
│   ├── disable                    # Disable secret scanning for an org
│   ├── enable                     # Enable secret scanning for an org
│   ├── actions                    # Scan GitHub Actions job logs for secrets
│   ├── alerts                     # Secret scanning alerts subcommands
│   │   ├── get                    # Get a single secret scanning alert
│   │   ├── list                   # List secret scanning alerts
│   │   ├── locations              # List locations for a secret scanning alert
│   │   └── update                 # Update a secret scanning alert
│   ├── dangling-commits           # Scan commits that may no longer be reachable from any branch or tag for secrets
│   ├── local                      # Offline local secret scanning subcommands
│   │   ├── check                  # Scan local git content for secrets
│   │   ├── copilot                # Scan GitHub Copilot session logs for secrets
│   │   ├── hook                   # Manage git hooks running local secret scanning
│   │   │   ├── dedupe             # Remove duplicate hook files and registrations
│   │   │   ├── install            # Install pre-push (default) or pre-commit hooks
│   │   │   ├── status             # Show hook installation state
│   │   │   └── uninstall          # Remove installed hooks
│   │   └── patterns               # List local secret scanning patterns
│   ├── push-protection            # Secret scanning push protection subcommands
│   │   ├── disable                # Disable push protection for an org
│   │   ├── enable                 # Enable push protection for an org
│   │   ├── list                   # List push protection configurations
│   │   └── update                 # Update push protection configurations
│   ├── scan-history               # Get secret scanning scan history
│   └── verify                     # Scan GitHub blob and alert URLs for secrets
├── recommended                    # Recommended security settings subcommands
│   ├── check                      # Check a repository or organization against recommended settings
│   ├── apply                      # Apply fixes for failing recommendations
│   ├── golden                     # Generate an ignore configuration from current recommendations
│   ├── list                       # List the catalog of recommended rules
│   └── explain                    # Show detailed documentation for a rule
└── security-advisories            # Repository security advisories subcommands
    ├── create                     # Create a repository security advisory
    ├── create-fork                # Create a temporary private fork for an advisory
    ├── get                        # Get a repository security advisory
    ├── global                     # Global security advisories subcommands
    │   ├── get                    # Get a global security advisory by GHSA ID
    │   └── list                   # List global security advisories
    ├── list                       # List repository security advisories
    ├── report                     # Report a vulnerability in a repository
    ├── request-cve                # Request a CVE for a security advisory
    └── update                     # Update a repository security advisory
```

## Actions

### Lint workflow and action YAML files (gh secure-kit actions lint)

```sh
gh secure-kit actions lint [<workflow-id> | <workflow-name> | <filename>] [flags] [-- <tool-args>...]
```

Run an external lint tool (actionlint or zizmor) against workflow YAML and action.yml files fetched via the GitHub API.
Optionally specify a workflow by its ID, name, or filename to lint only that workflow's dependencies.
Extra arguments after `--` are passed directly to the lint tool.

```sh
# Lint all workflows in the current repository (default tool: zizmor)
gh secure-kit actions lint

# Use actionlint instead
gh secure-kit actions lint --tool actionlint

# Lint only a specific workflow
gh secure-kit actions lint ci.yml

# Recursively lint referenced action repositories
gh secure-kit actions lint --recursive

# Pass extra args to the lint tool
gh secure-kit actions lint -- --no-color

# Lint from a specific branch
gh secure-kit actions lint --ref main

# Keep downloaded files in a specific directory
gh secure-kit actions lint --tmpdir /tmp/lint-work
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--ref` | | `""` | Git reference (branch, tag, or commit SHA) to read workflow files from |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--tmpdir` | | `""` | Directory to store downloaded files (default: auto-created temp dir, removed after lint) |
| `--tool` | | `"zizmor"` | Lint tool to use (supported: actionlint, zizmor) |

### List action dependencies from workflow YAML files (gh secure-kit actions workflow)

```sh
gh secure-kit actions workflow [<workflow-id> | <workflow-name> | <filename>] [flags]
```

Parse workflow YAML (`.github/workflows/*.yml`) and `action.yml` files to list GitHub Actions dependencies.
Unlike `gh secure-kit deps list`, this command parses YAML files directly without the Dependency Graph API.
`--min-node-version` and `--filter-using` automatically enable `--recursive` to populate `runs.using` fields.

```sh
# List all action dependencies in the current repository
gh secure-kit actions workflow

# List dependencies for a specific workflow
gh secure-kit actions workflow ci.yml

# Recursively traverse referenced action repositories
gh secure-kit actions workflow --recursive

# Show only action names
gh secure-kit actions workflow --name-only

# Show action names with version ref
gh secure-kit actions workflow --name-with-ref

# Filter: show only workflows/actions that use a Node action older than node24
gh secure-kit actions workflow --min-node-version 24

# Filter: show only actions using composite runtime
gh secure-kit actions workflow --filter-using composite

# Read from a specific branch/tag/SHA
gh secure-kit actions workflow --ref v1.2.3
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--field` | | | Comma-separated list of fields. Available: Name, Version, Owner, Repo, Path, Raw, Using, Node_Version, Job |
| `--filter-using` | | | Filter by `runs.using` type (e.g. `node16`, `composite`, `docker`); prefix match; repeatable; auto-enables `--recursive` |
| `--format` | | | Output format: {json\|dot\|drawio\|mermaid\|markdown\|tree} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--min-node-version` | | `0` | Filter to show only actions using a Node version older than specified (e.g. `24` → node20, node16); auto-enables `--recursive` |
| `--name-only` | | `false` | Output only action names |
| `--name-with-ref` | | `false` | Output action names with version ref (e.g. `actions/checkout@v4`) |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--ref` | | `""` | Git reference (branch, tag, or commit SHA) to read workflow files from |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

## Deps

### Create dependency snapshot (gh secure-kit deps snapshot)

```sh
gh secure-kit deps snapshot --file <file> [flags]
```

Create a new dependency graph snapshot for a repository using the GitHub dependency submission API.
The snapshot body must be provided as a JSON file via `--file`.

**Key flags:** `--file` (required), `--repo`, `--format`

**Examples:**

```sh
gh secure-kit deps snapshot --file snapshot.json
gh secure-kit deps snapshot --repo owner/repo --file snapshot.json
gh secure-kit deps snapshot --file snapshot.json --format json
```

### Diff dependency changes (gh secure-kit deps diff)

```sh
gh secure-kit deps diff <basehead> [flags]
```

Show dependency changes between two commits, tags, or branches.
The `basehead` argument must be in the format `<base>...<head>`.

**Key flags:** `--repo`, `--format`

**Examples:**

```sh
gh secure-kit deps diff main...feature/branch
gh secure-kit deps diff v1.0.0...v2.0.0
gh secure-kit deps diff main...HEAD --format json
```

### List dependency packages (gh secure-kit deps list)

```sh
gh secure-kit deps list [flags]
```

List dependency packages in the repository's SBOM.

```sh
# List all packages in the current repository
gh secure-kit deps list

# List packages for a specific repository
gh secure-kit deps list --repo owner/repo

# Filter by ecosystem
gh secure-kit deps list --include npm
gh secure-kit deps list --include npm --include pip

# Exclude an ecosystem
gh secure-kit deps list --exclude rubygems

# Output package names only
gh secure-kit deps list --name-only

# JSON output
gh secure-kit deps list --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--exclude` | `-e` | | Exclude packages by ecosystem (repeatable) |
| `--format` | | | Output format: {json} |
| `--include` | `-i` | | Filter by ecosystem (repeatable) |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### Graph Actions dependencies (gh secure-kit deps actions graph)

```sh
gh secure-kit deps actions graph [flags]
```

Output dependency relationships of GitHub Actions as a graph. Use `--recursive` to traverse referenced action repositories.

```sh
# Output Mermaid flowchart (default)
gh secure-kit deps actions graph

# Output as DOT format
gh secure-kit deps actions graph --format dot

# Recursively include referenced action repositories
gh secure-kit deps actions graph --recursive
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `"mermaid"` | Output format: {json\|dot\|drawio\|mermaid\|markdown} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--output` | `-o` | | Output file path (default: stdout) |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### List actions dependency packages (gh secure-kit deps actions list)

```sh
gh secure-kit deps actions list [flags]
```

List dependency packages related to GitHub Actions in the repository's SBOM. Use `--recursive` to traverse referenced action repositories.

```sh
# List Actions packages in the current repository
gh secure-kit deps actions list

# Recursively include referenced action repositories
gh secure-kit deps actions list --recursive

# JSON output
gh secure-kit deps actions list --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### Request SBOM report generation (gh secure-kit deps sbom generate-report)

```sh
gh secure-kit deps sbom generate-report [flags]
```

Trigger a job to generate a software bill of materials (SBOM) report for a repository in SPDX JSON format.
Use `deps sbom fetch-report` to retrieve the result once ready.

```sh
# Request an SBOM report for the current repository
gh secure-kit deps sbom generate-report

# Request an SBOM report for a specific repository
gh secure-kit deps sbom generate-report --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### Fetch SBOM report (gh secure-kit deps sbom fetch-report)

```sh
gh secure-kit deps sbom fetch-report <sbom-uuid> [flags]
```

Fetch a software bill of materials (SBOM) report previously requested via `deps sbom generate-report`.
If the report is not ready yet, a pending message is shown; retry later.

```sh
# Fetch a previously requested SBOM report
gh secure-kit deps sbom fetch-report 00000000-0000-0000-0000-000000000000
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### List repository submodules (gh secure-kit deps submodule list)

```sh
gh secure-kit deps submodule list [flags]
```

List submodules of the specified repository. Use `--recursive` to include nested submodules.

```sh
# List submodules in the current repository
gh secure-kit deps submodule list

# Recursively include nested submodules
gh secure-kit deps submodule list --recursive
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only submodule names |
| `--recursive` | `-r` | `false` | Recursively list nested submodules |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### List Unity package dependencies (gh secure-kit deps unity list)

```sh
gh secure-kit deps unity list [flags]
```

List dependency packages defined in a Unity project's Packages/manifest.json.

```sh
# List Unity packages in the current repository
gh secure-kit deps unity list

# Override manifest path
gh secure-kit deps unity list --path Packages/manifest.json

# Read from a specific branch
gh secure-kit deps unity list --ref main
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--field` | | `"Name,Version,SHA,Path,URL"` | Comma-separated list of fields to display in table output |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--path` | | `"Packages/manifest.json"` | Path to manifest.json within the repository |
| `--ref` | | `""` | Branch, tag, or commit SHA to read from |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### Disable dependency graph for an organization (gh secure-kit deps disable)

```sh
gh secure-kit deps disable --owner <org>
```

Disable the dependency graph for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable dependency graph for an organization (gh secure-kit deps enable)

```sh
gh secure-kit deps enable --owner <org>
```

Enable the dependency graph for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Dependabot

### List Dependabot alerts (gh secure-kit dependabot alerts list)

```sh
gh secure-kit dependabot alerts list [flags]
```

List Dependabot alerts for a repository or organization. Use `--repo` to list alerts for a specific repository, or `--owner` to list alerts across all repositories in an organization. `--repo` and `--owner` are mutually exclusive.

```sh
# List all Dependabot alerts in the current repository
gh secure-kit dependabot alerts list

# List alerts for a specific repository
gh secure-kit dependabot alerts list --repo owner/repo

# List alerts across all repositories in an organization
gh secure-kit dependabot alerts list --owner my-org

# Filter by state
gh secure-kit dependabot alerts list --state open

# Filter by severity
gh secure-kit dependabot alerts list --severity critical

# Filter by ecosystem
gh secure-kit dependabot alerts list --ecosystem npm

# JSON output
gh secure-kit dependabot alerts list --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction {asc\|desc} |
| `--ecosystem` | | `""` | Filter by ecosystem {composer\|go\|maven\|npm\|nuget\|pip\|pub\|rubygems\|rust} |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (lists alerts for all repositories in the org) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--scope` | | `""` | Filter by scope {development\|runtime} |
| `--severity` | | `""` | Filter by severity {low\|medium\|high\|critical} |
| `--sort` | | `""` | Sort by field {created\|updated\|epss_percentage} |
| `--state` | | `""` | Filter by state {auto_dismissed\|dismissed\|fixed\|open} |
| `--template` | `-t` | | Format JSON output using a Go template |

### Get a Dependabot alert (gh secure-kit dependabot alerts get)

```sh
gh secure-kit dependabot alerts get <alert-number> [flags]
```

Get a single Dependabot alert by its number for a repository.

```sh
# Get alert #1 in the current repository
gh secure-kit dependabot alerts get 1

# Get alert for a specific repository
gh secure-kit dependabot alerts get 42 --repo owner/repo

# JSON output
gh secure-kit dependabot alerts get 1 --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template |

### Update a Dependabot alert (gh secure-kit dependabot alerts update)

```sh
gh secure-kit dependabot alerts update <alert-number> --state <state> [flags]
```

Update a Dependabot alert for a repository. Use --state to change the alert state. A --dismissed-reason is required when setting state to dismissed.

```sh
# Reopen a dismissed alert
gh secure-kit dependabot alerts update 1 --state open

# Dismiss an alert with a reason
gh secure-kit dependabot alerts update 1 --state dismissed --dismissed-reason tolerable_risk

# Dismiss with a comment
gh secure-kit dependabot alerts update 1 --state dismissed --dismissed-reason not_used --dismissed-comment "Not applicable to our usage"
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--dismissed-comment` | | `""` | Optional comment associated with dismissing the alert |
| `--dismissed-reason` | | `""` | Reason for dismissing; required when state is dismissed {fix_started\|inaccurate\|no_bandwidth\|not_used\|tolerable_risk} |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The state to set {dismissed\|open} (required) |
| `--template` | `-t` | | Format JSON output using a Go template |

### List Dependabot accessible repositories (gh secure-kit dependabot repository-access list)

```sh
gh secure-kit dependabot repository-access list [flags]
```

Lists repositories that organization admins have allowed Dependabot to access when updating dependencies.

```sh
# List accessible repositories for the current repository's organization
gh secure-kit dependabot repository-access list

# List accessible repositories for a specific organization
gh secure-kit dependabot repository-access list --owner my-org

# JSON output
gh secure-kit dependabot repository-access list --owner my-org --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template |

### Set Dependabot default repository access level (gh secure-kit dependabot repository-access set-default-level)

```sh
gh secure-kit dependabot repository-access set-default-level --level <level> [flags]
```

Sets the default level of repository access Dependabot will have while performing an update. Available values are 'public' (only public repositories) and 'internal' (public and internal repositories).

```sh
# Set default level to public
gh secure-kit dependabot repository-access set-default-level --level public --owner my-org

# Set default level to internal
gh secure-kit dependabot repository-access set-default-level --level internal --owner my-org
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--level` | | | The default access level {public\|internal} (required) |
| `--owner` | `-o` | `""` | The organization name |

### Update Dependabot repository access list (gh secure-kit dependabot repository-access update)

```sh
gh secure-kit dependabot repository-access update [flags]
```

Updates repositories according to the list of repositories that organization admins have given Dependabot access to when they've updated dependencies. Use --add to add repository IDs and --remove to remove repository IDs.

```sh
# Add repositories by ID
gh secure-kit dependabot repository-access update --owner my-org --add 123 --add 456

# Remove repositories by ID
gh secure-kit dependabot repository-access update --owner my-org --remove 789

# Add and remove in one operation
gh secure-kit dependabot repository-access update --owner my-org --add 123 --remove 789
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--add` | | | Repository IDs to add (can be specified multiple times) |
| `--owner` | `-o` | `""` | The organization name |
| `--remove` | | | Repository IDs to remove (can be specified multiple times) |

### Disable Dependabot alerts for an organization (gh secure-kit dependabot alerts disable)

```sh
gh secure-kit dependabot alerts disable --owner <org>
```

Disable Dependabot alerts for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable Dependabot alerts for an organization (gh secure-kit dependabot alerts enable)

```sh
gh secure-kit dependabot alerts enable --owner <org>
```

Enable Dependabot alerts for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Disable Dependabot security updates for an organization (gh secure-kit dependabot security-updates disable)

```sh
gh secure-kit dependabot security-updates disable --owner <org>
```

Disable Dependabot security updates for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable Dependabot security updates for an organization (gh secure-kit dependabot security-updates enable)

```sh
gh secure-kit dependabot security-updates enable --owner <org>
```

Enable Dependabot security updates for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Code Quality

### Get code quality setup configuration (gh secure-kit code-quality setup get)

```sh
gh secure-kit code-quality setup get [flags]
```

Gets the code quality setup configuration for a repository.

**Examples:**

```sh
gh secure-kit code-quality setup get
gh secure-kit code-quality setup get --repo owner/repo
gh secure-kit code-quality setup get --json state,languages
```

**Key Flags:**

| Flag | Description |
|------|-------------|
| `--repo` / `-R` | The repository in the format `owner/repo` |
| `--json` | Output JSON (specify fields) |

### Update code quality setup configuration (gh secure-kit code-quality setup update)

```sh
gh secure-kit code-quality setup update [flags]
```

Updates the code quality setup configuration for a repository. Supported languages: `csharp`, `go`, `java-kotlin`, `javascript-typescript`, `python`, `ruby`.

**Examples:**

```sh
gh secure-kit code-quality setup update --state configured --language javascript-typescript --language python
gh secure-kit code-quality setup update --state not-configured
gh secure-kit code-quality setup update --runner-type labeled --runner-label my-runner
```

**Key Flags:**

| Flag | Description |
|------|-------------|
| `--repo` / `-R` | The repository in the format `owner/repo` |
| `--state` | The desired state: `configured` or `not-configured` |
| `--language` | Language to analyze (can be specified multiple times) |
| `--runner-type` | Runner type: `standard` or `labeled` |
| `--runner-label` | Runner label (required when `--runner-type` is `labeled`) |

## Code Scanning

### List code scanning alerts (gh secure-kit code-scanning alerts list)

```sh
gh secure-kit code-scanning alerts list [flags]
```

List code scanning alerts for a repository or organization. Use `--repo` to list alerts for a specific repository, or `--owner` to list alerts across all repositories in an organization. `--repo` and `--owner` are mutually exclusive.

```sh
# List all code scanning alerts in the current repository
gh secure-kit code-scanning alerts list

# List alerts across all repositories in an organization
gh secure-kit code-scanning alerts list --owner my-org

# Filter by state
gh secure-kit code-scanning alerts list --state open

# Filter by severity
gh secure-kit code-scanning alerts list --severity high

# Filter by tool name
gh secure-kit code-scanning alerts list --tool-name CodeQL

# Filter by ref
gh secure-kit code-scanning alerts list --ref main

# Sort by updated date, descending
gh secure-kit code-scanning alerts list --sort updated --direction desc

# List for a specific repository
gh secure-kit code-scanning alerts list --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction {asc\|desc} |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (lists alerts for all repositories in the org) |
| `--ref` | | `""` | Filter by Git ref (branch, tag, or pull request) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--severity` | | `""` | Filter by severity {critical\|error\|high\|low\|medium\|note\|warning} |
| `--sort` | | `""` | Sort by field {created\|updated} |
| `--state` | | `""` | Filter by state {closed\|dismissed\|fixed\|open} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--tool-guid` | | `""` | Filter by tool GUID |
| `--tool-name` | | `""` | Filter by tool name |

### Get a code scanning alert (gh secure-kit code-scanning alerts get)

```sh
gh secure-kit code-scanning alerts get <alert-number> [flags]
```

Get a single code scanning alert by its number for a repository.

```sh
# Get alert #42 in the current repository
gh secure-kit code-scanning alerts get 42

# Get alert in a specific repository
gh secure-kit code-scanning alerts get 42 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List instances of a code scanning alert (gh secure-kit code-scanning alerts instances)

```sh
gh secure-kit code-scanning alerts instances <alert-number> [flags]
```

Lists all instances of the specified code scanning alert for a repository.

```sh
# List all instances of alert #42
gh secure-kit code-scanning alerts instances 42

# Filter by ref
gh secure-kit code-scanning alerts instances 42 --ref refs/heads/main

# List for a specific repository
gh secure-kit code-scanning alerts instances 42 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | `""` | Filter by Git ref (branch, tag, or pull request) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a code scanning alert (gh secure-kit code-scanning alerts update)

```sh
gh secure-kit code-scanning alerts update <alert-number> --state <state> [flags]
```

Update a code scanning alert for a repository. Use --state to change the alert state. A --dismissed-reason is required when setting state to dismissed.

```sh
# Dismiss alert #42 with reason
gh secure-kit code-scanning alerts update 42 --state dismissed --dismissed-reason "false positive"

# Re-open alert #42
gh secure-kit code-scanning alerts update 42 --state open

# Dismiss with comment
gh secure-kit code-scanning alerts update 42 --state dismissed --dismissed-reason "won't fix" --dismissed-comment "Not exploitable in our context"
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--dismissed-comment` | | `""` | Optional comment associated with dismissing the alert |
| `--dismissed-reason` | | `""` | Reason for dismissing; required when state is dismissed {false positive\|used in tests\|won't fix} |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The state to set {dismissed\|open} (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the autofix status for a code scanning alert (gh secure-kit code-scanning alerts autofix get)

```sh
gh secure-kit code-scanning alerts autofix get <alert-number> [flags]
```

Get the status and description of an autofix for a code scanning alert on the repository's default branch.

```sh
gh secure-kit code-scanning alerts autofix get 42 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Create an autofix for a code scanning alert (gh secure-kit code-scanning alerts autofix create)

```sh
gh secure-kit code-scanning alerts autofix create <alert-number> [flags]
```

Create an autofix for a code scanning alert. Returns 200 OK if an autofix already exists, or 202 Accepted if a new one is being generated.

```sh
gh secure-kit code-scanning alerts autofix create 42 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Commit an autofix for a code scanning alert (gh secure-kit code-scanning alerts autofix commit)

```sh
gh secure-kit code-scanning alerts autofix commit <alert-number> [--target-ref <ref>] [--message <msg>] [flags]
```

Commit an autofix for a code scanning alert from the repository's default branch. The target branch must already exist. If `--target-ref` is omitted, the default branch is used.

```sh
# Commit to the default branch
gh secure-kit code-scanning alerts autofix commit 42 --repo owner/repo

# Commit to a specific branch with a custom message
gh secure-kit code-scanning alerts autofix commit 42 \
  --repo owner/repo \
  --target-ref refs/heads/fix/alert-42 \
  --message "fix: apply autofix for alert #42"
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--message` | | `""` | Commit message for the autofix commit |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--target-ref` | | `""` | The Git reference of the target branch for the commit (e.g. refs/heads/my-fix) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List code scanning analyses (gh secure-kit code-scanning analyses list)

```sh
gh secure-kit code-scanning analyses list [flags]
```

Lists the details of all code scanning analyses for a repository, starting with the most recent.

```sh
# List all analyses in the current repository
gh secure-kit code-scanning analyses list

# Filter by ref
gh secure-kit code-scanning analyses list --ref main

# Filter by SARIF upload ID
gh secure-kit code-scanning analyses list --sarif-id 47177e22-5596-11eb-80a1-c1e54ef945c6

# List for a specific repository
gh secure-kit code-scanning analyses list --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | `""` | Filter by Git ref (branch or tag) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--sarif-id` | | `""` | Filter analyses belonging to the same SARIF upload |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a code scanning analysis (gh secure-kit code-scanning analyses get)

```sh
gh secure-kit code-scanning analyses get <analysis-id> [flags]
```

Gets a specified code scanning analysis for a repository.

```sh
# Get analysis #201
gh secure-kit code-scanning analyses get 201

# Get analysis in a specific repository
gh secure-kit code-scanning analyses get 201 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Delete a code scanning analysis (gh secure-kit code-scanning analyses delete)

```sh
gh secure-kit code-scanning analyses delete <analysis-id> [flags]
```

Deletes a specified code scanning analysis from a repository. You can delete one analysis at a time, starting with the most recent.

```sh
# Delete analysis #201
gh secure-kit code-scanning analyses delete 201

# Allow deleting the last analysis in a set
gh secure-kit code-scanning analyses delete 201 --confirm-delete
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--confirm-delete` | | `false` | Allow deletion if the specified analysis is the last in a set |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### List CodeQL databases (gh secure-kit code-scanning codeql list)

```sh
gh secure-kit code-scanning codeql list [flags]
```

Lists the CodeQL databases that are available in a repository.

```sh
# List CodeQL databases in the current repository
gh secure-kit code-scanning codeql list

# List for a specific repository
gh secure-kit code-scanning codeql list --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a CodeQL database (gh secure-kit code-scanning codeql get)

```sh
gh secure-kit code-scanning codeql get <language> [flags]
```

Gets a CodeQL database for a language in a repository.

```sh
# Get the Java CodeQL database
gh secure-kit code-scanning codeql get java

# Get from a specific repository
gh secure-kit code-scanning codeql get python --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Delete a CodeQL database (gh secure-kit code-scanning codeql delete)

```sh
gh secure-kit code-scanning codeql delete <language> [flags]
```

Deletes a CodeQL database for a language in a repository.

```sh
# Delete the Java CodeQL database
gh secure-kit code-scanning codeql delete java --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### Create a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses create)

```sh
gh secure-kit code-scanning codeql variant-analyses create --language <language> --query-pack <file> [--repositories <list> | --repository-owners <list> | --repository-lists <list>] [flags]
```

Creates a new CodeQL variant analysis, which runs a CodeQL query against one or more repositories. `--repo` specifies the controller repository that runs the GitHub Actions workflow and stores the results. Exactly one of `--repositories`, `--repository-owners` or `--repository-lists` must be specified.

```sh
# Run a query against a specific list of repositories
gh secure-kit code-scanning codeql variant-analyses create \
  --repo my-org/controller-repo \
  --language csharp \
  --query-pack ./query-pack.zip \
  --repositories octocat/Hello-World,octocat/example

# Run a query against all repositories owned by an organization
gh secure-kit code-scanning codeql variant-analyses create \
  --repo my-org/controller-repo \
  --language javascript \
  --query-pack ./query-pack.zip \
  --repository-owners octocat
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--language` | | | The CodeQL query language (required) |
| `--query-pack` | | | Path to a zipped CodeQL query pack file to upload (required) |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--repositories` | | | Repositories to analyze, in 'owner/repo' format (comma-separated) |
| `--repository-lists` | | | Names of repository lists to analyze (comma-separated) |
| `--repository-owners` | | | Organizations or users whose repositories to analyze (comma-separated) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the summary of a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses get)

```sh
gh secure-kit code-scanning codeql variant-analyses get <variant-analysis-id> [flags]
```

Gets the summary of a CodeQL variant analysis for the controller repository.

```sh
gh secure-kit code-scanning codeql variant-analyses get 123 --repo my-org/controller-repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the analysis status of a repository in a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses repo-status)

```sh
gh secure-kit code-scanning codeql variant-analyses repo-status <variant-analysis-id> --target-repo <owner/repo> [flags]
```

Gets the analysis status of a specific repository that was scanned as part of a CodeQL variant analysis.

```sh
gh secure-kit code-scanning codeql variant-analyses repo-status 123 \
  --repo my-org/controller-repo \
  --target-repo octocat/Hello-World
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--target-repo` | | | The scanned repository in the format 'owner/repo' (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get information about a SARIF upload (gh secure-kit code-scanning sarif get)

```sh
gh secure-kit code-scanning sarif get <sarif-id> [flags]
```

Gets information about a SARIF upload, including the processing status and the URL of the analysis.

```sh
# Get SARIF upload status
gh secure-kit code-scanning sarif get 47177e22-5596-11eb-80a1-c1e54ef945c6

# Get for a specific repository
gh secure-kit code-scanning sarif get 47177e22-5596-11eb-80a1-c1e54ef945c6 --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Upload SARIF data (gh secure-kit code-scanning sarif upload)

```sh
gh secure-kit code-scanning sarif upload --commit-sha <sha> --ref <ref> --sarif <data> [flags]
```

Uploads SARIF data containing the results of a code scanning analysis. The --sarif value must be a base64-encoded gzip-compressed SARIF payload rather than raw JSON.

```sh
# Upload SARIF data
gh secure-kit code-scanning sarif upload \
  --commit-sha 4b6472266afd7b471e86085a6659e8c7f2b119da \
  --ref refs/heads/main \
  --sarif "H4sICMLGdF4AA2V4YW1wbGUu..."

# Upload with tool name and start time
gh secure-kit code-scanning sarif upload \
  --commit-sha abc123 \
  --ref refs/heads/main \
  --sarif "H4sICMLGdF4AA2V4YW1wbGUu..." \
  --tool-name "my-scanner" \
  --started-at "2024-01-01T00:00:00Z"
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--checkout-uri` | | `""` | The base directory used in the analysis |
| `--commit-sha` | | | The SHA of the commit to which the analysis relates (required) |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | | The full Git reference (e.g. refs/heads/main) (required) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--sarif` | | | Base64-encoded gzip-compressed SARIF payload (required) |
| `--started-at` | | `""` | The time the analysis started (ISO 8601 format) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--tool-name` | | `""` | The name of the tool used to generate the analysis |

### Disable code scanning default setup for an organization (gh secure-kit code-scanning default-setup disable)

```sh
gh secure-kit code-scanning default-setup disable --owner <org>
```

Disable code scanning default setup for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable code scanning default setup for an organization (gh secure-kit code-scanning default-setup enable)

```sh
gh secure-kit code-scanning default-setup enable --owner <org> [--query-suite <suite>]
```

Enable code scanning default setup for all eligible repositories in an organization.
Use `--query-suite` to specify the CodeQL query suite (default or extended).

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--query-suite` | | `""` | CodeQL query suite {default\|extended} |

### Get a code scanning default setup configuration (gh secure-kit code-scanning default-setup get)

```sh
gh secure-kit code-scanning default-setup get [flags]
```

Gets the code scanning default setup configuration for a repository.

```sh
gh secure-kit code-scanning default-setup get --repo owner/repo
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a code scanning default setup configuration (gh secure-kit code-scanning default-setup update)

```sh
gh secure-kit code-scanning default-setup update --state <state> [flags]
```

Updates the code scanning default setup configuration for a repository.

```sh
# Enable default setup with specific languages
gh secure-kit code-scanning default-setup update --repo owner/repo --state configured --languages javascript-typescript,python

# Disable default setup
gh secure-kit code-scanning default-setup update --repo owner/repo --state not-configured
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--languages` | | | CodeQL languages to be analyzed (comma-separated, defaults to auto-detected languages) |
| `--query-suite` | | `""` | CodeQL query suite to be used {default\|extended} |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The desired state of code scanning default setup (required) {configured\|not-configured} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Code Security

### List code security configurations (gh secure-kit code-security configurations list)

```sh
gh secure-kit code-security configurations list [flags]
```

Lists all code security configurations available in an organization.

```sh
# List all configurations for an organization
gh secure-kit code-security configurations list --owner my-org

# Show only the global GitHub-recommended configurations
gh secure-kit code-security configurations list --owner my-org --target-type global

# Output JSON
gh secure-kit code-security configurations list --owner my-org --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--target-type` | | `""` | Filter by target type {all\|global} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a code security configuration (gh secure-kit code-security configurations get)

```sh
gh secure-kit code-security configurations get <configuration-id> [flags]
```

Gets a code security configuration in an organization by ID.

```sh
gh secure-kit code-security configurations get 1325 --owner my-org
```

**Flags**

| Flag | Shorthand | Default | Description |
| ---- | --------- | ------- | ----------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
### Create a code security configuration (gh secure-kit code-security configurations create)

```sh
gh secure-kit code-security configurations create --name <name> --description <desc> [feature flags] [flags]
```

Creates a code security configuration in an organization. `--name` and `--description` are required. Use feature flags to configure individual features. Most feature flags accept `enabled`, `disabled`, or `not_set`, while `--advanced-security` also accepts `code_security` and `secret_protection`.

```sh
# Minimal create
gh secure-kit code-security configurations create \
  --owner my-org \
  --name "octo-org recommended" \
  --description "Recommended settings"

# Create with several features enabled
gh secure-kit code-security configurations create \
  --owner my-org \
  --name "high risk" \
  --description "Stricter settings" \
  --advanced-security enabled \
  --dependabot-alerts enabled \
  --secret-scanning enabled \
  --secret-scanning-push-protection enabled \
  --enforcement enforced
```

See README for the full list of feature flags. The same set is accepted by `update`.

### Update a code security configuration (gh secure-kit code-security configurations update)

```sh
gh secure-kit code-security configurations update <configuration-id> [feature flags] [flags]
```

Updates a code security configuration. Only specified fields are sent.

```sh
gh secure-kit code-security configurations update 1325 \
  --owner my-org \
  --secret-scanning disabled \
  --code-scanning-default-setup enabled
```

### Delete a code security configuration (gh secure-kit code-security configurations delete)

```sh
gh secure-kit code-security configurations delete <configuration-id> [flags]
```

Deletes a code security configuration. Repositories attached to the configuration retain their settings but are no longer associated with it.

```sh
gh secure-kit code-security configurations delete 1325 --owner my-org
```

### Attach a configuration to repositories (gh secure-kit code-security configurations attach)

```sh
gh secure-kit code-security configurations attach <configuration-id> --scope <scope> [--repo-id <id>...] [flags]
```

Attaches a code security configuration to a set of repositories. `--scope=selected` requires one or more `--repo-id` values.

```sh
# Attach to all repositories without an existing configuration
gh secure-kit code-security configurations attach 1325 \
  --owner my-org --scope all_without_configurations

# Attach to specific repositories
gh secure-kit code-security configurations attach 1325 \
  --owner my-org --scope selected --repo-id 32 --repo-id 91
```

### Detach configurations from repositories (gh secure-kit code-security configurations detach)

```sh
gh secure-kit code-security configurations detach --repo-id <id>... [flags]
```

Detaches code security configurations from a set of repositories.

```sh
gh secure-kit code-security configurations detach \
  --owner my-org --repo-id 32 --repo-id 91
```

### List default code security configurations (gh secure-kit code-security configurations defaults)

```sh
gh secure-kit code-security configurations defaults [flags]
```

Lists the default code security configurations applied to new repositories in an organization.

```sh
gh secure-kit code-security configurations defaults --owner my-org
```

### Set a code security configuration as default (gh secure-kit code-security configurations set-default)

```sh
gh secure-kit code-security configurations set-default <configuration-id> --default-for-new-repos <scope> [flags]
```

Sets a code security configuration as a default to be applied to new repositories.

```sh
gh secure-kit code-security configurations set-default 1325 \
  --owner my-org --default-for-new-repos all
```

### List repositories attached to a configuration (gh secure-kit code-security configurations repositories)

```sh
gh secure-kit code-security configurations repositories <configuration-id> [flags]
```

Lists the repositories associated with a code security configuration.

```sh
gh secure-kit code-security configurations repositories 1325 --owner my-org

# Filter by attachment status
gh secure-kit code-security configurations repositories 1325 \
  --owner my-org --status attached
```

### Get the configuration attached to a repository (gh secure-kit code-security configurations repo-config)

```sh
gh secure-kit code-security configurations repo-config [flags]
```

Gets the code security configuration that manages a repository's code security settings.

```sh
gh secure-kit code-security configurations repo-config --repo owner/repo
```

## Security Advisories

### Create temporary private fork (gh secure-kit security-advisories create-fork)

```sh
gh secure-kit security-advisories create-fork <ghsa-id> [--repo <owner/repo>]
```

Create a temporary private fork of the repository to collaborate on fixing a security vulnerability.

### Create security advisory (gh secure-kit security-advisories create)

```sh
gh secure-kit security-advisories create --summary <text> --description <text> --ecosystem <ecosystem> [--repo <owner/repo>] [--cve-id <id>] [--severity <severity>] [--cvss-vector-string <string>] [--package-name <name>] [--vulnerable-version-range <range>] [--patched-versions <versions>] [--cwe-ids <ids>] [--start-private-fork]
```

Create a new repository security advisory. Requires `--summary`, `--description`, and `--ecosystem`.

### Get global security advisory (gh secure-kit security-advisories global get)

```sh
gh secure-kit security-advisories global get <ghsa-id>
```

Get a global security advisory from the GitHub Advisory Database by its GHSA identifier.

### Get security advisory (gh secure-kit security-advisories get)

```sh
gh secure-kit security-advisories get <ghsa-id> [--repo <owner/repo>]
```

Get a repository security advisory by its GHSA identifier.

### List global security advisories (gh secure-kit security-advisories global list)

```sh
gh secure-kit security-advisories global list [--type <type>] [--severity <severity>] [--ecosystem <ecosystem>] [--ghsa-id <id>] [--cve-id <id>]
```

List global security advisories from the GitHub Advisory Database. Filter by type, severity, ecosystem, GHSA ID, or CVE ID.

### List security advisories (gh secure-kit security-advisories list)

```sh
gh secure-kit security-advisories list [--repo <owner/repo>] [--owner <org>] [--state <state>] [--sort <field>] [--direction <asc|desc>]
```

List repository security advisories for a repository or organization. Use `--owner` for org-wide listing.

### Report vulnerability in a repository (gh secure-kit security-advisories report)

```sh
gh secure-kit security-advisories report --summary <text> --description <text> --ecosystem <ecosystem> [--repo <owner/repo>] [--package-name <name>] [--severity <severity>] [--cvss-vector-string <string>] [--cwe-ids <ids>] [--start-private-fork]
```

Report a vulnerability in an open source repository to the maintainers privately. Requires `--summary`, `--description`, and `--ecosystem`.

### Request CVE for security advisory (gh secure-kit security-advisories request-cve)

```sh
gh secure-kit security-advisories request-cve <ghsa-id> [--repo <owner/repo>]
```

Request a CVE identifier for a repository security advisory.

### Update security advisory (gh secure-kit security-advisories update)

```sh
gh secure-kit security-advisories update <ghsa-id> [--repo <owner/repo>] [--state <state>] [--severity <severity>]
```

Update a repository security advisory by its GHSA identifier. Supports updating state (published, closed, draft) and severity (critical, high, medium, low).

## Secret Scanning

### Disable secret scanning for an organization (gh secure-kit secret-scanning disable)

```sh
gh secure-kit secret-scanning disable --owner <org>
```

Disable secret scanning for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable secret scanning for an organization (gh secure-kit secret-scanning enable)

```sh
gh secure-kit secret-scanning enable --owner <org>
```

Enable secret scanning for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### List secret scanning alerts (gh secure-kit secret-scanning alerts list)

```sh
gh secure-kit secret-scanning alerts list [flags]
```

List secret scanning alerts for a repository (use `--repo`) or for all repositories in an organization (use `--owner`). Supports filtering by state, secret type, resolution, and validity.

```sh
# List alerts for a repository
gh secure-kit secret-scanning alerts list --repo owner/repo

# List open alerts for an organization
gh secure-kit secret-scanning alerts list --owner my-org --state open

# Filter by validity and output as JSON
gh secure-kit secret-scanning alerts list --repo owner/repo --validity active --format json
```

### Get a secret scanning alert (gh secure-kit secret-scanning alerts get)

```sh
gh secure-kit secret-scanning alerts get <alert-number> [flags]
```

Get a single secret scanning alert by its number for a repository.

```sh
gh secure-kit secret-scanning alerts get 42 --repo owner/repo

# Output as JSON
gh secure-kit secret-scanning alerts get 42 --repo owner/repo --format json
```

### List locations for a secret scanning alert (gh secure-kit secret-scanning alerts locations)

```sh
gh secure-kit secret-scanning alerts locations <alert-number> [flags]
```

List all locations where a secret scanning alert was detected in the repository.

```sh
gh secure-kit secret-scanning alerts locations 42 --repo owner/repo
```

### Update a secret scanning alert (gh secure-kit secret-scanning alerts update)

```sh
gh secure-kit secret-scanning alerts update <alert-number> [flags]
```

Update the state of a secret scanning alert. A `--resolution` is required when setting state to `resolved`.

```sh
# Resolve an alert
gh secure-kit secret-scanning alerts update 42 \
  --repo owner/repo \
  --state resolved \
  --resolution false_positive \
  --resolution-comment "This is a test secret"

# Reopen an alert
gh secure-kit secret-scanning alerts update 42 --repo owner/repo --state open
```

### Disable secret scanning push protection for an organization (gh secure-kit secret-scanning push-protection disable)

```sh
gh secure-kit secret-scanning push-protection disable --owner <org>
```

Disable secret scanning push protection for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable secret scanning push protection for an organization (gh secure-kit secret-scanning push-protection enable)

```sh
gh secure-kit secret-scanning push-protection enable --owner <org>
```

Enable secret scanning push protection for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### List secret scanning push protection pattern configurations (gh secure-kit secret-scanning push-protection list)

```sh
gh secure-kit secret-scanning push-protection list [flags]
```

List secret scanning push protection pattern configurations for an organization, including provider and custom pattern overrides.

```sh
gh secure-kit secret-scanning push-protection list --owner my-org

# Output as JSON
gh secure-kit secret-scanning push-protection list --owner my-org --format json
```

### Update secret scanning push protection pattern configurations (gh secure-kit secret-scanning push-protection update)

```sh
gh secure-kit secret-scanning push-protection update [flags]
```

Update secret scanning push protection pattern configurations for an organization. Use `--provider-pattern` in `TOKEN_TYPE=SETTING` format and `--custom-pattern` in `TOKEN_TYPE=SETTING` or `TOKEN_TYPE:VERSION=SETTING` format. Valid settings: `enabled`, `disabled`, `not_set`. The pattern config version must be obtained from the list command and passed via `--pattern-config-version`.

```sh
# Update a provider pattern
gh secure-kit secret-scanning push-protection update \
  --owner my-org \
  --pattern-config-version v1 \
  --provider-pattern "github_token=enabled"

# Update multiple patterns
gh secure-kit secret-scanning push-protection update \
  --owner my-org \
  --pattern-config-version v1 \
  --provider-pattern "github_token=enabled" \
  --custom-pattern "my_pattern=disabled" \
  --custom-pattern "other_pattern:2=not_set"
```

### Scan GitHub Actions job logs (gh secure-kit secret-scanning actions)

```sh
gh secure-kit secret-scanning actions [flags]
```

Scan job logs from one repository using the local scanner's built-in and custom
patterns. By default, the latest completed run of each workflow is selected,
and jobs are scanned round-robin across workflows before older runs are
considered. This is an independent implementation, not GitHub's official
secret scanning. GitHub may already have masked values in the logs, so a scan
cannot recover those values or prove that no secret was exposed.

All flags are optional. `--workflow` accepts an ID, a case-insensitive name,
or a case-sensitive workflow path or filename. Each selector must identify
one workflow. `--job` accepts an ID or an exact, case-sensitive job name; a
name matches every such job in the selected runs. Repeat either flag to select
multiple values. Numeric selectors must be positive IDs. With `--run` or only
job IDs, workflow names and paths come from the resolved runs' metadata.

`--run` accepts positive run IDs or HTTPS GitHub Actions URLs. Repeat the flag
for multiple targets; numeric IDs may also be comma-separated. A run ID or run
URL selects the latest attempt, an `/attempts/<number>` URL selects that exact
attempt, and a `/job/<id>` URL selects only that job. A job URL may also include
`/attempts/<number>` before `/job/<id>`; its run and attempt must match the job.
Query strings and fragments are ignored. Multiple targets are combined per run:
for example, a run URL and an older job URL select both the latest attempt and
that older job. Duplicate jobs are scanned once.

The URL supplies the repository unless `--repo` is given. All URLs must name
the same host and repository, and an explicit `--repo` must match them.
Without a host in `--repo`, the default `gh` host is used. A URL host must be
GitHub.com, configured in `gh` (including through `GH_HOST`), or explicitly
named in a matching `--repo HOST/OWNER/REPO`. Credentials for a different
default host are never used as a fallback for an inferred URL host. For GitHub
App authentication without a host-specific token, set `GH_HOST` to the URL host.

When `--run` is specified, only its selected targets are scanned; `--workflow`
and `--job` further restrict them. An explicit `--job` ID can select an older
attempt or a run outside the normal history limit. With `--run`, it must match
the selected targets, except that a plain run ID or run URL also permits an
older job from that run. Each requested job name must match; conflicting or
unknown selectors are errors. `--run` cannot be combined with
`--runs-per-workflow`, which must be a positive integer.

The latest attempt is fixed when each run is selected. A partial rerun includes
only jobs belonging to that attempt; earlier attempts are not merged unless
explicitly selected. Skipped jobs that did not run are not downloaded.
Completed jobs are scanned regardless of conclusion.

`--max-jobs-per-hour` limits job-log acquisition starts in this process over
the preceding 60 minutes. The command waits when the limit is reached, and
failed acquisitions count. `0` disables the limit; negative values are invalid.
Metadata API requests and storage transfers are not separately rate-limited.
Other processes and earlier invocations are not counted or coordinated. The
limit does not guarantee avoidance of GitHub API rate limits.
The default of `1000` keeps a scan at roughly 1000 to 2000 REST requests per
hour, including run and job listing, which leaves headroom within the
5000-requests-per-hour limit of a personal access token or `gh auth login`
token. Use a lower value such as `300` with a workflow `GITHUB_TOKEN`, which is
limited to 1000 requests per hour per repository.

With `--location-url` (default: `false`), findings include a link to their
verified step and line, in the form `#step:<number>:<line>`. Text output shows
the link with each finding, and JSON adds `location_url` when available. The
existing `start_line` remains the line in the complete job log.

After scanning, the command downloads the exact run-attempt log ZIP once for
each attempt with findings. It makes no archive request when no secrets are
found. The ZIP can include other jobs' logs, but only selected job logs are
secret-scanned. Archive and additional step-log requests and downloads are not
covered by `--max-jobs-per-hour` and consume additional API requests and bandwidth.
Archives are processed in memory and are limited to 256 MiB compressed,
100000 entries, 128 MiB per extracted entry, 1 GiB of total extraction work
per archive, and a 1 GiB fallback-search budget per job. Exceeding a limit is
an error.

If the ZIP has a verified complete job log but lacks usable step logs, the
command also downloads each non-skipped step's log once for that selected job.
This fallback runs only for jobs with unresolved findings and consumes up to
one additional API request and download per step. Steps are not secret-scanned
again. Step downloads are limited to 128 MiB each and 1 GiB total per job,
with a separate 1 GiB matching-search budget per job.

The command verifies job-log contents and step boundaries before creating a
line link. The fallback removes initial UTF-8 BOMs and timestamp prefixes,
preserves line numbers, and requires a unique complete step-log match; it never
infers line locations from step timestamps alone.
Missing, changed, or ambiguous log data produces a warning and
retains the job URL instead of guessing. If scanning stops with an error,
already collected findings are reported without fetching additional archives.

Repository Actions read permission is required. Missing or expired job logs
(HTTP 404 or 410) produce warnings. Unavailable run archives or step logs
(HTTP 404 or 410) also produce warnings. GitHub may also return 404 to hide a
permission problem, so unavailable logs must not be interpreted as clean.

Transient failures are retried before they are treated as errors: HTTP 502,
503, and 504 responses and network failures up to 3 times, and HTTP 500 once,
waiting 2, 4, and 8 seconds (plus a small random delay) or the `Retry-After`
period. A `Retry-After` longer than one minute is not waited for. Each retry is
reported on stderr, can be interrupted with Ctrl-C, and is not counted against
`--max-jobs-per-hour`.

After retries, other per-target errors skip the affected operation and scanning
continues. Coverage counts failed job scans, job listings, and run listings as
failed jobs, runs, and workflows; post-scan location lookup errors do not change
those counts. All such errors are printed together
at the end, after the findings and the coverage line. Authentication,
permission, and rate-limit failures (HTTP 401, 403, 429, or a GitHub rate-limit
response) stop the scan immediately, as do 10 consecutive errors, which usually
indicate a GitHub outage. Errors while resolving explicit `--run` or `--job`
targets or listing workflows also stop the scan. Findings already collected
are output even if a later error stops the scan. Findings are grouped by
workflow, run, attempt, and job; `--format json` includes this metadata.
`--jq` and `--template` require `--format json`. Coverage and warnings are
written to stderr; filtered counts refer to listed jobs. A finding or any
error causes a nonzero exit; otherwise the exit status is 0, even when logs were
unavailable.

Interrupting the scan (Ctrl-C) stops job log acquisition, including a wait for
`--max-jobs-per-hour`, and outputs the findings from the job logs scanned so far
instead of an error. The coverage line is preceded by a note that the results
are partial. A log whose download was interrupted is not scanned, and
`--location-url` links are not resolved after an interruption; rerun with
`--run <job URL> --location-url` to resolve them. An interrupted scan exits with
status 1 if any secret was found and 130 otherwise.

Detected values and matching metadata are masked by default. `--show-secret`
reveals them and can place secrets in terminal or workflow logs. Recognized
Actions timestamp prefixes are removed before scanning without changing line
numbers. The configuration is auto-discovered in the current directory or
specified with `--config`; see
[local configuration](#local-secret-scanning-configuration-file).
For allowlist paths, each job log has the virtual path
`actions/jobs/<job-id>.log`; allowlist commits match the run's head SHA.
Each normalized job log, which may contain unmasked secrets, is written to a
temporary file in the OS temporary directory and memory-mapped for scanning.
The file is removed after the job log is scanned, but an abrupt termination
(for example, a crash or `SIGKILL`) can leave it behind. Run archives and step
logs are processed in memory and are not saved to disk.

```sh
# Scan the latest completed run of each workflow
gh secure-kit secret-scanning actions

# Select workflows and jobs by name
gh secure-kit secret-scanning actions \
  --workflow build.yml --workflow Release --job build

# Scan only two specified runs
gh secure-kit secret-scanning actions --run 123456 --run 123457

# Scan a particular job using its URL (the repository is inferred)
gh secure-kit secret-scanning actions \
  --run 'https://github.com/example-owner/example-repo/actions/runs/123456/job/234567'

# Include verified links to the detected step and log line
gh secure-kit secret-scanning actions \
  --location-url \
  --run 'https://github.com/example-owner/example-repo/actions/runs/123456/job/234567'

# Scan exactly the second attempt of a run
gh secure-kit secret-scanning actions \
  --run 'https://github.com/example-owner/example-repo/actions/runs/123456/attempts/2'

# Include three runs per workflow and start at most 50 log requests per hour
gh secure-kit secret-scanning actions \
  --runs-per-workflow 3 --max-jobs-per-hour 50

# Scan a specific job and produce JSON
gh secure-kit secret-scanning actions --job 234567 --format json
```

Explicitly selected attempts must be completed unless `--allow-in-progress` is
set. A completed older attempt can be selected even while a later attempt is
running. That flag requires `--run`, scans only completed jobs, and warns about
unfinished jobs. It does not wait for them. A job scanning its own run cannot
download its own log before it completes. For example, this post-processing job
can scan `build` but not itself:

```yaml
name: Build
on: workflow_dispatch
permissions:
  actions: read
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Build complete"
  scan:
    needs: build
    if: always()
    runs-on: ubuntu-latest
    steps:
      - name: Install the extension
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh extension install srz-zumix/gh-secure-kit
      - name: Scan completed jobs in this run
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh secure-kit secret-scanning actions \
            --repo "$GITHUB_REPOSITORY" --run "$GITHUB_RUN_ID" \
            --allow-in-progress
```

To include the final job of the target run, use a separate workflow triggered
after it completes. Replace `Build` with the target workflow's name, and ensure
this listener exists on the default branch:

```yaml
name: Scan completed workflow logs
on:
  workflow_run:
    workflows: ["Build"]
    types: [completed]
permissions:
  actions: read
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Install the extension
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh extension install srz-zumix/gh-secure-kit
      - name: Scan the completed run
        env:
          GH_TOKEN: ${{ github.token }}
          TARGET_RUN_ID: ${{ github.event.workflow_run.id }}
        run: |
          gh secure-kit secret-scanning actions \
            --repo "$GITHUB_REPOSITORY" --run "$TARGET_RUN_ID"
```

**Flags:**

| Flag | Short | Default | Description |
| ---- | ----- | ------- | ----------- |
| `--allow-in-progress` | | `false` | Allow unfinished explicit runs |
| `--config` | | Auto-discover | Local scanner configuration path |
| `--format` | | Text | Output format: `json` |
| `--job` | | All jobs | Job ID or exact name; repeatable |
| `--jq` | `-q` | None | Filter JSON with a jq expression |
| `--location-url` | | `false` | Add verified step-line links on findings |
| `--max-jobs-per-hour` | | `1000` | Starts per rolling hour; `0` is unlimited |
| `--repo` | `-R` | URL or current repo | `[HOST/]OWNER/REPO` |
| `--run` | | None | Run ID or URL; repeatable; IDs may be comma-separated |
| `--runs-per-workflow` | | `1` | Number of completed runs per workflow |
| `--show-secret` | | `false` | Show full secrets and matching metadata |
| `--template` | `-t` | None | Format JSON with a Go template |
| `--workflow` | | All workflows | Workflow ID, name, or path; repeatable |

### Scan dangling commits for secrets (gh secure-kit secret-scanning dangling-commits)

```sh
gh secure-kit secret-scanning dangling-commits [flags]
```

Scan candidate commits that may no longer be reachable from any branch or tag ref, but that the GitHub API still serves, for secrets. Such commits are left behind by squash or rebase merges, by force-pushes on a pull request head branch, and by closed unmerged pull requests, so a secret removed by rewriting history can still be read from them. By default every closed pull request is inspected, up to `--limit`; pass `--pr` to inspect specific pull requests instead. When inspecting pull requests, these candidates are reported without confirming that they are truly unreachable, so some may still be reachable from a branch or tag; pass `--reachability-check=refs` to verify reachability from remote branches and tags before scanning. With `--local`, the commits that no local ref reaches but that still exist on the remote are scanned instead, which requires running inside a clone of the repository. The detected commits are fetched into the current clone when it is a clone of the scanned repository, otherwise into a temporary repository, and scanned from the fetched git objects, falling back to the GitHub API for any commit or file the fetch could not provide; pass `--no-fetch` to read their contents through the GitHub API instead, which is slower and consumes API rate limit. Files that contain a detected secret are written under `--download-dir` when it is set. This is an independent reimplementation and does not use GitHub's official secret scanning patterns. Exits with status 1 if any secret is found.

```sh
# Inspect every closed pull request of the current repository
gh secure-kit secret-scanning dangling-commits

# Inspect specific pull requests and output JSON
gh secure-kit secret-scanning dangling-commits --repo my-org/my-repo --pr 12,34 --format json

# Only look at the commits left behind by force-pushes, confirming they are really unreachable
gh secure-kit secret-scanning dangling-commits --no-squash-merge --no-closed --reachability-check refs

# Scan the commits that no local ref reaches but that still exist on the remote
gh secure-kit secret-scanning dangling-commits --local

# Download the files that contain a secret, as <dir>/<commit>/<path>
gh secure-kit secret-scanning dangling-commits --download-dir ./dangling-secrets
```

Discovering dangling commits costs roughly one API request per inspected pull request, plus one per candidate commit, so limit the scope with `--pr` or `--limit` on a large repository. Results are cached per pull request, so an interrupted run resumes without re-inspecting the pull requests it already covered. Reading the commit contents costs no API request when it comes from the fetched git objects, but it falls back to the GitHub API, which consumes rate limit, for any commit or file the fetch could not provide; `--no-fetch` reads all contents through the API.

The API fallback reads changed blobs for [shared secret detection](#shared-secret-detection).
Only added lines can produce text findings for commit diffs. Changed key
containers are whole-file findings.

### Scan local git content for secrets (gh secure-kit secret-scanning local check)

```sh
gh secure-kit secret-scanning local check [flags]
```

Scan local git content for secrets using built-in and user-defined patterns. Exactly one target must be selected: `--unpushed` (default), `--staged`, `--uncommitted`, `--rev-range`, or `--no-git`. With `--rev-range`, commits that are missing from the local repository are read through the GitHub API instead, so a shallow CI checkout can scan a range without cloning the whole history; pass `--no-api` to disable it. The repository is taken from `--repo`, or inferred from the git remotes of `--path`. This is an independent reimplementation and does not use GitHub's official secret scanning patterns. Exits with status 1 if any secret is found.

Default text output groups findings by commit instead of using a table.
Commit headings show the first 12 characters of the commit ID, author, and date.
Findings without a commit, such as staged changes or `--no-git` results, are listed
without a heading. Files retain their discovery order, and findings within each file
are sorted by line and column. Each finding shows its location as `path:line:column`
(`path` alone for file-level findings) so terminals and editors can open the line
directly, followed by its pattern, masked secret, and optional verification status.
Paths are relative to the scanned directory or repository root. A total count follows:

```text
* Commit 0123456789ab
  Author: Example author
  Date: 2026-01-01 12:00:00 UTC
  config.txt:12:5  example_pattern  masked-value  [inactive]

1 finding in 1 commit
```

Home directory prefixes are shortened to `~`. Embedded carriage returns, newlines,
and tabs are escaped so each finding stays on one logical line; long paths or
values can still wrap in narrow terminals. Token types remain available in JSON
but are omitted from text. `--format json`, `--jq`, and `--template` are unchanged.
No text is printed when there are no findings. Git hooks use this same format.

```sh
# Scan commits reachable from HEAD but not pushed to any remote (default)
gh secure-kit secret-scanning local check

# Scan a specific directory without using git
gh secure-kit secret-scanning local check --path ./some-dir --no-git

# Scan an explicit revision range and output JSON
gh secure-kit secret-scanning local check --rev-range main..HEAD --format json

# Scan a range whose commits are not in the local checkout, reading them through the API
gh secure-kit secret-scanning local check --repo my-org/my-repo --rev-range "$BASE_SHA..$HEAD_SHA"

# Filter patterns using the organization's secret scanning pattern configuration
gh secure-kit secret-scanning local check --owner my-org --pattern-config
```

Because missing commits are read through the API, a GitHub Actions workflow does not need `fetch-depth: 0`:

```yaml
- uses: actions/checkout@v5
- run: gh secure-kit secret-scanning local check --rev-range ${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}
  env:
    GH_TOKEN: ${{ github.token }}
```

The API cannot return a complete diff for every commit, so the scan fails instead of reporting a partial result when the comparison exceeds 250 commits, a commit changes 3000 or more files, or a file's diff is too large to be returned. Use a full local checkout for those ranges.

#### Token validity checks

Both `local check` and `local copilot` accept the optional `--verify` flag
(default: `false`) to check the validity of detected values. Supported credentials
authenticate requests to the provider's official HTTPS endpoints below.
Detected credentials are used in authentication headers, not uploaded as scan
contents. Use it to triage leaked credentials: it confirms whether a detected credential
is still live and, for GitHub tokens, which account owns it, so the credential can
be revoked. This is the same kind of check GitHub secret scanning validity checks
perform; each credential is sent only to the provider that issued it, using
read-only requests.
Masked output does not mask the credential used to authenticate the request.
No validity requests are made without this flag. Only built-in
patterns are eligible; custom patterns and built-in patterns overridden by
configuration are not verified. `--show-secret` is not required: output remains
masked by default.

| Provider | Method | Endpoint |
| ------ | ------ | ------ |
| GitHub PAT, fine-grained PAT, OAuth | GET | `https://api.github.com/user` |
| GitHub App installation token | GET | `https://api.github.com/installation/repositories` |
| Slack token | POST (no message or payload) | `https://slack.com/api/auth.test` |
| Stripe | GET | `https://api.stripe.com/v1/balance` |
| SendGrid | GET | `https://api.sendgrid.com/v3/scopes` |
| npm | GET | `https://registry.npmjs.org/-/whoami` |
| OpenAI | GET | `https://api.openai.com/v1/models` |

GitHub user tokens use read-only `GET /user`, returning the account's login, ID,
and type from the same response without additional requests. The optional
`verification` array in JSON contains each endpoint's `validity` and, when
available, `github_user` (`login`, `id`, optional `type`). Text output includes
these identifiers alongside the endpoint. Only these account identifiers are
retained, not email addresses or the full response. They identify the account,
not the token's name or permissions. Installation tokens do not return a user.
Invalid, incomplete, or oversized user responses produce `unknown` with a
body-free diagnostic; they are never treated as proof of valid authentication.

Text adds a bracketed status to each finding, and JSON adds `validity`, only when verification is
requested. Results describe the check at that moment:

- `active`: authentication succeeded for the probe, including an explicit Stripe
  permission error. This does not guarantee access to other operations.
- `inactive`: the provider rejected authentication, or a JWT's `exp` has passed.
- `unknown`: timeout, rate limit, unexpected response, or inconclusive permissions.
  JWTs that have not expired or lack a valid `exp` also return `unknown`; signatures
  are not verified and JWTs are never declared `active` by this check.
- `unsupported`: no verifier exists, including custom or overridden patterns.

AWS credentials, Google API keys, Google OAuth client secrets, Slack app-level
tokens, Slack webhook URLs, PyPI tokens, Azure storage keys, private keys, and
GitHub refresh tokens are unsupported. AWS key IDs and secret keys are not paired.

To verify GitHub tokens against GitHub Enterprise Server, use the optional
`--verify-host HOST` with `--verify` (default: no selected hosts, which uses `github.com`).
Specify a hostname such as `github.example.com`, optionally with a port such as
`github.example.com:8443`, not a URL. GHES PAT and OAuth checks use
`https://HOST/api/v3/user`; installation token checks use
`https://HOST/api/v3/installation/repositories`. GitHub.com uses the corresponding
endpoints listed above. These endpoints require authentication; `/rate_limit`
is not used as proof of valid authentication. HTTPS certificate validation remains enabled.
URLs, paths, credentials, query strings, and fragments are rejected.

When `--verify-host HOST` is specified, GitHub tokens authenticate only against
that host; GitHub.com is not added automatically. Repeat the flag to select
multiple hosts. Every selected host is checked, even if one authenticates.
Equivalent endpoints and duplicate tokens are checked only once per scan. Other
providers retain their fixed endpoints. No additional hosts are inferred from
`gh auth`, `GH_HOST`, or `--repo`.

The combined result is `active` if any selected host accepts the token, `inactive`
only if all reject authentication, and `unknown` if none succeeds and at least
one check is inconclusive. Without a selected host, the GitHub.com result is used.
This replaces the former behavior that always checked GitHub.com in addition
to `--verify-host`. To check both, explicitly select both hosts.

Each unique token, verifier, and endpoint is checked once per scan, with at most four
concurrent checks and a ten-second timeout per request. Redirects are not followed;
tokens and response bodies are not logged. Verification alone does not discard
findings or change the exit status: any detection still exits with status 1,
including `inactive`, `unknown`, and `unsupported` results.

The optional `--exclude STATUS` flag (default: empty, excluding nothing) requires
`--verify`. Supported statuses are `active`, `inactive`, `unknown`, and
`unsupported`. Use commas (`--exclude inactive,unknown`) or repeat the flag
(`--exclude inactive --exclude unknown`) to exclude multiple statuses. Unknown
status names are rejected before scanning.

Matching findings are removed from both text and JSON output and from the
exit-status decision. If no findings remain, the command exits with status 0;
otherwise it exits with status 1. Unselected statuses and unverified findings are
retained. Excluding `active`, `unknown`, or `unsupported` may hide valid or
unconfirmed credentials. Select the correct issuing host before excluding
inactive GitHub findings. This replaces the former inactive-only exclusion flag.

```sh
# Check validity while retaining masked output
gh secure-kit secret-scanning local check --staged --verify --format json

# Ignore inactive findings while retaining unknown or unsupported results
gh secure-kit secret-scanning local check --staged --verify --exclude inactive

# Ignore both inactive and unknown findings
gh secure-kit secret-scanning local check --staged --verify --exclude inactive,unknown

# Check GitHub tokens only against their issuing GHES instance
gh secure-kit secret-scanning local check --staged --verify --verify-host github.example.com

# Explicitly check both GitHub.com and a GHES instance
gh secure-kit secret-scanning local check --staged --verify \
  --verify-host github.com --verify-host github.example.com
```

### Scan GitHub Copilot session logs for secrets (gh secure-kit secret-scanning local copilot)

```sh
gh secure-kit secret-scanning local copilot [flags]
```

Results include the full session ID, session name, workspace directory, and log
file modification time (not the session start time). Names use the CLI's saved
`name` (or `summary` when unnamed) or VS Code's saved `customTitle`. Missing names
are shown as `(no name)` in text, and missing workspaces are omitted. Detected secrets in names are masked unless
`--show-secret` is set. JSON includes `session_id`, optional `session_name` and
`workspace`, and `date`.

Default text output groups findings by full session ID. Session
metadata appears once per group, with groups ordered by their latest log
modification time (newest first, then by session ID for ties). Logs without a
session ID are grouped separately by file under `(no session)`. Files retain
their discovery order and findings within each file are sorted by line and column.
Each finding starts with a `path:line:column` location that terminals and editors can open.
For example, with verification enabled:

```text
* Example session
  Session: 00000000-0000-4000-8000-000000000001
  Source: cli-sessions
  Workspace: ~/project
  Updated: 2026-01-01 12:00:00 UTC
  ~/logs/events.jsonl:12:5  example_pattern  masked-value  [inactive]

1 finding in 1 session
```

Paths use `~` for the home directory, and carriage returns, newlines, and tabs
inside names or values are escaped. Long paths or values may still wrap.
The final count distinguishes sessions from sessionless files. JSON, `--jq`, and
`--template` retain their existing fields and order. Empty results print no text.

For valid JSON and JSON Lines, values of `encryptedContent`, `encrypted_content`,
and `encrypted` fields (including VS Code's `thinking.encrypted`) are excluded to
avoid accidental matches in encrypted data. Other fields, including adjacent
plaintext `text`, are still scanned. Malformed JSON is scanned as raw text
without field exclusions.

The optional `--verify` flag (default: `false`) enables
[token validity checks](#token-validity-checks), sending supported tokens to their
providers' official APIs. Findings remain masked unless `--show-secret` is set,
and any remaining finding exits with status 1. Add `--exclude STATUS`
(default: empty, requires `--verify`) to omit selected statuses from output and
the exit-status decision. Accepts `active`, `inactive`, `unknown`, and
`unsupported`, as comma-separated values or repeated flags; unselected statuses
are retained.

Scan GitHub Copilot session logs on this machine for secrets using built-in and user-defined patterns. By default the Copilot CLI session state (`cli-sessions`) and logs (`cli-logs`), and the VS Code chat sessions (`vscode-chat`) and Copilot Chat debug logs and transcripts (`vscode-debug`) are scanned; select a subset with `--source`. The Copilot CLI directory follows `COPILOT_HOME` (default `~/.copilot`) and VS Code is looked up under the user configuration directory (`Code/User`). Use `--path` to scan other directories or files instead (cannot be combined with `--source`), for example the logs of VS Code Insiders. JSON and JSON Lines files are decoded before scanning, so escaped values such as multi-line private keys are detected; the reported line is the line of the JSON(L) file. Use `--since` to skip files not modified recently and `--session` to keep only sessions whose ID starts with the given prefix. With `--show-secret` the full secret is printed; when this command is run by an agent, that output is recorded in the new session log. Exits with status 1 if any secret is found.

```sh
# Scan all default Copilot log locations
gh secure-kit secret-scanning local copilot

# Scan only the Copilot CLI session state modified in the last 7 days
gh secure-kit secret-scanning local copilot --source cli-sessions --since 7d

# Scan a specific session and output JSON
gh secure-kit secret-scanning local copilot --session 0a1b2c3d --format json

# Check supported tokens in a specific session without revealing them
gh secure-kit secret-scanning local copilot --session 0a1b2c3d --verify --format json

# Omit inactive findings from a Copilot log scan
gh secure-kit secret-scanning local copilot --verify --exclude inactive

# Omit multiple statuses using repeated flags
gh secure-kit secret-scanning local copilot --verify --exclude inactive --exclude unknown

# Verify GitHub tokens on their issuing GHES instance
gh secure-kit secret-scanning local copilot --verify --verify-host github.example.com

# Scan the logs of VS Code Insiders
gh secure-kit secret-scanning local copilot --path "$HOME/Library/Application Support/Code - Insiders/User/workspaceStorage"
```

### List local secret scanning patterns (gh secure-kit secret-scanning local patterns)

```sh
gh secure-kit secret-scanning local patterns [flags]
```

List the built-in and user-defined secret scanning patterns used by `secret-scanning local check`, including whether each is enabled.

```sh
# List all local secret scanning patterns
gh secure-kit secret-scanning local patterns

# Filter patterns using the organization's secret scanning pattern configuration
gh secure-kit secret-scanning local patterns --owner my-org --pattern-config
```

### Remove duplicate local secret scanning git hooks (gh secure-kit secret-scanning local hook dedupe)

```sh
gh secure-kit secret-scanning local hook dedupe [pre-commit|pre-push]... [flags]
```

Remove duplicate installations so that each git hook event runs the scan only
once. Every supported hook is checked when no hook name is given. A managed
repository-local Git config registration identical to the global one is
removed. A managed hook file or `hook install --merge` block is removed only when
its scan commands match an active managed config registration for that event
and its directory resolves to the common Git directory's `hooks` subdirectory;
other hook content is kept. Unmanaged hook files and
registrations are never changed, and a local registration that differs from
the global one (for example, with other `--hook-*` options) is kept because it
overrides the global one. Hook files are kept when Git cannot run config-based
hooks or the registration is disabled with `hook.<name>.enabled=false`.

```sh
# Remove duplicate hooks in the current repository
gh secure-kit secret-scanning local hook dedupe

# Remove a duplicate pre-push hook in another repository
gh secure-kit secret-scanning local hook dedupe --path ./repo pre-push
```

### Install git hooks that run local secret scanning (gh secure-kit secret-scanning local hook install)

```sh
gh secure-kit secret-scanning local hook install [pre-commit|pre-push]... [flags]
```

Install git hooks that run `secret-scanning local check` before a commit or a push. Only the pre-push hook is installed when no hook name is given, which is enough to stop a secret from reaching the remote. The pre-commit hook scans staged changes and the pre-push hook scans the exact commits being pushed (read from the refs git supplies on stdin, so pushes of a branch other than the checked-out one are also covered), aborting the operation when a secret is found. For a new branch the hook excludes commits already on the destination remote using its local remote-tracking refs, so keep them current with `git fetch`; pushing to a remote that has never been fetched (or by URL) falls back to scanning the branch's full history, which may require raising `--max-commits`. By default, hooks are registered in the target repository's local Git config when Git 2.54 or later is available, and hook files are installed otherwise (see below). An existing hook file that was not generated by this tool is kept unless `--merge` (insert the scan into it), `--force` (overwrite) or `--backup` (move aside to `<hook>.gh-secure-kit.bak`) is given. Use `--hook-log-level {debug|info|warn|error}` to set the log level the installed hook runs the scan with; without it no `--log-level` flag is written into the hook. The `core.hooksPath` configuration is honored when resolving the hooks directory.

```sh
# Install the pre-push hook
gh secure-kit secret-scanning local hook install

# Install both the pre-commit and pre-push hooks
gh secure-kit secret-scanning local hook install pre-commit pre-push

# Register the pre-push hook in the global Git config for every repository
gh secure-kit secret-scanning local hook install --global

# Always install a hook file instead of a Git config registration
gh secure-kit secret-scanning local hook install --config=false

# Move an existing hook aside before installing
gh secure-kit secret-scanning local hook install --backup

# Add the scan to an existing hook (e.g. the one created by git lfs install)
gh secure-kit secret-scanning local hook install --merge

# Install a pre-push hook that scans with debug logging
gh secure-kit secret-scanning local hook install --hook-log-level debug

# Enable token verification in the installed pre-push hook
gh secure-kit secret-scanning local hook install --hook-verify

# Allow commits or pushes when all detected findings are inactive
gh secure-kit secret-scanning local hook install --hook-verify --hook-exclude inactive

# Exclude multiple statuses in installed hooks
gh secure-kit secret-scanning local hook install --hook-verify --hook-exclude inactive,unknown

# Verify GitHub tokens against a GHES instance in the installed hook
gh secure-kit secret-scanning local hook install --hook-verify --hook-verify-host github.example.com
```

With Git 2.54 or later, `--config` is the default: install registers
`hook.<name>.event` and `hook.<name>.command` in the target repository's local
Git config without editing hook files. When Git does not support config-based
hooks, or when `--merge`, `--force`, or `--backup` is given, install falls back
to hook files, which honor `core.hooksPath`. Pass `--config` to require
config-based hooks (older Git versions are rejected without writing config), or
`--config=false` to always install hook files. `--config` cannot be combined
with `--merge`, `--force`, or `--backup`. Both modes run the same scans and
default to `pre-push`. Reinstalling updates the registration.

`--global` (default: `false`) registers the hooks in the user's global Git
config (`git config --global`) so every repository runs the scan. It always
uses config-based hooks, requires Git 2.54 or later, can be run from any
directory, and cannot be combined with `--config=false`, `--merge`, `--force`,
or `--backup`. A repository-local registration overrides the global one for
that repository.

Git runs both a hook file and a config registration for the same event, so the
scan may run twice when both are installed; install warns about this. Run
`hook dedupe` to remove the duplicate.

```sh
# Install, inspect, and remove config-based hooks in the target repository
gh secure-kit secret-scanning local hook install --config --path ./repo pre-commit pre-push
gh secure-kit secret-scanning local hook status --path ./repo
gh secure-kit secret-scanning local hook uninstall --config --path ./repo
```

`--hook-verify` is optional and defaults to `false`. It embeds `--verify` in
every scan command in the generated hooks, enabling
[token validity checks](#token-validity-checks). This sends supported tokens to
official APIs and adds network latency to commits or pushes. Existing hooks are
unchanged until reinstalled. By default, any detected secret still aborts the
operation, regardless of its validity. The optional `--hook-exclude STATUS`
flag (default: empty, excluding nothing) requires `--hook-verify` and embeds
`--exclude STATUS` in every scan command. Accepts `active`, `inactive`, `unknown`,
and `unsupported`, as comma-separated values or repeated flags. Selected statuses
do not block the operation; unselected statuses still block it. Reinstall hooks
created with the former inactive-only exclusion flag before using this version.

The optional, repeatable `--hook-verify-host HOST` (default: no selected hosts,
which uses `github.com`) requires `--hook-verify` and embeds each selected
`--verify-host HOST` in every scan command. Only selected GitHub hosts are checked,
with the same host validation and combined validity rules described above.
Existing hooks containing a single `--verify-host` now check only that host after
upgrading the executable. Reinstall with both `--hook-verify-host github.com` and
`--hook-verify-host HOST` if both hosts should be checked.

`--merge` (default: `false`, mutually exclusive with `--force` and `--backup`)
keeps an existing hook that was not generated by this tool, such as the
pre-push hook created by `git lfs install`, and inserts the scan as a block
delimited by `# >>> gh-secure-kit:secret-scanning-local >>>` and
`# <<< gh-secure-kit:secret-scanning-local <<<` right after its shebang line.
Only hooks whose shebang runs a POSIX shell (`sh`, `bash`, `dash`, `zsh`, `ksh`
or `ash`, directly or via `env`) can be merged. The pre-push block buffers the
refs git supplies on stdin and replays them to the rest of the hook, which runs
only when no secret is found. Re-running `hook install` updates only the merged
block, and `hook uninstall` removes only the block, restoring the original hook.
Because the merged hook no longer matches the original template, tools such as
`git lfs install` report that the hook already exists afterwards.

### Show the local secret scanning git hook status (gh secure-kit secret-scanning local hook status)

```sh
gh secure-kit secret-scanning local hook status [flags]
```

Show the file, repository-local config, and global config state for each
supported hook. JSON reports these as `state`, `config_state`, and
`global_config_state` respectively. `installed` indicates a managed hook,
`merged` indicates a scan block in an existing hook file, `unmanaged` indicates
an unrelated file or a conflicting registration, and `not_installed` indicates
absence. Config status does not list other tools' registrations.

```sh
gh secure-kit secret-scanning local hook status

# Output as JSON
gh secure-kit secret-scanning local hook status --format json
```

### Remove git hooks that run local secret scanning (gh secure-kit secret-scanning local hook uninstall)

```sh
gh secure-kit secret-scanning local hook uninstall [pre-commit|pre-push]... [flags]
```

By default, remove both hook files and managed repository-local Git config
registrations installed by `secret-scanning local hook install`. If no hook
name is given, remove every managed hook in the selected mode. For `--merge`
installs, remove only the scan block. Unmanaged files are kept unless `--force`
is given. With `--config`, remove only managed registrations in the target
repository's local Git config; with `--config=false`, remove only hook files.
With `--global`, remove only managed registrations in the user's global Git
config. Other tools' registrations are never removed. `--force` cannot be
combined with `--config` or `--global`, and `--global` cannot be combined with
`--config=false`.

```sh
# Remove both the pre-commit and pre-push hooks
gh secure-kit secret-scanning local hook uninstall

# Remove only the pre-commit hook
gh secure-kit secret-scanning local hook uninstall pre-commit

# Remove the hooks registered in the global Git config
gh secure-kit secret-scanning local hook uninstall --global
```

### Shared secret detection

`secret-scanning verify`, `local check`, `local copilot`, and `dangling-commits`
share these optional flags:

- `--decode-depth` (default: `4`) limits nested JSON, escape, and base64
  decoding. `0` disables nested decoding but still parses outer JSON or YAML.
- `--generic-entropy` sets the minimum Shannon entropy for `generic_api_key`.
  By default it is `3.5`, or `3.0` for hex. An explicit value applies to both.
- `--no-generic` (default: `false`) disables `generic_api_key`.

`generic_api_key` normally requires at least 16 characters and applies the
configured entropy threshold. Recognized credential keys such as `password`,
`passphrase`, `webhook.secret`, `client_secret`, `api_key`, and `access_token`
also accept short or low-entropy literals. Matching is case-insensitive and
recognizes separator variants and dot-qualified keys. Blank values, dynamic
expressions, explicit placeholders, and allowlisted values are still skipped.
The 1,024-byte matching limit still applies. Kubernetes Secret `data` is
decoded before matching; `stringData` stays plain.

Credential parameters such as `token` and `access_token` in HTTP(S) URLs
are also detected as `generic_api_key`. Fingerprints use the original query
value only, without decoding percent escapes. The scanner does not send
these values to a provider for verification.

`curl_basic_auth` detects literal credentials passed to `curl -u`, `curl --user`,
or `curl --user=`, including quoted arguments and commands in Markdown code
blocks. Even one-character passwords qualify; dynamic values and placeholders
are skipped. Fingerprints use only the password after the first colon,
including any subsequent colons. The scanner does not run curl or send these
passwords to a provider.

JSON and JSON Lines are recognized by `.json`, `.jsonl`, `.ndjson`, `.tfstate`,
`.tfstate.backup`, `.ipynb`, and `.har`, or by valid object/array content
regardless of extension. A UTF-8 BOM is supported. Malformed documents or
records fall back to raw text. Decoded JSON excludes fields named
`encryptedContent`, `encrypted_content`, or `encrypted` and their descendants.
Nested JSON, additional escapes, and qualifying base64 values use a shared
fragment budget of four times the file size. JSON findings report the outer
source line and `decode_path`, such as `json>base64>json`.

YAML (`.yaml`, `.yml`) and Unity assets (`.asset`, `.prefab`, `.unity`) use
YAML scalar rules, including quoted multiline strings and PEM blocks.
Kubernetes Secret `data` is decoded as Base64; `stringData` is plain text.
Line selections scan complete YAML scalars that overlap the selection, but not
unrelated scalars. In literal (`|`) and folded (`>`) blocks, findings report
the source line of the match and only matches in the selected lines are
returned. Other multiline scalars can report the scalar's start instead.
`verify` keeps the original range in `requested_lines`.
YAML strings are not decoded as Base64 based on appearance. Only Kubernetes
Secret `data` entries are explicitly Base64-decoded (`yaml>base64`);
`stringData`, Unity license values, and other YAML values are scanned as written.
Invalid or non-text `data` entries are skipped without stopping the scan.
Malformed YAML falls back to raw scanning and reports that fallback.
Raw matches receive a fingerprint only when their value boundaries are known.

- `generic_api_key` detects high-entropy assignments to credential-like
  identifiers in YAML/Unity, JSON, C# and XML. It ignores common placeholders,
  hash-related fields, and sequences, and yields to overlapping dedicated
  patterns. Named `ac:parameter` values in Confluence storage XML, property
  list `<string>` values following a credential-like `<key>`, and
  identifiers ending in `key` are also candidates. In URL query
  strings, values of credential keys such as `token` are checked as literals,
  and values of keys ending in a sensitive word, such as `repo_token`, must
  pass the same length and entropy checks; keys that only contain one, such as
  `token_hint`, are ignored. Command-line credential flags such as
  `--token=VALUE` and `--token VALUE` are checked as literals, including when
  embedded in YAML workflow `run` values. Placeholders such as `xxx`, `value`, and `placeholder`, shell
  variables, and template expressions are ignored. Spaced equality comparisons
  such as `token == ""` are not treated as assignments. In valid Go source,
  identifiers and other nonliteral expressions, `range` syntax, and format
  directives in recognized formatting calls are not treated as credentials.
  Comments and string literals remain scanned; malformed or incomplete Go is
  scanned without Go syntax filtering. Values can be
  16–1024 bytes; candidates above a separate 4096-byte safety limit are
  reported in `verify` diagnostics, not truncated to produce a fingerprint.
  As an exception, the `psp2PackagePassword` value directly under
  `PlayerSettings` in a file whose path ends with
  `ProjectSettings/ProjectSettings.asset` is not a `generic_api_key`
  candidate. The exception requires successfully parsed YAML and the exact
  key; similar keys, other files, aliases, and the same value under other keys
  are still checked, and dedicated patterns still apply to that value.
- `gcp_service_account_key` detects a complete PEM key when its JSON object
  also contains `type: service_account` and `client_email`. It replaces the
  overlapping PEM finding. JSON `metadata` includes the email and a masked
  `private_key_id` if present.
- `pkcs12_file` recognizes DER PKCS#12 containers up to 8 MiB by content
  regardless of extension. `jks_file` uses the JKS magic number in files up to
  1 MiB with a `.p12`, `.pfx`, `.jks`, `.keystore`, `.der` or `.key` extension.
  These checks do not establish that a private key is present or that the file
  is password-protected or intact. Other binary formats are not detected.
  Binary findings have no matched value or line. Local output shows `-` for
  the line in text and `start_line: 0` in JSON.

Use `secret-scanning local patterns` to list these rules. They do not perform
provider checks.

### Local secret scanning configuration file

`secret-scanning local check`, `secret-scanning local copilot`,
`secret-scanning local patterns`, `secret-scanning actions`,
`secret-scanning dangling-commits`, and `secret-scanning verify` read an optional
YAML configuration file. It is auto-discovered as
`.gh-secure-kit-secret-scanning.yml` in the scanned directory (the current
directory for `copilot`, `actions`, `dangling-commits`, and `verify`), or
specified explicitly with `--config`.

```yaml
patterns:
  - id: my_internal_token
    token_type: my_internal_token
    display_name: My Internal Token
    regex: 'mytoken_[0-9a-f]{32}'
    keywords:
      - mytoken_

allowlist:
  regexes:
    - '^ghp_0{36}$'
  path_regexes:
    - path: 'internal/localscan/*_test.go'
      regex: '^synthetic-fixture$'
  commits:
    - 461e82a58c0cd9484db7014ba8937022563745d9
  stopwords:
    - EXAMPLE
    - dummy
```

`patterns` entries are merged with the built-in patterns; an entry whose `id` matches a built-in pattern replaces that built-in definition. `id` and `regex` are required, `token_type`, `display_name` and `keywords` are optional. `keywords` acts as a case-insensitive pre-filter: the regex is only evaluated when the content contains at least one keyword.

`secret_group` selects the captured value and its starting column (default:
`0`, the full match); a capture named `secret` takes precedence. Optional
`entropy` and `min_length` set minimum Shannon entropy and byte length for
that value. They default to `0` (disabled). Optional `stopwords` exclude
values containing any listed literal, case-insensitively.

`allowlist` entries suppress findings, and a finding is suppressed if any single entry matches:

- `commits`: full commit SHA, exact match
- `path_regexes`: file path glob or substring and Go (RE2) value regex; both must match the finding
- `paths`: glob pattern (`filepath.Match`) or substring match against the file path
- `regexes`: Go (RE2) regular expressions evaluated against the matched secret text
- `stopwords`: literal substrings checked against the whole line containing the match

Independently of the configuration, a few well-known dummy credentials are always suppressed by exact value: the AWS documentation sample access keys (for example `AKIAIOSFODNN7EXAMPLE`) and the placeholder GitHub token `ghp_invalidinvalidinvalidinvalidinvalid00` used by coding agents. Similar-looking values are still reported.

### Get secret scanning scan history for a repository (gh secure-kit secret-scanning scan-history)

```sh
gh secure-kit secret-scanning scan-history [flags]
```

Get the latest default incremental and backfill secret scanning scan history for a repository.

```sh
gh secure-kit secret-scanning scan-history --repo owner/repo

# Output as JSON
gh secure-kit secret-scanning scan-history --repo owner/repo --format json
```

### Scan GitHub blob and Secret Scanning alert URLs

```sh
gh secure-kit secret-scanning verify (--url <url>... | --input <path>) [flags]
```

Scan GitHub blob URLs with built-in and configured patterns. For alert URLs, report
GitHub-provided validity and locally scan commit locations. Provide one or more
`--url` values or one `.json` array / `.jsonl` input file; exactly one input
source is required. JSON records use the field named by `--url-column` (default:
`url`). Results default to a table; `json` and `jsonl` are also supported.

Commit page URLs (`/commit/<sha>`) are not accepted and are reported as
`invalid_input`; specify each file as a blob URL such as
`https://github.com/OWNER/REPO/blob/<commit-sha>/<path>` instead.

Blob refs must resolve uniquely; ambiguous refs, including branch/tag
conflicts, are rejected. A blob URL line anchor or alert location selects an
inclusive range; `--context` (default: `0`) adds surrounding lines.
`--whole-file` (default: `false`) scans the complete file. Alert locations
without usable commit, path, and line information, and non-commit location
types, are reported as `not_scanned`. A local match does not confirm the exact
secret reported by GitHub. Text files up to 8 MiB are supported. Larger files,
directories, Git LFS pointers, and unrecognized binary files are not scanned.
When GitHub omits inline content for a large file, the same API endpoint is
requested with its raw media type, and the result is checked against the
reported size and Git blob ID before scanning. Alert locations are retrieved
in pages of up to 100, with a 100-page limit; reaching it is reported as an
incomplete processing error while already retrieved locations are retained.

Recognized PKCS#12 and JKS containers report `content_format: pkcs12` or `jks`
and `resource_status: content_classified`. Enabled file patterns produce a
`matched` result without matched lines, even when a line range is requested.
With fingerprinting enabled, the digest uses the Git blob SHA as its input
(`fingerprint_basis: file`). `--verify` reports `unsupported` for containers
and does not send them to a provider.

Each match produces a result row; a successful scan with no matches produces a
`no_match` row. Original JSON input fields are retained under `input` after
recursive sanitization. `--exclude-repo` retains excluded input as `not_scanned`.
Alert result rows include a one-based `location_index`. All enabled built-in
and configured patterns are scanned by default. Repeat `--pattern` to select
specific IDs. `--status` (default: all)
filters displayed verification statuses and does not change the exit code.
Valid values are `active`, `inactive`, `unknown`, `unsupported`,
`not_requested`, and `not_applicable`. The API-provided `alert_validity` is
separate.

`--all-patterns` explicitly selects the default set and cannot be combined
with `--pattern`. Results include `pattern_mode` (`all` or `selected`) and
scanned results list their `pattern_ids`. `no_match`
means only that the selected patterns did not match the scanned range; it does
not establish that the content is safe or contains no secrets.

See [shared secret detection](#shared-secret-detection) for supported formats.
The entire JSON document is parsed, but only values on selected lines are
scanned. `structured_status` reports `decoded` or `malformed_raw_fallback`;
raw fallback is also limited to the selected lines.

The `google_oauth_client_secret` pattern detects
Google OAuth client secret candidates beginning with `GOCSPX-` followed by at
least 28 URL-safe characters. This heuristic may include an adjacent suffix
in the match and fingerprint. It does not establish validity; `--verify`
reports `unsupported` and makes no provider request for this pattern.

`--check-repository` (default: `false`) checks each host, repository and
account once per run. `repository_status` distinguishes `exists`, `archived`,
`not_found_or_no_access`, `authentication_error`, `rate_limited`, `api_error`,
and `not_checked`; `repository_http_status` records the repository request's
HTTP status when available. Repository checks and content retrieval are
independent. An unsuccessful requested repository check is a processing
error. A 404 does not establish deletion, and this command does not check audit
logs for deletion. `resource_status` and `resource_stage` describe content or
alert retrieval separately from the existing `detection_status` and
`http_status`. Ambiguous or unresolved refs are not attributed to a single
stage when multiple interpretations were attempted. The command uses the GitHub
API only; it does not try raw URLs or Git fetch.

The URL host must be GitHub.com or a host in `gh`'s configured authentication
inventory. Authentication is obtained for that host only; credentials from
another host are never used as a fallback. With `--verify` (default: `false`),
detected supported credentials authenticate requests to their provider's
official HTTPS API. GitHub tokens use each URL's host by default. Optional,
repeatable `--verify-host HOST` selects one or more configured GitHub hosts
instead; only those hosts are checked. User tokens use read-only `GET /user`
(GHES: `/api/v3/user`), returning the account's login, ID, and type from the same
response without additional requests. Installation tokens use
`GET /installation/repositories` and do not return a user.
The optional JSON/JSONL `verification` array records each endpoint's `validity`
and, when available, `github_user` (`login`, `id`, optional `type`).
Table output adds an `AUTHENTICATION` column when endpoint results are available.
These identifiers identify the account, not the token's name or permissions.
Detected credentials are used in authentication headers, not uploaded as scan
contents. Use it to triage leaked credentials: it confirms whether a detected credential
is still live and, for GitHub tokens, which account owns it, so the credential can
be revoked. This is the same kind of check GitHub secret scanning validity checks
perform; each credential is sent only to the provider that issued it, using
read-only requests.
The command prints actual verification
destinations to stderr before checking tokens. JWT expiry checks are offline.
Verification network failures are `unknown`, not `inactive`; unsupported
patterns are `unsupported`. Non-401 HTTP responses cannot produce `inactive`.
Matched values are never output. Recognized secrets in the input URL and
preserved JSON fields are fully redacted. `--fingerprint` selects `none`
(default), `sha256`, or `hmac-sha256`. SHA-256 fingerprints may allow guessing
low-entropy values. Table output shows the first 12 hexadecimal
characters of SHA-256 or HMAC fingerprints. Matched JSON/JSONL results include
`fingerprint_algorithm` (`sha256`, `hmac-sha256-v1`, or `none`); HMAC results
also include `fingerprint_key_id`. `none` omits the digest and table
fingerprint column; HMAC table output shows its key ID once. Unrecognized
secret formats cannot be guaranteed redacted.

Value fingerprints include `fingerprint_basis: value` and the
`normalize_version`. The default `--fingerprint-normalize v1` normalizes
escaping, newlines, and surrounding quotes/whitespace. For a complete PEM key
it fingerprints the key type and base64 body without wrapping. Older
fingerprints can differ; use `--fingerprint-normalize none` for the previous
calculation. If a complete PEM block is unavailable, the finding has no
fingerprint.

For `hmac-sha256`, supply a key using `--fingerprint-key-env NAME` or
`--fingerprint-key-file PATH`; these are mutually exclusive. The key must be
at least 32 bytes, and a key file must be at most 4 KiB. One trailing LF or
CRLF is removed; further trailing bytes remain part of the key. Keys are raw
bytes and are not base64- or hex-decoded. There is no command-line option for
the key value itself. On Unix-like systems, group/other permissions on the key
file produce a warning. Output cannot replace the key file.

Generate and store a key with restricted permissions:

```sh
umask 077
mkdir -p ~/.config/gh-secure-kit
openssl rand -base64 32 > ~/.config/gh-secure-kit/fingerprint.key
```

```sh
gh secure-kit secret-scanning verify \
  --input findings.jsonl \
  --fingerprint hmac-sha256 \
  --fingerprint-key-file ~/.config/gh-secure-kit/fingerprint.key \
  --format jsonl --output results.jsonl
```

For CI, populate `GSK_FP_KEY` from the CI secret store and pass its name:

```sh
gh secure-kit secret-scanning verify \
  --url 'https://github.com/example/repo/blob/main/config.txt' \
  --fingerprint hmac-sha256 --fingerprint-key-env GSK_FP_KEY
```

The key stays in process memory and is not included in output or passed to
child `gh` processes when sourced from an environment variable. HMAC
fingerprints remain comparable only while using the same key; rotation changes
all fingerprints and the key ID. HMAC protects against offline guessing only
while its key remains secret. The `none` method omits fingerprints and is
recommended for shared output.

`--output` (default: stdout) writes results to a file. New files use mode
`0600`; an existing file requires `--overwrite` (default: `false`). Output
symlinks, non-regular files, and paths referring to the input file are
rejected. File output is staged in the destination directory and published
atomically.

Exit codes are `0` for no active result and no processing errors, `1` when an
alert or verified token is active, `2` for CLI or file-level input-format
errors, and `3` for row-level processing or output-write errors. Code `3` takes
precedence over `1`. A processing error still affects the exit code even if
`--status` filters its result from display.

```sh
# Scan a GitHub file URL
gh secure-kit secret-scanning verify \
  --url 'https://github.com/example/repo/blob/main/config.txt'

# Scan a line range and return JSON
gh secure-kit secret-scanning verify \
  --url 'https://github.com/example/repo/blob/main/config.txt#L10-L20' \
  --context 2 --format json

# Read alert validity and scan its reported commit locations
gh secure-kit secret-scanning verify \
  --url 'https://github.com/example/repo/security/secret-scanning/7' \
  --format json

# Verify detected tokens and save results securely
gh secure-kit secret-scanning verify \
  --url 'https://github.com/example/repo/blob/main/config.txt' \
  --verify --output results.json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--account` | | `""` | Host-specific `gh` account; default active |
| `--all-patterns` | | `false` | Same as default; exclusive with `--pattern` |
| `--check-repository` | | `false` | Check repository status once per run |
| `--config` | | Auto-discover | Local scanner config path |
| `--context` | | `0` | Context lines around the selected range |
| `--decode-depth` | | `4` | Nested decode limit; `0` disables |
| `--exclude-repo` | | `""` | Skip matching `owner/repo` values |
| `--fingerprint` | | `"none"` | Method: `sha256`, `hmac-sha256`, or `none` |
| `--fingerprint-key-env` | | `""` | HMAC key environment variable name |
| `--fingerprint-key-file` | | `""` | HMAC key file path; max 4 KiB |
| `--fingerprint-normalize` | | `"v1"` | Normalize values; `none` uses legacy |
| `--format` | | `"table"` | Output: `table`, `json`, or `jsonl` |
| `--generic-entropy` | | `3.5` (`3.0` for hex) | Minimum generic key entropy |
| `--input` | | `""` | JSON array or JSONL; exclusive with `--url` |
| `--max-concurrency` | | `4` | Limit concurrent records and checks |
| `--no-generic` | | `false` | Disable `generic_api_key` |
| `--output` | | `""` | Output file; default stdout |
| `--overwrite` | | `false` | Replace existing file; requires `--output` |
| `--pattern` | | All enabled | Built-in or configured ID; repeatable |
| `--status` | | `""` (all) | Filter displayed statuses |
| `--url` | | none | Repeatable GitHub blob or alert URL |
| `--url-column` | | `"url"` | JSON field containing the URL |
| `--verify` | | `false` | Check the validity of detected values |
| `--verify-host` | | `[]` (input URL host) | Optional configured GitHub hostname, optionally with a port; repeatable, checks only selected hosts; requires `--verify` |
| `--whole-file` | | `false` | Scan the full file, ignoring selected lines |

## Repository Security Feature Toggles

### Disable automated security fixes for a repository (gh secure-kit repo automated-security-fixes disable)

```sh
gh secure-kit repo automated-security-fixes disable [--owner <org>] [--repo <owner/repo>]
```

Disable automated security fixes for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Disable private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting disable)

```sh
gh secure-kit repo private-vulnerability-reporting disable [--owner <org>] [--repo <owner/repo>]
```

Disable private vulnerability reporting for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Disable vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts disable)

```sh
gh secure-kit repo vulnerability-alerts disable [--owner <org>] [--repo <owner/repo>]
```

Disable vulnerability alerts for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable automated security fixes for a repository (gh secure-kit repo automated-security-fixes enable)

```sh
gh secure-kit repo automated-security-fixes enable [--owner <org>] [--repo <owner/repo>]
```

Enable automated security fixes for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting enable)

```sh
gh secure-kit repo private-vulnerability-reporting enable [--owner <org>] [--repo <owner/repo>]
```

Enable private vulnerability reporting for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts enable)

```sh
gh secure-kit repo vulnerability-alerts enable [--owner <org>] [--repo <owner/repo>]
```

Enable vulnerability alerts for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Get the status of automated security fixes for a repository (gh secure-kit repo automated-security-fixes status)

```sh
gh secure-kit repo automated-security-fixes status [--owner <org>] [--repo <owner/repo>]
```

Get the status of automated security fixes for a repository, including whether it is enabled and paused.

```sh
gh secure-kit repo automated-security-fixes status --repo owner/repo

# Output as JSON
gh secure-kit repo automated-security-fixes status --repo owner/repo --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the status of private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting status)

```sh
gh secure-kit repo private-vulnerability-reporting status [--owner <org>] [--repo <owner/repo>]
```

Get the status of private vulnerability reporting for a repository.

```sh
gh secure-kit repo private-vulnerability-reporting status --repo owner/repo

# Output as JSON
gh secure-kit repo private-vulnerability-reporting status --repo owner/repo --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the status of vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts status)

```sh
gh secure-kit repo vulnerability-alerts status [--owner <org>] [--repo <owner/repo>]
```

Get the status of vulnerability alerts for a repository.

```sh
gh secure-kit repo vulnerability-alerts status --repo owner/repo

# Output as JSON
gh secure-kit repo vulnerability-alerts status --repo owner/repo --format json
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Advanced Security

### Disable GitHub Advanced Security for an organization (gh secure-kit advanced-security disable)

```sh
gh secure-kit advanced-security disable --owner <org>
```

Disable GitHub Advanced Security for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable GitHub Advanced Security for an organization (gh secure-kit advanced-security enable)

```sh
gh secure-kit advanced-security enable --owner <org>
```

Enable GitHub Advanced Security for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Audit Log

### Detect credential-related operations in the organization audit log (gh secure-kit audit-log credentials)

```sh
gh secure-kit audit-log credentials [--owner <org>] [--category <category>,...] [--since <time>] [--until <time>]
```

Detect operations on credentials in the organization audit log: SSH keys and deploy keys, personal access tokens, SSO credential authorizations, OAuth apps, GitHub Apps, and repository/environment secrets. Results are listed newest first with a `CATEGORY` column.

Categories (default: all):

| Category | Detected events |
| -------- | --------------- |
| `ssh` | `public_key.*`, `ssh_certificate_authority.*`, `ssh_certificate_requirement.*` |
| `pat` | `personal_access_token.*`, `auto_approve_personal_access_token_requests.*` |
| `sso-credential` | `org_credential_authorization.*` |
| `oauth-app` | `oauth_application.*`, `org.oauth_app_access_*`, `org.{enable,disable}_oauth_app_restrictions` |
| `github-app` | `integration.*`, `integration_installation.*`, `integration_installation_request.*`, `org.integration_manager_*` |
| `secret` | `repo.{create,update,remove}_actions_secret`, `repo.{create,update,remove}_integration_secret` (Codespaces and Dependabot), `environment.{create,update,remove}_actions_secret` |

`--since` and `--until` accept RFC3339 timestamps, dates (`2006-01-02`), or relative periods such as `7d`, `2w`, `24h`. By default the whole audit log retention period is searched.

```sh
gh secure-kit audit-log credentials --owner my-org --since 30d

# SSH key and PAT operations as JSON
gh secure-kit audit-log credentials --owner my-org --category ssh,pat --format json

# Actors of PAT operations in the last week
gh secure-kit audit-log credentials --owner my-org --category pat --since 7d --format json --jq '.[].entry.actor'

# Repository and environment secret changes
gh secure-kit audit-log credentials --owner my-org --category secret --since 7d
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--category` | `-c` | all | Categories to detect: {ssh\|pat\|sso-credential\|oauth-app\|github-app\|secret} |
| `--format` | | | Output format: {json} |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--since` | | | Only include entries at or after this time (RFC3339, YYYY-MM-DD, or period like 7d) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--until` | | | Only include entries at or before this time (RFC3339, YYYY-MM-DD, or period like 7d) |

## Recommended

Checks and applies a catalog of GitHub security best-practice recommendations, inspired by [microsoft/ghqr](https://github.com/microsoft/ghqr). Each rule has detailed documentation (similar to ShellCheck's wiki) embedded in the extension and viewable with `recommended explain <ID>`; see [docs/rules](../../docs/rules/README.md) for the full catalog.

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
[docs/rules/README.md](../../docs/rules/README.md).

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
| `--format` | | | Output format: {json} |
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
| `--format` | | | Output format: {json} |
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
| `--format` | | | Output format: {json} |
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
