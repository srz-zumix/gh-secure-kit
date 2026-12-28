# gh-secure-kit

A tool to manage GitHub security-related dependencies and workflows.

## Installation

To install the tool, you can use the following command:

```sh
gh extension install srz-zumix/gh-secure-kit
```

## Shell Completion

**Workaround Available!** While gh CLI doesn't natively support extension completion, we provide a patch script that enables it.

**Prerequisites:** Before setting up gh-secure-kit completion, ensure gh CLI completion is configured for your shell. See [gh completion documentation](https://cli.github.com/manual/gh_completion) for setup instructions.

For detailed installation instructions and setup for each shell, see the [Shell Completion Guide](https://github.com/srz-zumix/go-gh-extension/blob/main/docs/shell-completion.md).

## Agent Skills

gh-secure-kit bundles agent skills for AI. Use the `skills` subcommand to install and manage them.

```sh
gh secure-kit skills [subcommand] [args...]
```

For details, see [Songmu/skillsmith](https://github.com/Songmu/skillsmith).

## Commands

## Actions

### Lint workflow and action YAML files

```sh
gh secure-kit actions lint [<workflow-id> | <workflow-name> | <filename>] [flags] [-- <tool-args>...]
```

Run an external lint tool against workflow YAML and action.yml files.
Files are fetched via the GitHub API and saved to a temporary directory,
then the specified lint tool is executed against them.
Optionally specify a workflow by its ID, name, or filename to lint only that workflow's dependencies.
Use --recursive to also lint files from referenced action repositories and reusable workflows.
Extra arguments after '--' are passed directly to the lint tool.

Supported tools: actionlint, zizmor

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--ref` | | `""` | Git reference (branch, tag, or commit SHA) to read workflow files from |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--tmpdir` | | `""` | Directory to store downloaded files (default: auto-created temp dir, removed after lint) |
| `--tool` | | `"zizmor"` | Lint tool to use (supported: actionlint, zizmor) |

### List action dependencies from workflow YAML files

```sh
gh secure-kit actions workflow [<workflow-id> | <workflow-name> | <filename>] [flags]
```

Parse workflow YAML (.github/workflows/*.yml) and action.yml files in the repository to list GitHub Actions dependencies.
Unlike the `list` command which uses the Dependency Graph API, this command directly parses YAML files.
Optionally specify a workflow by its ID, name, or filename to parse only that workflow.
Use `--min-node-version` to filter for workflows and actions that depend on Node actions older than the specified version (automatically enables `--recursive`).
Use `--filter-using` to filter by `runs.using` type; prefix match is supported (automatically enables `--recursive`).

With `--format markdown`, `--name-only` and `--name-with-ref` output bullet lists.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--field` | | | Comma-separated list of fields to display in table output. Available fields: Name, Version, Owner, Repo, Path, Raw, Using, Node_Version, Job |
| `--filter-using` | | | Filter to show only actions/workflows whose `runs.using` matches the specified type (e.g. `node16`, `composite`, `docker`); prefix match supported (e.g. `node` matches `node16`/`node20`); repeatable; automatically enables `--recursive` |
| `--format` | | | Format: json/dot/drawio/mermaid/markdown/md/tree |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--min-node-version` | | `0` | Filter to show only actions/workflows that use a Node action older than the specified version (e.g. `24` shows node20, node16); automatically enables `--recursive` |
| `--name-only` | | `false` | Output only action names |
| `--name-with-ref` | | `false` | Output action names with version ref (e.g. `actions/checkout@v4`) |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--ref` | | `""` | Git reference (branch, tag, or commit SHA) to read workflow files from |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Deps

### Create dependency snapshot

```sh
gh secure-kit deps snapshot --file <file> [flags]
```

Create a new dependency graph snapshot for a repository. The snapshot body must be provided as a JSON file via `--file`.
The JSON must conform to the [GitHub dependency submission API schema](https://docs.github.com/rest/dependency-graph/dependency-submission).
Markdown output wraps the response details in a fenced code block.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--file` | `-f` | | Path to a JSON file containing the snapshot body (required) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Diff dependency changes

```sh
gh secure-kit deps diff <basehead> [flags]
```

Show dependency changes between two commits, tags, or branches using the GitHub dependency-graph compare API.
The `basehead` argument must be in the format `<base>...<head>` (e.g. `main...feature/branch`).

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List dependency packages

```sh
gh secure-kit deps list [flags]
```

List dependency packages in the repository's SBOM.

With `--format markdown`, `--name-only` outputs a bullet list.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--exclude` | `-e` | | Exclude packages by ecosystem (can be specified multiple times) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--include` | `-i` | | Filter by ecosystem (can be specified multiple times) |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Graph actions dependency

```sh
gh secure-kit deps actions graph [flags]
```

Output dependency relationships of GitHub Actions as a Mermaid flowchart. Use --recursive to traverse referenced action repositories.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `"mermaid"` | Format: json/dot/drawio/mermaid/markdown/md |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--output` | `-o` | | Output file path (default: stdout) |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List actions dependency packages

```sh
gh secure-kit deps actions list [flags]
```

List dependency packages related to GitHub Actions in the repository's SBOM. Use --recursive to traverse referenced action repositories.

With `--format markdown`, `--name-only` outputs a bullet list.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--recursive` | `-r` | `false` | Recursively traverse referenced action repositories |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Request SBOM report generation

```sh
gh secure-kit deps sbom generate-report [flags]
```

Trigger a job to generate a software bill of materials (SBOM) report for a repository in SPDX JSON format. Use `deps sbom fetch-report` to retrieve the result once ready.
Markdown output wraps the response details in a fenced code block.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Fetch SBOM report

```sh
gh secure-kit deps sbom fetch-report <sbom-uuid> [flags]
```

Fetch a software bill of materials (SBOM) report previously requested via `deps sbom generate-report`. If the report is not ready yet, a pending message is shown; retry later.

A pending message remains plain text in Markdown mode.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List repository submodules

```sh
gh secure-kit deps submodule list [flags]
```

List submodules of the specified repository. Use --recursive to include nested submodules.

With `--format markdown`, `--name-only` outputs a bullet list.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only submodule names |
| `--recursive` | `-r` | `false` | Recursively list nested submodules |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List Unity package dependencies

```sh
gh secure-kit deps unity list [flags]
```

List dependency packages defined in a Unity project's Packages/manifest.json. The file path within the repository defaults to `Packages/manifest.json` and can be overridden with `--path`. Use `--ref` to target a specific branch, tag, or commit.

With `--format markdown`, `--name-only` outputs a bullet list.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--field` | | `"Name,Version,SHA,Path,URL"` | Comma-separated list of fields to display in table output. Available fields: Name, Version, SHA, Path, URL |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name-only` | | `false` | Output only package names |
| `--path` | | `"Packages/manifest.json"` | Path to manifest.json within the repository |
| `--ref` | | `""` | Branch, tag, or commit SHA to read from (default: repository default branch) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Disable dependency graph for an organization

```sh
gh secure-kit deps disable --owner <org>
```

Disable the dependency graph for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable dependency graph for an organization

```sh
gh secure-kit deps enable --owner <org>
```

Enable the dependency graph for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Dependabot

For `alerts get` and `alerts update`, `--format markdown` (or `--format md`)
wraps the alert details in a fenced code block. `--jq` and `--template` require
`--format json`.

### List Dependabot alerts

```sh
gh secure-kit dependabot alerts list [flags]
```

List Dependabot alerts for a repository or organization. Use `--repo` to list alerts for a specific repository, or `--owner` to list alerts across all repositories in an organization. `--repo` and `--owner` are mutually exclusive.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction {asc\|desc} |
| `--ecosystem` | | `""` | Filter by ecosystem {composer\|go\|maven\|npm\|nuget\|pip\|pub\|rubygems\|rust} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (lists alerts for all repositories in the org) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--scope` | | `""` | Filter by scope {development\|runtime} |
| `--severity` | | `""` | Filter by severity {low\|medium\|high\|critical} |
| `--sort` | | `""` | Sort by field {created\|updated\|epss_percentage} |
| `--state` | | `""` | Filter by state {auto_dismissed\|dismissed\|fixed\|open} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a Dependabot alert

```sh
gh secure-kit dependabot alerts get <alert-number> [flags]
```

Get a single Dependabot alert by its number for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a Dependabot alert

```sh
gh secure-kit dependabot alerts update <alert-number> --state <state> [flags]
```

Update a Dependabot alert for a repository. Use --state to change the alert state. A --dismissed-reason is required when setting state to dismissed.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--dismissed-comment` | | `""` | Optional comment associated with dismissing the alert |
| `--dismissed-reason` | | `""` | Reason for dismissing; required when state is dismissed {fix_started\|inaccurate\|no_bandwidth\|not_used\|tolerable_risk} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The state to set {dismissed\|open} (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List Dependabot accessible repositories

```sh
gh secure-kit dependabot repository-access list [flags]
```

Lists repositories that organization admins have allowed Dependabot to access when updating dependencies.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Set Dependabot default repository access level

```sh
gh secure-kit dependabot repository-access set-default-level --level <level> [flags]
```

Sets the default level of repository access Dependabot will have while performing an update. Available values are 'public' (only public repositories) and 'internal' (public and internal repositories).

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--level` | | | The default access level {public\|internal} (required) |
| `--owner` | `-o` | `""` | The organization name |

### Update Dependabot repository access list

```sh
gh secure-kit dependabot repository-access update [flags]
```

Updates repositories according to the list of repositories that organization admins have given Dependabot access to when they've updated dependencies. Use --add to add repository IDs and --remove to remove repository IDs.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--add` | | | Repository IDs to add (can be specified multiple times) |
| `--owner` | `-o` | `""` | The organization name |
| `--remove` | | | Repository IDs to remove (can be specified multiple times) |

### Disable Dependabot alerts for an organization

```sh
gh secure-kit dependabot alerts disable --owner <org>
```

Disable Dependabot alerts for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable Dependabot alerts for an organization

```sh
gh secure-kit dependabot alerts enable --owner <org>
```

Enable Dependabot alerts for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Disable Dependabot security updates for an organization

```sh
gh secure-kit dependabot security-updates disable --owner <org>
```

Disable Dependabot security updates for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable Dependabot security updates for an organization

```sh
gh secure-kit dependabot security-updates enable --owner <org>
```

Enable Dependabot security updates for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Code Quality

### Get code quality setup configuration

```sh
gh secure-kit code-quality setup get [flags]
```

Gets the code quality setup configuration for a repository. Returns the current
state, configured languages, runner type, and schedule. Use `--format markdown`
to output the fields as a Markdown `FIELD`/`VALUE` table.

```sh
# Get the code quality setup for the current repository
gh secure-kit code-quality setup get

# Output as a Markdown table
gh secure-kit code-quality setup get --repo owner/repo --format markdown

# Output selected fields as JSON
gh secure-kit code-quality setup get --format json --jq '.state'
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format `owner/repo` |
| `--template` | `-t` | | Format JSON output using a Go template |

### Update code quality setup configuration

```sh
gh secure-kit code-quality setup update [flags]
```

Updates the code quality setup configuration for a repository. Use `--state` to enable or disable code quality analysis, `--language` to specify languages (can be repeated), and `--runner-type` to set the runner type.

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--repo` | `-R` | | The repository in the format `owner/repo` |
| `--state` | | | The desired state: `configured` or `not-configured` |
| `--language` | | | Language to analyze (can be specified multiple times). Supported: `csharp`, `go`, `java-kotlin`, `javascript-typescript`, `python`, `ruby` |
| `--runner-type` | | | Runner type to use: `standard` or `labeled` |
| `--runner-label` | | | Runner label to use when `--runner-type` is `labeled` |

## Code Scanning

For commands supporting `--format markdown`, detail output uses fenced code blocks;
nonempty lists and `default-setup get` use tables. Empty lists print a plain-text
message. `--jq` and `--template` require `--format json`.

### List code scanning alerts

```sh
gh secure-kit code-scanning alerts list [flags]
```

List code scanning alerts for a repository or organization. Use `--repo` to list alerts for a specific repository, or `--owner` to list alerts across all repositories in an organization. `--repo` and `--owner` are mutually exclusive.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction {asc\|desc} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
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

### Get a code scanning alert

```sh
gh secure-kit code-scanning alerts get <alert-number> [flags]
```

Get a single code scanning alert by its number for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List instances of a code scanning alert

```sh
gh secure-kit code-scanning alerts instances <alert-number> [flags]
```

Lists all instances of the specified code scanning alert for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | `""` | Filter by Git ref (branch, tag, or pull request) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a code scanning alert

```sh
gh secure-kit code-scanning alerts update <alert-number> --state <state> [flags]
```

Update a code scanning alert for a repository. Use --state to change the alert state. A --dismissed-reason is required when setting state to dismissed.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--dismissed-comment` | | `""` | Optional comment associated with dismissing the alert |
| `--dismissed-reason` | | `""` | Reason for dismissing; required when state is dismissed {false positive\|used in tests\|won't fix} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The state to set {dismissed\|open} (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the autofix status for a code scanning alert

```sh
gh secure-kit code-scanning alerts autofix get <alert-number> [flags]
```

Get the status and description of an autofix for a code scanning alert on the repository's default branch.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Create an autofix for a code scanning alert

```sh
gh secure-kit code-scanning alerts autofix create <alert-number> [flags]
```

Create an autofix for a code scanning alert. Returns 200 OK if an autofix already exists, or 202 Accepted if a new one is being generated.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Commit an autofix for a code scanning alert

```sh
gh secure-kit code-scanning alerts autofix commit <alert-number> [--target-ref <ref>] [--message <msg>] [flags]
```

Commit an autofix for a code scanning alert from the repository's default branch. The target branch must already exist. If `--target-ref` is omitted, the default branch is used.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--message` | | `""` | Commit message for the autofix commit |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--target-ref` | | `""` | The Git reference of the target branch for the commit (e.g. refs/heads/my-fix) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List code scanning analyses

```sh
gh secure-kit code-scanning analyses list [flags]
```

Lists the details of all code scanning analyses for a repository, starting with the most recent.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | `""` | Filter by Git ref (branch or tag) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--sarif-id` | | `""` | Filter analyses belonging to the same SARIF upload |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a code scanning analysis

```sh
gh secure-kit code-scanning analyses get <analysis-id> [flags]
```

Gets a specified code scanning analysis for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Delete a code scanning analysis

```sh
gh secure-kit code-scanning analyses delete <analysis-id> [flags]
```

Deletes a specified code scanning analysis from a repository. You can delete one analysis at a time, starting with the most recent. Use `--confirm-delete` to allow deleting the last analysis in a set.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--confirm-delete` | | `false` | Allow deletion if the specified analysis is the last in a set |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### List CodeQL databases

```sh
gh secure-kit code-scanning codeql list [flags]
```

Lists the CodeQL databases that are available in a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a CodeQL database

```sh
gh secure-kit code-scanning codeql get <language> [flags]
```

Gets a CodeQL database for a language in a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Delete a CodeQL database

```sh
gh secure-kit code-scanning codeql delete <language> [flags]
```

Deletes a CodeQL database for a language in a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### Create a CodeQL variant analysis

```sh
gh secure-kit code-scanning codeql variant-analyses create --language <language> --query-pack <file> [--repositories <list> | --repository-owners <list> | --repository-lists <list>] [flags]
```

Creates a new CodeQL variant analysis, which runs a CodeQL query against one or more repositories. `--repo` specifies the controller repository that runs the GitHub Actions workflow and stores the results. Exactly one of `--repositories`, `--repository-owners` or `--repository-lists` must be specified.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--language` | | | The CodeQL query language (required) |
| `--query-pack` | | | Path to a zipped CodeQL query pack file to upload (required) |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--repositories` | | | Repositories to analyze, in 'owner/repo' format (comma-separated) |
| `--repository-lists` | | | Names of repository lists to analyze (comma-separated) |
| `--repository-owners` | | | Organizations or users whose repositories to analyze (comma-separated) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the summary of a CodeQL variant analysis

```sh
gh secure-kit code-scanning codeql variant-analyses get <variant-analysis-id> [flags]
```

Gets the summary of a CodeQL variant analysis for the controller repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the analysis status of a repository in a CodeQL variant analysis

```sh
gh secure-kit code-scanning codeql variant-analyses repo-status <variant-analysis-id> --target-repo <owner/repo> [flags]
```

Gets the analysis status of a specific repository that was scanned as part of a CodeQL variant analysis.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The controller repository in the format 'owner/repo' |
| `--target-repo` | | | The scanned repository in the format 'owner/repo' (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get information about a SARIF upload

```sh
gh secure-kit code-scanning sarif get <sarif-id> [flags]
```

Gets information about a SARIF upload, including the processing status and the URL of the analysis.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Upload SARIF data

```sh
gh secure-kit code-scanning sarif upload --commit-sha <sha> --ref <ref> --sarif <data> [flags]
```

Uploads SARIF data containing the results of a code scanning analysis. The --sarif value must be a base64-encoded gzip-compressed SARIF payload rather than raw JSON.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--checkout-uri` | | `""` | The base directory used in the analysis |
| `--commit-sha` | | | The SHA of the commit to which the analysis relates (required) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--ref` | | | The full Git reference (e.g. refs/heads/main) (required) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--sarif` | | | Base64-encoded gzip-compressed SARIF payload (required) |
| `--started-at` | | `""` | The time the analysis started (ISO 8601 format) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--tool-name` | | `""` | The name of the tool used to generate the analysis |

### Disable code scanning default setup for an organization

```sh
gh secure-kit code-scanning default-setup disable --owner <org>
```

Disable code scanning default setup for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable code scanning default setup for an organization

```sh
gh secure-kit code-scanning default-setup enable --owner <org> [--query-suite <suite>]
```

Enable code scanning default setup for all eligible repositories in an organization.
Use `--query-suite` to specify the CodeQL query suite.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--query-suite` | | `""` | CodeQL query suite {default\|extended} |

### Get a code scanning default setup configuration

```sh
gh secure-kit code-scanning default-setup get [flags]
```

Gets the code scanning default setup configuration for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a code scanning default setup configuration

```sh
gh secure-kit code-scanning default-setup update --state <state> [flags]
```

Updates the code scanning default setup configuration for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--languages` | | | CodeQL languages to be analyzed (comma-separated, defaults to auto-detected languages) |
| `--query-suite` | | `""` | CodeQL query suite to be used {default\|extended} |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The desired state of code scanning default setup (required) {configured\|not-configured} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Code Security

For `configurations get`, `create`, `update`, `set-default`, and `repo-config`, `--format markdown` (or
`--format md`) wraps the configuration details in a fenced code block. The
default is text; `--jq` and `--template` require `--format json`.

### List code security configurations

```sh
gh secure-kit code-security configurations list [flags]
```

Lists all code security configurations available in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--target-type` | | `""` | Filter by target type {all\|global} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get a code security configuration

```sh
gh secure-kit code-security configurations get <configuration-id> [flags]
```

Gets a code security configuration in an organization by ID.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Create a code security configuration

```sh
gh secure-kit code-security configurations create --name <name> --description <desc> [feature flags] [flags]
```

Creates a code security configuration in an organization. `--name` and `--description` are required. Use feature flags below to configure individual features.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--advanced-security` | | `""` | Enablement status of GitHub Advanced Security {code_security\|disabled\|enabled\|secret_protection} |
| `--code-scanning-default-setup` | | `""` | Enablement status of code scanning default setup {disabled\|enabled\|not_set} |
| `--code-scanning-delegated-alert-dismissal` | | `""` | Enablement status of code scanning delegated alert dismissal {disabled\|enabled\|not_set} |
| `--code-security` | | `""` | Enablement status of GitHub Code Security {disabled\|enabled\|not_set} |
| `--dependabot-alerts` | | `""` | Enablement status of Dependabot alerts {disabled\|enabled\|not_set} |
| `--dependabot-security-updates` | | `""` | Enablement status of Dependabot security updates {disabled\|enabled\|not_set} |
| `--dependency-graph` | | `""` | Enablement status of Dependency Graph {disabled\|enabled\|not_set} |
| `--dependency-graph-autosubmit-action` | | `""` | Enablement status of automatic dependency submission {disabled\|enabled\|not_set} |
| `--description` | | | A description of the code security configuration (required) |
| `--enforcement` | | `""` | Enforcement status {enforced\|unenforced} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--name` | | | The name of the code security configuration (required) |
| `--owner` | `-o` | `""` | The organization name |
| `--private-vulnerability-reporting` | | `""` | Enablement status of private vulnerability reporting {disabled\|enabled\|not_set} |
| `--secret-protection` | | `""` | Enablement status of GitHub Secret Protection {disabled\|enabled\|not_set} |
| `--secret-scanning` | | `""` | Enablement status of secret scanning {disabled\|enabled\|not_set} |
| `--secret-scanning-delegated-alert-dismissal` | | `""` | Enablement status of secret scanning delegated alert dismissal {disabled\|enabled\|not_set} |
| `--secret-scanning-delegated-bypass` | | `""` | Enablement status of secret scanning delegated bypass {disabled\|enabled\|not_set} |
| `--secret-scanning-generic-secrets` | | `""` | Enablement status of Copilot secret scanning {disabled\|enabled\|not_set} |
| `--secret-scanning-non-provider-patterns` | | `""` | Enablement status of secret scanning non-provider patterns {disabled\|enabled\|not_set} |
| `--secret-scanning-push-protection` | | `""` | Enablement status of secret scanning push protection {disabled\|enabled\|not_set} |
| `--secret-scanning-validity-checks` | | `""` | Enablement status of secret scanning validity checks {disabled\|enabled\|not_set} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a code security configuration

```sh
gh secure-kit code-security configurations update <configuration-id> [feature flags] [flags]
```

Updates a code security configuration in an organization. Only specified fields
are sent. The same feature and output flags as `create` are accepted; only
`--name` and `--description` are not required.

### Delete a code security configuration

```sh
gh secure-kit code-security configurations delete <configuration-id> [flags]
```

Deletes a code security configuration. Repositories attached to the configuration retain their settings but are no longer associated with it.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | `""` | The organization name |

### Attach a code security configuration to repositories

```sh
gh secure-kit code-security configurations attach <configuration-id> --scope <scope> [--repo-id <id>...] [flags]
```

Attaches a code security configuration to a set of repositories in an organization. `--scope=selected` requires one or more `--repo-id` values.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | `""` | The organization name |
| `--repo-id` | | `[]` | Repository IDs to attach (only with `--scope=selected`, repeatable) |
| `--scope` | | | Type of repositories to attach to {all\|all_without_configurations\|private_or_internal\|public\|selected} (required) |

### Detach code security configurations from repositories

```sh
gh secure-kit code-security configurations detach --repo-id <id>... [flags]
```

Detaches code security configurations from a set of repositories. Repositories retain their settings but are no longer associated with any configuration.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | `""` | The organization name |
| `--repo-id` | | `[]` | Repository IDs to detach (repeatable, up to 250) (required) |

### List default code security configurations

```sh
gh secure-kit code-security configurations defaults [flags]
```

Lists the default code security configurations applied to new repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Set a code security configuration as default

```sh
gh secure-kit code-security configurations set-default <configuration-id> --default-for-new-repos <scope> [flags]
```

Sets a code security configuration as a default to be applied to new repositories in the organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--default-for-new-repos` | | | Repository types this configuration applies to by default {all\|none\|private_and_internal\|public} (required) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List repositories attached to a code security configuration

```sh
gh secure-kit code-security configurations repositories <configuration-id> [flags]
```

Lists the repositories associated with a code security configuration in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--status` | | `""` | Filter by attachment status {all\|attached\|attaching\|detached\|enforced\|failed\|removed\|removed_by_enterprise\|updating} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get the code security configuration attached to a repository

```sh
gh secure-kit code-security configurations repo-config [flags]
```

Gets the code security configuration that manages a repository's code security settings.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Security Advisories

For `create`, `get`, `global get`, `report`, and `update`, `--format markdown`
(or `--format md`) wraps the advisory details in a fenced code block. Listing
commands produce Markdown tables. The default is text; `--jq` and `--template`
require `--format json`.

### Create temporary private fork

```sh
gh secure-kit security-advisories create-fork <ghsa-id> [--repo <owner/repo>]
```

Create a temporary private fork of the repository to collaborate on fixing a security vulnerability. The `--repo` flag is optional and defaults to the current repository.

**Arguments:**

| Argument | Description |
| -------- | ----------- |
| `ghsa-id` | The GHSA identifier of the advisory (required) |

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### Create security advisory

```sh
gh secure-kit security-advisories create --summary <text> --description <text> --ecosystem <ecosystem> [--repo <owner/repo>] [--cve-id <id>] [--severity <severity>] [--cvss-vector-string <string>] [--package-name <name>] [--vulnerable-version-range <range>] [--patched-versions <versions>] [--cwe-ids <ids>] [--start-private-fork]
```

Create a new repository security advisory. Requires `--summary`, `--description`, and `--ecosystem`. The `--repo` flag is optional and defaults to the current repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--cve-id` | | `""` | The CVE identifier to associate with the advisory |
| `--cwe-ids` | | `""` | Comma-separated list of CWE identifiers (e.g. CWE-79,CWE-284) |
| `--cvss-vector-string` | | `""` | The CVSS vector string for the advisory |
| `--description` | | `""` | A detailed description of the advisory (required) |
| `--ecosystem` | | `""` | The package ecosystem: {actions\|composer\|erlang\|go\|maven\|npm\|nuget\|other\|pip\|pub\|rubygems\|rust} (required) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--package-name` | | `""` | The name of the affected package |
| `--patched-versions` | | `""` | The version(s) that fix the vulnerability |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--severity` | | `""` | The severity: {critical\|high\|medium\|low} |
| `--start-private-fork` | | `false` | Create a temporary private fork to collaborate on a fix |
| `--summary` | | `""` | A short description of the advisory (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--vulnerable-version-range` | | `""` | The version range of the vulnerable package |

### Get global security advisory

```sh
gh secure-kit security-advisories global get <ghsa-id>
```

Get a global security advisory from the GitHub Advisory Database by its GHSA identifier.

**Arguments:**

| Argument | Description |
| -------- | ----------- |
| `ghsa-id` | The GHSA identifier of the advisory (required) |

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Get security advisory

```sh
gh secure-kit security-advisories get <ghsa-id> [--repo <owner/repo>]
```

Get a repository security advisory by its GHSA identifier. The `--repo` flag is optional and defaults to the current repository.

**Arguments:**

| Argument | Description |
| -------- | ----------- |
| `ghsa-id` | The GHSA identifier of the advisory (required) |

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List global security advisories

```sh
gh secure-kit security-advisories global list [flags]
```

List global security advisories from the GitHub Advisory Database. Use `--type` to filter by advisory type (reviewed, malware, unreviewed), `--severity` to filter by severity, `--ecosystem` to filter by package ecosystem, `--ghsa-id` to filter by GHSA identifier, or `--cve-id` to filter by CVE identifier.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--cve-id` | | `""` | Filter by CVE identifier |
| `--ecosystem` | | `""` | Filter by package ecosystem: {actions\|composer\|erlang\|go\|maven\|npm\|nuget\|other\|pip\|pub\|rubygems\|rust} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--ghsa-id` | | `""` | Filter by GHSA identifier |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--severity` | | `""` | Filter by severity: {critical\|high\|medium\|low} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--type` | | `""` | Filter by advisory type: {reviewed\|malware\|unreviewed} |

### List security advisories

```sh
gh secure-kit security-advisories list [flags]
```

List repository security advisories for a repository or organization. Use `--repo` to list advisories for a specific repository, or `--owner` to list advisories across all repositories in an organization. `--repo` and `--owner` are mutually exclusive. If neither is specified, the current repository is used.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction: {asc\|desc} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (lists advisories for all repositories in the org) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--sort` | | `""` | Sort by field: {created\|updated\|published} |
| `--state` | | `""` | Filter by state: {triage\|draft\|published\|closed} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Report vulnerability in a repository

```sh
gh secure-kit security-advisories report --summary <text> --description <text> --ecosystem <ecosystem> [--repo <owner/repo>] [--package-name <name>] [--severity <severity>] [--cvss-vector-string <string>] [--cwe-ids <ids>] [--start-private-fork]
```

Report a vulnerability in an open source repository to the maintainers privately. Requires `--summary`, `--description`, and `--ecosystem`. The `--repo` flag is optional and defaults to the current repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--cwe-ids` | | `""` | Comma-separated list of CWE identifiers (e.g. CWE-79,CWE-284) |
| `--cvss-vector-string` | | `""` | The CVSS vector string for the vulnerability |
| `--description` | | `""` | A detailed description of the vulnerability, max 10000 characters (required) |
| `--ecosystem` | | `""` | The package ecosystem: {actions\|composer\|erlang\|go\|maven\|npm\|nuget\|other\|pip\|pub\|rubygems\|rust} (required) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--package-name` | | `""` | The name of the affected package |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--severity` | | `""` | The severity: {critical\|high\|medium\|low} |
| `--start-private-fork` | | `false` | Request creation of a temporary private fork |
| `--summary` | | `""` | A short description of the vulnerability, max 180 characters (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Request CVE for security advisory

```sh
gh secure-kit security-advisories request-cve <ghsa-id> [--repo <owner/repo>]
```

Request a CVE (Common Vulnerabilities and Exposures) identifier for a repository security advisory. The `--repo` flag is optional and defaults to the current repository.

**Arguments:**

| Argument | Description |
| -------- | ----------- |
| `ghsa-id` | The GHSA identifier of the advisory (required) |

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |

### Update security advisory

```sh
gh secure-kit security-advisories update <ghsa-id> [--repo <owner/repo>] [--state <state>] [--severity <severity>]
```

Update a repository security advisory by its GHSA identifier. Use `--state` to change the state (published, closed, draft) and `--severity` to change the severity. The `--repo` flag is optional and defaults to the current repository.

**Arguments:**

| Argument | Description |
| -------- | ----------- |
| `ghsa-id` | The GHSA identifier of the advisory (required) |

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--severity` | | `""` | The severity: {critical\|high\|medium\|low} |
| `--state` | | `""` | The new state: {published\|closed\|draft} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

## Secret Scanning

### Disable secret scanning for an organization

```sh
gh secure-kit secret-scanning disable --owner <org>
```

Disable secret scanning for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable secret scanning for an organization

```sh
gh secure-kit secret-scanning enable --owner <org>
```

Enable secret scanning for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### List secret scanning alerts

```sh
gh secure-kit secret-scanning alerts list [flags]
```

List secret scanning alerts for a repository or organization. Use `--repo` for repository-level alerts or `--owner` for all alerts across an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--direction` | | `""` | Sort direction {asc\|desc} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name (lists alerts for all repositories in the org) |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--resolution` | | `""` | Filter by resolution {false_positive\|wont_fix\|revoked\|used_in_tests\|pattern_edited\|pattern_deleted} |
| `--secret-type` | | `""` | Filter by secret type (comma-separated) |
| `--sort` | | `""` | Sort by field {created\|updated} |
| `--state` | | `""` | Filter by state {open\|resolved} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--validity` | | `""` | Filter by validity {active\|inactive\|unknown} |

### Get a secret scanning alert

```sh
gh secure-kit secret-scanning alerts get <alert-number> [flags]
```

Get a single secret scanning alert by its number for a repository.
Use `--format markdown` or `--format md` to wrap the alert details in a fenced
code block; `--jq` and `--template` require JSON output.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### List locations for a secret scanning alert

```sh
gh secure-kit secret-scanning alerts locations <alert-number> [flags]
```

List all locations where a secret scanning alert was detected in the repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update a secret scanning alert

```sh
gh secure-kit secret-scanning alerts update <alert-number> [flags]
```

Update a secret scanning alert for a repository. Use `--state` to change the alert state. A `--resolution` is required when setting state to `resolved`.
Use `--format markdown` or `--format md` to wrap the updated alert details in a
fenced code block; `--jq` and `--template` require JSON output.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--resolution` | | `""` | Reason for resolving; required when state is resolved {false_positive\|wont_fix\|revoked\|used_in_tests} |
| `--resolution-comment` | | `""` | Optional comment associated with resolving the alert |
| `--state` | | | The state to set {open\|resolved} (required) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Disable secret scanning push protection for an organization

```sh
gh secure-kit secret-scanning push-protection disable --owner <org>
```

Disable secret scanning push protection for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable secret scanning push protection for an organization

```sh
gh secure-kit secret-scanning push-protection enable --owner <org>
```

Enable secret scanning push protection for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### List secret scanning push protection pattern configurations

```sh
gh secure-kit secret-scanning push-protection list [flags]
```

List secret scanning push protection pattern configurations for an organization, including provider and custom pattern overrides.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Update secret scanning push protection pattern configurations

```sh
gh secure-kit secret-scanning push-protection update [flags]
```

Update secret scanning push protection pattern configurations for an organization. Use `--provider-pattern` to update provider patterns in `TOKEN_TYPE=SETTING` format. Use `--custom-pattern` to update custom patterns in `TOKEN_TYPE=SETTING` or `TOKEN_TYPE:VERSION=SETTING` format. Valid settings: `enabled`, `disabled`, `not_set`. Obtain the pattern config version from the list command and pass it via `--pattern-config-version`.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--custom-pattern` | | | Custom pattern setting in TOKEN_TYPE=SETTING or TOKEN_TYPE:VERSION=SETTING format (repeatable) |
| `--owner` | `-o` | `""` | The organization name |
| `--pattern-config-version` | | `""` | The pattern config version (from list command) |
| `--provider-pattern` | | | Provider pattern setting in TOKEN_TYPE=SETTING format (repeatable) |

### Get secret scanning scan history for a repository

```sh
gh secure-kit secret-scanning scan-history [flags]
```

Get the latest default incremental and backfill secret scanning scan history for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Scan GitHub blob and Secret Scanning alert URLs

```sh
gh secure-kit secret-scanning verify (--url <url>... | --input <path>) [flags]
```

Scan GitHub blob URLs with built-in and configured patterns. For alert URLs, report
GitHub-provided validity and locally scan commit locations. Provide one or more
`--url` values or one `.json` array / `.jsonl` input file; exactly one input
source is required. JSON records use the field named by `--url-column` (default:
`url`). Results default to a plain-text table. Use `--format markdown` (`md` is
an alias) for a Markdown table, or `--format json` or `--format jsonl` for
machine-readable output. The selected format also applies to `--output`.

Commit page URLs (`/commit/<sha>`) are not accepted and are reported as
`invalid_input`; specify each file as a blob URL such as
`https://github.com/OWNER/REPO/blob/<commit-sha>/<path>` instead.

Blob refs are resolved to commit IDs; ambiguous ref/path interpretations,
including branch/tag conflicts, are rejected. A blob URL line anchor or alert
location selects an inclusive range, while `--context` (default: `0`) adds
surrounding lines. `--whole-file` (default: `false`) scans the complete file.
Alert locations without usable commit, path, and line information, and
non-commit location types, are reported as `not_scanned`. A local match does
not confirm the exact secret reported by an alert. Text files up to 8 MiB are
supported. Larger files, directories, Git LFS pointers, and unrecognized binary
files are not scanned. When GitHub omits inline content for a large file, the
same API endpoint is requested with its raw media type, and the result is
checked against the reported size and Git blob ID before scanning. Alert
locations are retrieved in pages of up to 100, with a 100-page limit; reaching
the limit is reported as an incomplete processing error while already
retrieved locations are retained.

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

The URL host must be GitHub.com or a host configured in `gh` authentication.
Credentials are retrieved for that same host and are never substituted from a
different host. With `--verify` (default: `false`), detected supported credentials
authenticate requests to their provider's official HTTPS API. GitHub tokens
use each URL's host by default. Optional, repeatable `--verify-host HOST`
selects one or more configured GitHub hosts instead; only those hosts are checked.
User tokens use read-only `GET /user` (GHES: `/api/v3/user`), returning the
account's login, ID, and type from the same response without additional requests.
Installation tokens use `GET /installation/repositories` and do not return a user.
The optional JSON/JSONL `verification` array records each endpoint's `validity`
and, when available, `github_user` (`login`, `id`, optional `type`).
Table output adds an `AUTHENTICATION` column when endpoint results are available.
These identifiers identify the account, not the token's name or permissions.
Detected credentials are used in authentication headers (Slack webhook URLs as the request URL), not uploaded as scan
contents. Use it to triage leaked credentials: it confirms whether a detected credential
is still live and, for GitHub tokens, which account owns it, so the credential can
be revoked. This is the same kind of check GitHub secret scanning validity checks
perform; each credential is sent only to the provider that issued it, using
read-only requests.
The command prints actual verification destinations to stderr before checking
tokens.
JWT expiry checks are offline. Verification network failures are `unknown`, not
`inactive`. Non-401 HTTP responses cannot produce `inactive` except when a Slack
webhook returns one of the error codes listed under Token validity checks.
Unsupported patterns are `unsupported`. Matched values are never
output. Recognized secrets in the input URL and preserved JSON fields are fully
redacted. `--fingerprint` selects `none` (default), `sha256`, or `hmac-sha256`.
SHA-256 fingerprints may allow guessing low-entropy values. Table output
shows the first 12 hexadecimal characters of SHA-256 or HMAC fingerprints.
Matched JSON/JSONL results include `fingerprint_algorithm` (`sha256`,
`hmac-sha256-v1`, or `none`); HMAC results also include
`fingerprint_key_id`. `none` omits the digest and the table fingerprint
column; HMAC table output shows its key ID once.
Value fingerprints include `fingerprint_basis: value` and the
`normalize_version`. The default `--fingerprint-normalize v1` normalizes
escaping, newlines, and surrounding quotes/whitespace. For a complete PEM key,
it fingerprints the key type and base64 body without wrapping, so the same key
produces the same digest across equivalent representations. Older fingerprints
can differ; use `--fingerprint-normalize none` for the previous calculation.
If a complete PEM block is unavailable, the finding has no fingerprint.
Unrecognized secret formats cannot be guaranteed redacted.

For `hmac-sha256`, provide a key through `--fingerprint-key-env NAME` or
`--fingerprint-key-file PATH`; the two options are mutually exclusive. Keys
must be at least 32 bytes. A file may be at most 4 KiB. One trailing LF or CRLF
is removed; any other trailing bytes, including additional newlines, remain
part of the key. Keys are read as raw bytes, without base64 or hex decoding.
No option accepts a key value directly. On Unix-like systems, group/other
permissions on a key file produce a warning. A file output may not replace the
key file.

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

The key remains in process memory and is not included in output or passed to
child `gh` processes when sourced from an environment variable. HMAC
fingerprints are stable only while the same key is used; rotating the key
changes every fingerprint and the key ID, so reports made with different keys
cannot be compared. HMAC protects against offline guessing only while its key
remains secret. The `none` method omits fingerprints; use it for shared output.

`--output` (default: stdout) writes results to a file. New files are created
with mode `0600`; an existing file requires `--overwrite` (default: `false`).
Output symlinks, non-regular files, and paths referring to the input file are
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
| `--allow-comments` | | `false` | Ignore findings of the pattern named by a `secure-kit:allow <pattern-id>` line comment in the fetched file |
| `--allow-gitleaks-comments` | | `false` | Ignore all findings on a line with a `gitleaks:allow` line comment in the fetched file |
| `--check-repository` | | `false` | Check repository status once per run |
| `--config` | | Auto-discover | Local scanner config path |
| `--context` | | `0` | Context lines around the selected range |
| `--decode-depth` | | `4` | Nested decode limit; `0` disables |
| `--exclude-repo` | | `""` | Skip matching `owner/repo` values |
| `--fingerprint` | | `"none"` | Method: `sha256`, `hmac-sha256`, or `none` |
| `--fingerprint-key-env` | | `""` | HMAC key environment variable name |
| `--fingerprint-key-file` | | `""` | HMAC key file path; max 4 KiB |
| `--fingerprint-normalize` | | `"v1"` | Normalize values; `none` uses legacy |
| `--format` | | `"table"` | Output: `table`, `json`, `jsonl`, `markdown`, or `md` |
| `--generic-entropy` | | `3.5` (`3.0` for hex) | Minimum generic key entropy |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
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

### Scan GitHub Actions job logs for secrets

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
Use `--format markdown` (or `--format md`) to wrap findings in a fenced code block.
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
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

### Scan dangling commits for secrets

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
On commit scans, JSON uses the full blob for context, but text findings are
reported only on added lines. Changed key containers are whole-file findings.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--clear-cache` | | `false` | Clear the detection cache before scanning, then use it normally |
| `--config` | | `""` | Path to a local secret scanning config file (default: auto-discover `.gh-secure-kit-secret-scanning.yml`) |
| `--decode-depth` | | `4` | Nested decode limit; `0` disables |
| `--download-dir` | | `""` | Directory to write the files that contain a detected secret to, as `<dir>/<commit>/<path>` |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--generic-entropy` | | `3.5` (`3.0` for hex) | Minimum generic key entropy |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--limit` | | `-1` | Maximum number of closed pull requests to inspect, or `-1` for no limit (ignored with `--pr`) |
| `--local` | | `false` | Scan the commits that no local ref reaches but that still exist on the remote, instead of inspecting pull requests |
| `--no-cache` | | `false` | Disable the per-pull-request detection cache; does not clear existing entries |
| `--no-closed` | | `false` | Do not detect the commits of closed unmerged pull requests |
| `--no-fetch` | | `false` | Read the commit contents through the GitHub API instead of fetching the commits into a local git repository |
| `--no-force-push` | | `false` | Do not detect the commits dropped by a force-push on a pull request head branch |
| `--no-generic` | | `false` | Disable `generic_api_key` |
| `--no-reflogs` | | `false` | With `--local`, ignore reflog entries when determining local reachability |
| `--no-squash-merge` | | `false` | Do not detect the commits left behind by a squash or rebase merge |
| `--pattern-config` | | `false` | Filter patterns using the organization's secret scanning pattern configuration |
| `--pr` | | | The pull request numbers to inspect (default: every closed pull request) |
| `--pr-concurrency` | | `0` | Maximum number of pull requests inspected concurrently (`<=0` uses the default of 4); higher values are faster but risk GitHub secondary rate limits |
| `--reachability-check` | | `"none"` | Verify that a candidate commit really is unreachable before scanning it {none\|default-branch\|branches\|refs\|local-object\|local-refs} |
| `--repo` | `-R` | `""` | The repository in the format `[HOST/]OWNER/REPO` (default: current repository) |
| `--show-secret` | | `false` | Show the full matched secret value instead of a redacted form |
| `--strict-errors` | | `false` | Fail on the first API or git error instead of logging it and continuing with partial results |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Scan local git content for secrets

```sh
gh secure-kit secret-scanning local check [flags]
```

Scan local git content for secrets using built-in and user-defined patterns. Exactly one target must be selected: `--unpushed` (default), `--staged`, `--uncommitted`, `--rev-range`, or `--no-git`. With `--rev-range`, commits that are missing from the local repository are read through the GitHub API instead, so a shallow CI checkout can scan a range without cloning the whole history; pass `--no-api` to disable it. The repository is taken from `--repo`, or inferred from the git remotes of `--path`. This is an independent reimplementation and does not use GitHub's official secret scanning patterns.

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
but are omitted from text. `--format markdown` (or `--format md`) wraps the
grouped text in a fenced code block. `--jq` and `--template` require `--format json`.
No text or Markdown is printed when there are no findings. Git hooks use plain text.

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

# Honor secure-kit:allow and gitleaks:allow line comments
gh secure-kit secret-scanning local check --allow-comments --allow-gitleaks-comments
```

Because missing commits are read through the API, a GitHub Actions workflow does not need `fetch-depth: 0`:

```yaml
- uses: actions/checkout@v5
- run: gh secure-kit secret-scanning local check --rev-range ${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}
  env:
    GH_TOKEN: ${{ github.token }}
```

The API cannot return a complete diff for every commit, so the scan fails instead of reporting a partial result when the comparison exceeds 250 commits, a commit changes 3000 or more files, or a file's diff is too large to be returned. Use a full local checkout for those ranges.

See [shared secret detection](#shared-secret-detection) for supported encodings
and patterns.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--allow-comments` | | `false` | Ignore findings of the pattern named by a `secure-kit:allow <pattern-id>` line comment; see [comment exclusions](#suppress-findings-with-source-comments) |
| `--allow-gitleaks-comments` | | `false` | Ignore all findings on a line with a `gitleaks:allow` line comment |
| `--config` | | `""` | Path to a local secret scanning config file (default: auto-discover `.gh-secure-kit-secret-scanning.yml`) |
| `--decode-depth` | | `4` | Nested decode limit; `0` disables |
| `--exclude` | | `[]` | Exclude statuses {active\|inactive\|unknown\|unsupported} from output and exit status; comma-separated or repeated; requires `--verify` |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--generic-entropy` | | `3.5` (`3.0` for hex) | Minimum generic key entropy |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--max-commits` | | `1000` | Maximum number of commits to scan for `--unpushed` and `--rev-range` |
| `--no-api` | | `false` | Disable API fallback for commits and files |
| `--no-generic` | | `false` | Disable `generic_api_key` |
| `--no-git` | | `false` | Scan files under `--path` directly, without using git |
| `--owner` | `-o` | `""` | The organization name, used with `--pattern-config` |
| `--path` | `-C` | `"."` | The repository or directory path to scan |
| `--pattern-config` | | `false` | Filter patterns using the organization's secret scanning pattern configuration |
| `--remote` | | `""` | With `--unpushed`, exclude only this remote's tracking branches (instead of every remote); used by the pre-push hook |
| `--repo` | `-R` | `""` | The `[HOST/]OWNER/REPO` repository, used with `--pattern-config` and to read commits through the GitHub API |
| `--rev` | | `""` | With `--unpushed`, scan commits reachable from this revision (instead of HEAD) but not from the destination remote; used by the pre-push hook |
| `--rev-range` | | `""` | Scan an explicit revision range, in "A..B" or "B" form |
| `--show-secret` | | `false` | Show the full matched secret value instead of a redacted form |
| `--staged` | | `false` | Scan changes currently staged in the index |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--uncommitted` | | `false` | Scan modified and untracked files in the worktree |
| `--unpushed` | | `true` | Scan commits reachable from HEAD but not pushed to any remote (default) |
| `--verify` | | `false` | Check the validity of detected values |
| `--verify-host` | | `[]` (`github.com` only) | Optional GitHub hostname, optionally with a port; repeatable, checks only selected hosts; requires `--verify` |

#### Token validity checks

Both `local check` and `local copilot` accept the optional `--verify` flag
(default: `false`) to check the validity of detected values. Supported credentials
authenticate requests to the provider's official HTTPS endpoints below;
Slack webhook URLs are the request target themselves.
Detected credentials are used in authentication headers (Slack webhook URLs as the request URL), not uploaded as scan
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
| Slack webhook URL | POST (`{}` body, no message posted) | the detected webhook URL |

Slack webhook URLs are verified by posting an empty JSON object (`{}`) to the webhook
URL itself. Slack rejects a payload without `text`, so no message is posted. `no_text`
is reported as `active`. The explicit errors `no_service`, `no_active_hooks`,
`invalid_token`, `no_team`, and `team_disabled` are reported as `inactive`, and other
responses as `unknown`. Webhook `inactive` results are not downgraded to `unknown` by the
conservative policy. Malformed or non-Slack webhook URLs are not requested.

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
tokens, PyPI tokens, Azure storage keys, private keys, and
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

### Scan GitHub Copilot session logs for secrets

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
The final count distinguishes sessions from sessionless files. `--format markdown`
(or `--format md`) wraps the grouped text in a fenced code block. `--jq` and
`--template` require `--format json`. Empty results print no text or Markdown.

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

Scan GitHub Copilot session logs on this machine for secrets using built-in and user-defined patterns. By default the Copilot CLI session state (`cli-sessions`) and logs (`cli-logs`), and the VS Code chat sessions (`vscode-chat`) and Copilot Chat debug logs and transcripts (`vscode-debug`) are scanned; select a subset with `--source`. The Copilot CLI directory follows `COPILOT_HOME` (default `~/.copilot`) and VS Code is looked up under the user configuration directory (`Code/User`). Use `--path` to scan other directories or files instead, for example the logs of VS Code Insiders. JSON and JSON Lines files are decoded before scanning, so escaped values such as multi-line private keys are detected; the reported line is the line of the JSON(L) file. Use `--since` to skip files not modified recently and `--session` to keep only sessions whose ID starts with the given prefix. With `--show-secret` the full secret is printed; when this command is run by an agent, that output is recorded in the new session log.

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

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | `""` | Path to a local secret scanning config file (default: auto-discover `.gh-secure-kit-secret-scanning.yml` in the current directory) |
| `--decode-depth` | | `4` | Nested decode limit; `0` disables |
| `--exclude` | | `[]` | Exclude statuses {active\|inactive\|unknown\|unsupported} from output and exit status; comma-separated or repeated; requires `--verify` |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--generic-entropy` | | `3.5` (`3.0` for hex) | Minimum generic key entropy |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--no-generic` | | `false` | Disable `generic_api_key` |
| `--path` | | `[]` | Directory or file to scan instead of the default locations (can be repeated; cannot be combined with `--source`) |
| `--session` | | `[]` | Scan only sessions whose ID starts with this prefix (can be repeated) |
| `--show-secret` | | `false` | Show the full matched secret value instead of a redacted form |
| `--since` | | `""` | Scan only files modified since this time: an RFC3339 timestamp, a date (`2006-01-02`), or a period such as `7d`, `2w`, `24h` |
| `--source` | | all | Comma-separated log locations to scan: {cli-sessions\|cli-logs\|vscode-chat\|vscode-debug} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--verify` | | `false` | Check the validity of detected values |
| `--verify-host` | | `[]` (`github.com` only) | Optional GitHub hostname, optionally with a port; repeatable, checks only selected hosts; requires `--verify` |

### List local secret scanning patterns

```sh
gh secure-kit secret-scanning local patterns [flags]
```

List the built-in and user-defined secret scanning patterns used by `secret-scanning local check`, including whether each is enabled.

```sh
# List all local secret scanning patterns
gh secure-kit secret-scanning local patterns

# Output a Markdown table
gh secure-kit secret-scanning local patterns --format markdown

# Filter patterns using the organization's secret scanning pattern configuration
gh secure-kit secret-scanning local patterns --owner my-org --pattern-config
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | `""` | Path to a local secret scanning config file (default: auto-discover `.gh-secure-kit-secret-scanning.yml`) |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--gitleaks-config` | | `""` | Explicit Gitleaks TOML file; supports custom rules only |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | `""` | The organization name, used with `--pattern-config` |
| `--pattern-config` | | `false` | Filter patterns using the organization's secret scanning pattern configuration |
| `--repo` | `-R` | `""` | The `[HOST/]OWNER/REPO` repository, used with `--pattern-config` |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Remove duplicate local secret scanning git hooks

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

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--path` | | `"."` | The repository path to remove duplicate hooks from |

### Install git hooks that run local secret scanning

```sh
gh secure-kit secret-scanning local hook install [pre-commit|pre-push]... [flags]
```

Install git hooks that run `secret-scanning local check` before a commit or a push. Only the pre-push hook is installed when no hook name is given, which is enough to stop a secret from reaching the remote. The pre-commit hook scans staged changes and the pre-push hook scans the exact commits being pushed (read from the refs git supplies on stdin, so pushes of a branch other than the checked-out one are also covered), aborting the operation when a secret is found. For a new branch the hook excludes commits already on the destination remote using its local remote-tracking refs, so keep them current with `git fetch`; pushing to a remote that has never been fetched (or by URL) falls back to scanning the branch's full history, which may require raising `--max-commits`. By default, hooks are registered in the target repository's local Git config when Git 2.54 or later is available, and hook files are installed otherwise (see below). An existing hook file that was not generated by this tool is kept unless `--merge`, `--force` or `--backup` is given. Use `--hook-log-level` to set the log level the installed hook runs the scan with; without it no `--log-level` flag is written into the hook. The `core.hooksPath` configuration is honored when resolving the hooks directory.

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

# Honor secure-kit:allow and gitleaks:allow line comments in installed hooks
gh secure-kit secret-scanning local hook install --hook-allow-comments --hook-allow-gitleaks-comments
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

`--hook-allow-comments` and `--hook-allow-gitleaks-comments` (both default:
`false`) embed `--allow-comments` and `--allow-gitleaks-comments` in every scan
command, so annotated lines do not block the operation. See
[comment exclusions](#suppress-findings-with-source-comments). Existing hooks
are unchanged until reinstalled.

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

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--backup` | | `false` | Move an existing hook aside to `<hook>.gh-secure-kit.bak` before installing |
| `--config` | | `true` when Git 2.54+ is available and no file-only flag is given, otherwise `false` | Register hooks in the target repository's local Git config instead of installing files (Git 2.54+) |
| `--force` | | `false` | Overwrite an existing hook that is not managed by gh-secure-kit |
| `--global` | | `false` | Register config-based hooks in the user's global Git config (Git 2.54+) |
| `--hook-allow-comments` | | `false` | Embed `--allow-comments` in installed hooks |
| `--hook-allow-gitleaks-comments` | | `false` | Embed `--allow-gitleaks-comments` in installed hooks |
| `--hook-exclude` | | `[]` | Embed `--exclude STATUS` in installed hooks; statuses {active\|inactive\|unknown\|unsupported}, comma-separated or repeated; requires `--hook-verify` |
| `--hook-log-level` | | | Set log level: {debug\|info\|warn\|error} of the scan run by the installed hook (omitted from the hook when not given) |
| `--hook-verify` | | `false` | Embed `--verify` in installed hooks; sends supported tokens to official APIs and adds network latency |
| `--hook-verify-host` | | `[]` (`github.com` only) | Optional GitHub hostname; repeatable, embeds each selected `--verify-host HOST`; requires `--hook-verify` |
| `--merge` | | `false` | Insert the scan as a block into an existing POSIX shell hook that is not managed by gh-secure-kit instead of replacing it |
| `--path` | | `"."` | The repository path to install the hooks into |

### Show the local secret scanning git hook status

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

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--path` | | `"."` | The repository path to inspect |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |

### Remove git hooks that run local secret scanning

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

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--config` | | Unset (remove both) | `true` removes only managed repository-local Git config registrations; `false` removes only hook files |
| `--force` | | `false` | Remove an existing hook file even when it is not managed by gh-secure-kit |
| `--global` | | `false` | Remove only managed registrations from the user's global Git config |
| `--path` | | `"."` | The repository path to remove the hooks from |

### Shared secret detection

`secret-scanning verify`, `local check`, `local copilot`, and `dangling-commits`
share the same content detection and accept these optional flags:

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
Values in Markdown inline code after a colon, such as
``Password: `value` ``, are also recognized; backtick values after `=` are
treated as shell command substitution and skipped.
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

`atlassian_api_token` detects Atlassian API tokens (`ATATT`), admin API keys
(`ATCTT`), and organization API keys (`ATOAT`) followed by at least 100
URL-safe or `=` characters, with or without a surrounding key. Low-entropy
placeholders are skipped. `--verify` reports `unsupported` because Atlassian
authentication also requires the account email.

JSON and JSON Lines are recognized by `.json`, `.jsonl`, `.ndjson`, `.tfstate`,
`.tfstate.backup`, `.ipynb`, and `.har`, or by valid object/array content
regardless of extension. A UTF-8 BOM is supported. Malformed documents or
JSON Lines records fall back to raw text. Decoded JSON excludes fields named
`encryptedContent`, `encrypted_content`, or `encrypted` and their descendants.
Nested JSON, additional escapes, and qualifying base64 values are decoded
using a shared fragment budget of four times the file size. JSON findings
report the outer source line and `decode_path`, such as `json>base64>json`.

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

- `generic_api_key` looks for high-entropy assignments to credential-like
  identifiers in YAML/Unity, JSON, C# and XML. It ignores common placeholders,
  hash-related fields, and sequences, and yields to overlapping dedicated
  findings. Named `ac:parameter` values in Confluence storage XML, property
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
- `gcp_service_account_key` detects a complete PEM private key when the same
  JSON object contains `type: service_account` and `client_email`. It replaces
  the overlapping PEM finding. JSON `metadata` includes the client email and
  the masked `private_key_id` if present.
- `pkcs12_file` recognizes DER PKCS#12 containers up to 8 MiB by content
  regardless of extension. `jks_file` uses the JKS magic number in files up to
  1 MiB with a `.p12`, `.pfx`, `.jks`, `.keystore`, `.der` or `.key` extension.
  These checks do not establish that a private key is present or that the file
  is password-protected or intact. Other binary formats are not detected.
  Binary findings have no matched value or line. Local output shows `-` for
  the line in text and `start_line: 0` in JSON.

These patterns are listed by `secret-scanning local patterns`. The new rules
do not perform provider checks.

### Local secret scanning configuration file

`secret-scanning local check`, `secret-scanning local copilot`,
`secret-scanning local patterns`, `secret-scanning actions`,
`secret-scanning dangling-commits`, and `secret-scanning verify` read an optional
YAML configuration file. It is auto-discovered as
`.gh-secure-kit-secret-scanning.yml` in the scanned directory (the current
directory for `copilot`, `actions`, `dangling-commits`, and `verify`), or
specified explicitly with `--config`. Gitleaks TOML is never auto-discovered;
opt in by passing `--gitleaks-config PATH`.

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

**`patterns`** entries are merged with the built-in patterns. An entry whose `id` matches a built-in pattern replaces that built-in definition.

| Key | Required | Description |
| ------ | ---------- | ------------- |
| `display_name` | No | Human-readable name shown in the output (defaults to `id`) |
| `entropy` | No | Minimum Shannon entropy; `0` disables the check |
| `id` | Yes | Unique pattern identifier |
| `keywords` | No | Literal strings used as a case-insensitive pre-filter; the regex is only evaluated when the content contains at least one of them |
| `min_length` | No | Minimum byte length; `0` disables the check |
| `regex` | Yes | Go (RE2) regular expression used for detection |
| `secret_group` | No | Capture group; `0` uses the full match |
| `stopwords` | No | Substrings that exclude the captured value |
| `token_type` | No | Token type reported in the output, and matched against the organization's pattern configuration when `--pattern-config` is used |

`entropy` measures bits per character of the captured value. `secret_group`
also determines the starting column; a group named `secret` takes precedence.
`stopwords` are literal substrings matched case-insensitively.

**`allowlist`** entries suppress findings. A finding is suppressed if any single entry matches.

| Key | Match target | Description |
| ------ | -------------- | ------------- |
| `commits` | Commit SHA | Full SHA, exact match |
| `path_regexes` | Matched secret and file path | Both a file path glob or substring and Go (RE2) value regex must match |
| `paths` | File path | Glob pattern (`filepath.Match`) or substring match |
| `regexes` | Matched secret | Go (RE2) regular expressions evaluated against the matched text |
| `stopwords` | Matched line | Literal substrings; the whole line containing the match is checked |

Independently of the configuration, a few well-known dummy credentials are always suppressed by exact value: the AWS documentation sample access keys (for example `AKIAIOSFODNN7EXAMPLE`) and the placeholder GitHub token `ghp_invalidinvalidinvalidinvalidinvalid00` used by coding agents. Similar-looking values are still reported.

### Opt in to Gitleaks TOML custom rules

Pass `--gitleaks-config` to load a Gitleaks TOML file explicitly. For example:

```toml
title = "Fixture custom rules"

[[rules]]
id = "fixture_service_token"
description = "Fixture Service Token"
regex = '''fixture_token_[A-Z0-9]{12}'''
keywords = ["fixture_token_"]
```

```sh
gh secure-kit secret-scanning local check --gitleaks-config .gitleaks.toml
```

The supported subset is limited to the optional top-level `title` and
`[[rules]]` fields `id`, `description`, `regex`, and `keywords`. `description`
becomes the displayed name; the rule ID is also used as its token type. Rules
are merged with built-ins and any YAML rules. If both configs define the same
ID, Gitleaks TOML wins; the YAML allowlist remains active. If `--config` is
omitted, the usual YAML auto-discovery still occurs even when TOML is supplied.
No Gitleaks standard rules are loaded.

All other TOML fields are rejected with a diagnostic naming the unsupported
item instead of being ignored. In particular, rule/global `allowlist` or
`allowlists`, `secretGroup`, `entropy`, and `[extend]` (including
`useDefault`) are not supported. Other unsupported rule options such as
`path`, `tags`, and `stopwords` are rejected too. Go's RE2 regular-expression
syntax is used, so patterns relying on syntax or matching behavior unavailable
in RE2 are not compatible. Detection behavior and results are not guaranteed
to match Gitleaks exactly. `.gitleaksignore` and Gitleaks baseline files are
not read.

### Suppress findings with source comments

`secret-scanning local check`, its git hooks, and `secret-scanning verify` can
ignore findings on lines annotated with a line comment. Both directives are
disabled by default and must be enabled explicitly:

- `--allow-comments` honors `secure-kit:allow <pattern-id>`, which ignores only
  findings of that pattern (as listed by `secret-scanning local patterns`).
  Exactly one pattern ID is accepted; text after it, such as a reason, is ignored.
- `--allow-gitleaks-comments` honors Gitleaks' `gitleaks:allow`, which ignores
  every finding on the line.

```go
var fixtureToken = "..." // secure-kit:allow github_personal_access_token test fixture
var legacyFixture = "..." // gitleaks:allow
```

The directive must start the comment body (after optional whitespace) and is
case-sensitive; `gitleaks:allowed` or a directive later in the comment is not
recognized. Only a line comment on the line where the finding starts applies;
comments on the previous line and block comments are ignored. The detected
value must appear literally on that line, so findings from decoded or escaped
values are not suppressed. Directives are
recognized only in real comments of the following files, whose content is
parsed so that markers inside strings, heredocs, or block scalars do not count:

| Format | Files | Comment |
| ------ | ----- | ------- |
| Go | `*.go` | `//` |
| JSON with comments | `*.jsonc` | `//` |
| Python | `*.py` | `#` |
| Shell | `*.sh`, `*.bash`, extensionless files with a `sh`/`bash`/`dash`/`ash` shebang | `#` |
| TOML | `*.toml` | `#` |
| YAML | `*.yml`, `*.yaml` | `#` |

Files that cannot be parsed, other formats, and partial content (such as a
diff hunk read through the GitHub API when the full file is unavailable) are
scanned without suppression. Anyone who can commit such a comment can exempt a
line from the scan, so enable these flags only where that is acceptable, and
prefer the [configuration allowlist](#local-secret-scanning-configuration-file)
for repository-wide exceptions.

## Repository Security Feature Toggles

### Disable automated security fixes for a repository

```sh
gh secure-kit repo automated-security-fixes disable [--owner <org>] [--repo <owner/repo>]
```

Disable automated security fixes for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Disable private vulnerability reporting for a repository

```sh
gh secure-kit repo private-vulnerability-reporting disable [--owner <org>] [--repo <owner/repo>]
```

Disable private vulnerability reporting for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Disable vulnerability alerts for a repository

```sh
gh secure-kit repo vulnerability-alerts disable [--owner <org>] [--repo <owner/repo>]
```

Disable vulnerability alerts for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable automated security fixes for a repository

```sh
gh secure-kit repo automated-security-fixes enable [--owner <org>] [--repo <owner/repo>]
```

Enable automated security fixes for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable private vulnerability reporting for a repository

```sh
gh secure-kit repo private-vulnerability-reporting enable [--owner <org>] [--repo <owner/repo>]
```

Enable private vulnerability reporting for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Enable vulnerability alerts for a repository

```sh
gh secure-kit repo vulnerability-alerts enable [--owner <org>] [--repo <owner/repo>]
```

Enable vulnerability alerts for a repository.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |
| `--repo` | `-R` | | The repository in the format 'owner/repo' (optional) |

### Get the status of automated security fixes for a repository

```sh
gh secure-kit repo automated-security-fixes status [flags]
```

Get the status of automated security fixes for a repository, including whether
it is enabled and paused. Output defaults to a field/value table.
Use `--format json` or `--format markdown` (`md` is an alias) to change the format.
`--jq` and `--template` require `--format json`.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | `""` | JSON jq filter (JSON only) |
| `--owner` | `-o` | `""` | Organization name (optional) |
| `--repo` | `-R` | `""` | Repository: owner/repo (optional) |
| `--template` | `-t` | `""` | JSON Go template (JSON only) |

### Get the status of private vulnerability reporting for a repository

```sh
gh secure-kit repo private-vulnerability-reporting status [flags]
```

Get the status of private vulnerability reporting for a repository.
Output defaults to a field/value table.
Use `--format json` or `--format markdown` (`md` is an alias) to change the format.
`--jq` and `--template` require `--format json`.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | `""` | JSON jq filter (JSON only) |
| `--owner` | `-o` | `""` | Organization name (optional) |
| `--repo` | `-R` | `""` | Repository: owner/repo (optional) |
| `--template` | `-t` | `""` | JSON Go template (JSON only) |

### Get the status of vulnerability alerts for a repository

```sh
gh secure-kit repo vulnerability-alerts status [flags]
```

Get the status of vulnerability alerts for a repository.
Output defaults to a field/value table.
Use `--format json` or `--format markdown` (`md` is an alias) to change the format.
`--jq` and `--template` require `--format json`.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | `""` | JSON jq filter (JSON only) |
| `--owner` | `-o` | `""` | Organization name (optional) |
| `--repo` | `-R` | `""` | Repository: owner/repo (optional) |
| `--template` | `-t` | `""` | JSON Go template (JSON only) |

## Advanced Security

### Disable GitHub Advanced Security for an organization

```sh
gh secure-kit advanced-security disable --owner <org>
```

Disable GitHub Advanced Security for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

### Enable GitHub Advanced Security for an organization

```sh
gh secure-kit advanced-security enable --owner <org>
```

Enable GitHub Advanced Security for all eligible repositories in an organization.

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--owner` | `-o` | | The organization name (optional) |

## Audit Log

### Detect credential-related operations in the organization audit log

```sh
gh secure-kit audit-log credentials [flags]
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

# Repository and environment secret changes
gh secure-kit audit-log credentials --owner my-org --category secret --since 7d
```

**Flags:**

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--category` | `-c` | all | Categories to detect: {ssh\|pat\|sso-credential\|oauth-app\|github-app\|secret} |
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--since` | | | Only include entries at or after this time (RFC3339, YYYY-MM-DD, or period like 7d) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--until` | | | Only include entries at or before this time (RFC3339, YYYY-MM-DD, or period like 7d) |

## Recommended

Checks and applies a catalog of GitHub security best-practice recommendations, inspired by [microsoft/ghqr](https://github.com/microsoft/ghqr). See [docs/rules](docs/rules/README.md) for detailed, per-rule documentation similar to [ShellCheck's wiki](https://www.shellcheck.net/wiki/).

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
[docs/rules/README.md](docs/rules/README.md).

```yaml
ignore:
- GSK101 # Dependabot alerts not enabled
- GSK102 # Dependabot enabled but no dependabot.yml found
- GSK131: # Branch protection can be bypassed
  - release-bot-.*
  - legacy ruleset
```

### Check a repository or organization against recommended settings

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
field otherwise. Use `--format markdown` to render results as a Markdown table
with padded columns and alignment separators. Cell line breaks become `<br>`;
HTML, backslashes, and pipes are escaped:

```sh
gh secure-kit recommended check --format markdown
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

### Apply fixes for failing recommendations

```sh
gh secure-kit recommended apply --repo <owner/repo> [flags]
gh secure-kit recommended apply --owner <org> [flags]
```

Evaluate recommended GitHub security settings and apply the fix for every failing rule that supports automated remediation. Use `--repo` to fix a single repository, or `--owner` to fix an organization. `--repo` and `--owner` are mutually exclusive; if neither is given, the current repository is used. Output includes only fixes that were applied, fixes that would be applied with `--dryrun`, and failed fix attempts; run `recommended check` to see the full list of findings. Use `--dryrun` to report the fixes that would be applied, without changing anything. Branch-protection fixes create or update the repository-owned `gh-secure-kit/branch-protection` ruleset. GSK110 requires pull requests before merging; each additional selected rule adds only its own requirement. If only one repository member exists, the one-approval rule uses a separate review Ruleset with the owner exempted as a bypass actor. GSK116 remains manual because required check names cannot be inferred. Refuses to run when `--read-only` is set, unless `--dryrun` is also given.

Results include the same settings links as `recommended check` in the
`Settings URL` column and the optional JSON `settings_url` field. Use
`--format markdown` to render results as a Markdown table:

```sh
gh secure-kit recommended apply --dryrun --format markdown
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

### Generate an ignore configuration from current recommendations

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

### List the catalog of recommended rules

```sh
gh secure-kit recommended list [flags]
```

List the catalog of recommended GitHub security rules, with their severity,
scope, category, and whether they can be automatically fixed. Use
`--format markdown` to render the catalog as a Markdown table:

```sh
gh secure-kit recommended list --format markdown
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

### Show detailed documentation for a rule

```sh
gh secure-kit recommended explain <ID>
```

Show detailed documentation for a recommended rule, similar to `shellcheck --wiki`.
