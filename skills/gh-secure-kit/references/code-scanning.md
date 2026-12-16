# Code Scanning

## Contents

- [Code Scanning](#code-scanning)
  - [List code scanning alerts (gh secure-kit code-scanning alerts list)](#list-code-scanning-alerts-gh-secure-kit-code-scanning-alerts-list)
  - [Get a code scanning alert (gh secure-kit code-scanning alerts get)](#get-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-get)
  - [List instances of a code scanning alert (gh secure-kit code-scanning alerts instances)](#list-instances-of-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-instances)
  - [Update a code scanning alert (gh secure-kit code-scanning alerts update)](#update-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-update)
  - [Get the autofix status for a code scanning alert (gh secure-kit code-scanning alerts autofix get)](#get-the-autofix-status-for-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-autofix-get)
  - [Create an autofix for a code scanning alert (gh secure-kit code-scanning alerts autofix create)](#create-an-autofix-for-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-autofix-create)
  - [Commit an autofix for a code scanning alert (gh secure-kit code-scanning alerts autofix commit)](#commit-an-autofix-for-a-code-scanning-alert-gh-secure-kit-code-scanning-alerts-autofix-commit)
  - [List code scanning analyses (gh secure-kit code-scanning analyses list)](#list-code-scanning-analyses-gh-secure-kit-code-scanning-analyses-list)
  - [Get a code scanning analysis (gh secure-kit code-scanning analyses get)](#get-a-code-scanning-analysis-gh-secure-kit-code-scanning-analyses-get)
  - [Delete a code scanning analysis (gh secure-kit code-scanning analyses delete)](#delete-a-code-scanning-analysis-gh-secure-kit-code-scanning-analyses-delete)
  - [List CodeQL databases (gh secure-kit code-scanning codeql list)](#list-codeql-databases-gh-secure-kit-code-scanning-codeql-list)
  - [Get a CodeQL database (gh secure-kit code-scanning codeql get)](#get-a-codeql-database-gh-secure-kit-code-scanning-codeql-get)
  - [Delete a CodeQL database (gh secure-kit code-scanning codeql delete)](#delete-a-codeql-database-gh-secure-kit-code-scanning-codeql-delete)
  - [Create a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses create)](#create-a-codeql-variant-analysis-gh-secure-kit-code-scanning-codeql-variant-analyses-create)
  - [Get the summary of a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses get)](#get-the-summary-of-a-codeql-variant-analysis-gh-secure-kit-code-scanning-codeql-variant-analyses-get)
  - [Get the analysis status of a repository in a CodeQL variant analysis (gh secure-kit code-scanning codeql variant-analyses repo-status)](#get-the-analysis-status-of-a-repository-in-a-codeql-variant-analysis-gh-secure-kit-code-scanning-codeql-variant-analyses-repo-status)
  - [Get information about a SARIF upload (gh secure-kit code-scanning sarif get)](#get-information-about-a-sarif-upload-gh-secure-kit-code-scanning-sarif-get)
  - [Upload SARIF data (gh secure-kit code-scanning sarif upload)](#upload-sarif-data-gh-secure-kit-code-scanning-sarif-upload)
  - [Disable code scanning default setup for an organization (gh secure-kit code-scanning default-setup disable)](#disable-code-scanning-default-setup-for-an-organization-gh-secure-kit-code-scanning-default-setup-disable)
  - [Enable code scanning default setup for an organization (gh secure-kit code-scanning default-setup enable)](#enable-code-scanning-default-setup-for-an-organization-gh-secure-kit-code-scanning-default-setup-enable)
  - [Get a code scanning default setup configuration (gh secure-kit code-scanning default-setup get)](#get-a-code-scanning-default-setup-configuration-gh-secure-kit-code-scanning-default-setup-get)
  - [Update a code scanning default setup configuration (gh secure-kit code-scanning default-setup update)](#update-a-code-scanning-default-setup-configuration-gh-secure-kit-code-scanning-default-setup-update)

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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--languages` | | | CodeQL languages to be analyzed (comma-separated, defaults to auto-detected languages) |
| `--query-suite` | | `""` | CodeQL query suite to be used {default\|extended} |
| `--repo` | `-R` | `""` | The repository in the format 'owner/repo' |
| `--state` | | | The desired state of code scanning default setup (required) {configured\|not-configured} |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
