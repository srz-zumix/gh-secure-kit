# Dependabot and Security Advisories

## Contents

- [Dependabot](#dependabot)
  - [List Dependabot alerts (gh secure-kit dependabot alerts list)](#list-dependabot-alerts-gh-secure-kit-dependabot-alerts-list)
  - [Get a Dependabot alert (gh secure-kit dependabot alerts get)](#get-a-dependabot-alert-gh-secure-kit-dependabot-alerts-get)
  - [Update a Dependabot alert (gh secure-kit dependabot alerts update)](#update-a-dependabot-alert-gh-secure-kit-dependabot-alerts-update)
  - [List Dependabot accessible repositories (gh secure-kit dependabot repository-access list)](#list-dependabot-accessible-repositories-gh-secure-kit-dependabot-repository-access-list)
  - [Set Dependabot default repository access level (gh secure-kit dependabot repository-access set-default-level)](#set-dependabot-default-repository-access-level-gh-secure-kit-dependabot-repository-access-set-default-level)
  - [Update Dependabot repository access list (gh secure-kit dependabot repository-access update)](#update-dependabot-repository-access-list-gh-secure-kit-dependabot-repository-access-update)
  - [Disable Dependabot alerts for an organization (gh secure-kit dependabot alerts disable)](#disable-dependabot-alerts-for-an-organization-gh-secure-kit-dependabot-alerts-disable)
  - [Enable Dependabot alerts for an organization (gh secure-kit dependabot alerts enable)](#enable-dependabot-alerts-for-an-organization-gh-secure-kit-dependabot-alerts-enable)
  - [Disable Dependabot security updates for an organization (gh secure-kit dependabot security-updates disable)](#disable-dependabot-security-updates-for-an-organization-gh-secure-kit-dependabot-security-updates-disable)
  - [Enable Dependabot security updates for an organization (gh secure-kit dependabot security-updates enable)](#enable-dependabot-security-updates-for-an-organization-gh-secure-kit-dependabot-security-updates-enable)
- [Security Advisories](#security-advisories)
  - [Create temporary private fork (gh secure-kit security-advisories create-fork)](#create-temporary-private-fork-gh-secure-kit-security-advisories-create-fork)
  - [Create security advisory (gh secure-kit security-advisories create)](#create-security-advisory-gh-secure-kit-security-advisories-create)
  - [Get global security advisory (gh secure-kit security-advisories global get)](#get-global-security-advisory-gh-secure-kit-security-advisories-global-get)
  - [Get security advisory (gh secure-kit security-advisories get)](#get-security-advisory-gh-secure-kit-security-advisories-get)
  - [List global security advisories (gh secure-kit security-advisories global list)](#list-global-security-advisories-gh-secure-kit-security-advisories-global-list)
  - [List security advisories (gh secure-kit security-advisories list)](#list-security-advisories-gh-secure-kit-security-advisories-list)
  - [Report vulnerability in a repository (gh secure-kit security-advisories report)](#report-vulnerability-in-a-repository-gh-secure-kit-security-advisories-report)
  - [Request CVE for security advisory (gh secure-kit security-advisories request-cve)](#request-cve-for-security-advisory-gh-secure-kit-security-advisories-request-cve)
  - [Update security advisory (gh secure-kit security-advisories update)](#update-security-advisory-gh-secure-kit-security-advisories-update)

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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
## Security Advisories

Use `--format markdown` (or `--format md`) for a Markdown table with `list` and
`global list`, or fenced details with `create`, `get`, `global get`, `report`, and
`update`. The default is text; `--jq` and `--template` require `--format json`.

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
