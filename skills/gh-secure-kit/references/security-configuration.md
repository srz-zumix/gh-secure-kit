# Security Configuration and Audit

## Contents

- [Code Quality](#code-quality)
  - [Get code quality setup configuration (gh secure-kit code-quality setup get)](#get-code-quality-setup-configuration-gh-secure-kit-code-quality-setup-get)
  - [Update code quality setup configuration (gh secure-kit code-quality setup update)](#update-code-quality-setup-configuration-gh-secure-kit-code-quality-setup-update)
- [Code Security](#code-security)
  - [List code security configurations (gh secure-kit code-security configurations list)](#list-code-security-configurations-gh-secure-kit-code-security-configurations-list)
  - [Get a code security configuration (gh secure-kit code-security configurations get)](#get-a-code-security-configuration-gh-secure-kit-code-security-configurations-get)
  - [Create a code security configuration (gh secure-kit code-security configurations create)](#create-a-code-security-configuration-gh-secure-kit-code-security-configurations-create)
  - [Update a code security configuration (gh secure-kit code-security configurations update)](#update-a-code-security-configuration-gh-secure-kit-code-security-configurations-update)
  - [Delete a code security configuration (gh secure-kit code-security configurations delete)](#delete-a-code-security-configuration-gh-secure-kit-code-security-configurations-delete)
  - [Attach a configuration to repositories (gh secure-kit code-security configurations attach)](#attach-a-configuration-to-repositories-gh-secure-kit-code-security-configurations-attach)
  - [Detach configurations from repositories (gh secure-kit code-security configurations detach)](#detach-configurations-from-repositories-gh-secure-kit-code-security-configurations-detach)
  - [List default code security configurations (gh secure-kit code-security configurations defaults)](#list-default-code-security-configurations-gh-secure-kit-code-security-configurations-defaults)
  - [Set a code security configuration as default (gh secure-kit code-security configurations set-default)](#set-a-code-security-configuration-as-default-gh-secure-kit-code-security-configurations-set-default)
  - [List repositories attached to a configuration (gh secure-kit code-security configurations repositories)](#list-repositories-attached-to-a-configuration-gh-secure-kit-code-security-configurations-repositories)
  - [Get the configuration attached to a repository (gh secure-kit code-security configurations repo-config)](#get-the-configuration-attached-to-a-repository-gh-secure-kit-code-security-configurations-repo-config)
- [Repository Security Feature Toggles](#repository-security-feature-toggles)
  - [Disable automated security fixes for a repository (gh secure-kit repo automated-security-fixes disable)](#disable-automated-security-fixes-for-a-repository-gh-secure-kit-repo-automated-security-fixes-disable)
  - [Disable private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting disable)](#disable-private-vulnerability-reporting-for-a-repository-gh-secure-kit-repo-private-vulnerability-reporting-disable)
  - [Disable vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts disable)](#disable-vulnerability-alerts-for-a-repository-gh-secure-kit-repo-vulnerability-alerts-disable)
  - [Enable automated security fixes for a repository (gh secure-kit repo automated-security-fixes enable)](#enable-automated-security-fixes-for-a-repository-gh-secure-kit-repo-automated-security-fixes-enable)
  - [Enable private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting enable)](#enable-private-vulnerability-reporting-for-a-repository-gh-secure-kit-repo-private-vulnerability-reporting-enable)
  - [Enable vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts enable)](#enable-vulnerability-alerts-for-a-repository-gh-secure-kit-repo-vulnerability-alerts-enable)
  - [Get the status of automated security fixes for a repository (gh secure-kit repo automated-security-fixes status)](#get-the-status-of-automated-security-fixes-for-a-repository-gh-secure-kit-repo-automated-security-fixes-status)
  - [Get the status of private vulnerability reporting for a repository (gh secure-kit repo private-vulnerability-reporting status)](#get-the-status-of-private-vulnerability-reporting-for-a-repository-gh-secure-kit-repo-private-vulnerability-reporting-status)
  - [Get the status of vulnerability alerts for a repository (gh secure-kit repo vulnerability-alerts status)](#get-the-status-of-vulnerability-alerts-for-a-repository-gh-secure-kit-repo-vulnerability-alerts-status)
- [Advanced Security](#advanced-security)
  - [Disable GitHub Advanced Security for an organization (gh secure-kit advanced-security disable)](#disable-github-advanced-security-for-an-organization-gh-secure-kit-advanced-security-disable)
  - [Enable GitHub Advanced Security for an organization (gh secure-kit advanced-security enable)](#enable-github-advanced-security-for-an-organization-gh-secure-kit-advanced-security-enable)
- [Audit Log](#audit-log)
  - [Detect credential-related operations in the organization audit log (gh secure-kit audit-log credentials)](#detect-credential-related-operations-in-the-organization-audit-log-gh-secure-kit-audit-log-credentials)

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
## Code Security

Use `--format markdown` (or `--format md`) for Markdown tables with `list`,
`defaults`, and `repositories`, and fenced details with `get`, `create`,
`update`, `set-default`, and `repo-config`. The default is text; `--jq` and
`--template` require `--format json`.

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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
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
| `--format` | | `""` | Format: json/markdown/md; default: text |
| `--jq` | `-q` | | Filter JSON output using a jq expression |
| `--owner` | `-o` | | The organization name (optional) |
| `--since` | | | Only include entries at or after this time (RFC3339, YYYY-MM-DD, or period like 7d) |
| `--template` | `-t` | | Format JSON output using a Go template; see "gh help formatting" |
| `--until` | | | Only include entries at or before this time (RFC3339, YYYY-MM-DD, or period like 7d) |
