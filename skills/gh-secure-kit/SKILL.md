---
name: gh-secure-kit
description: Use whenever users need help with gh-secure-kit for GitHub Actions workflow linting or dependency inventories, secret scanning (local content, Copilot logs, GitHub alerts, URLs, and Actions logs), Dependabot and code scanning, security configuration, audit logs, or recommended security checks and fixes.
---

# gh-secure-kit

Use this skill to choose the `gh secure-kit` workflow that matches the user's goal. The detailed command examples, flags, and behavior are split into focused guides; read only the guide or guides needed for the request.

## Setup

Install the GitHub CLI extension and authenticate with `gh` before using its commands:

```sh
gh extension install srz-zumix/gh-secure-kit
gh auth status
```

## Choose a workflow

| User goal | Read this guide |
| --- | --- |
| Lint workflows or inspect Actions, SBOM packages, submodules, or Unity dependencies | [Workflow analysis and dependency inventory](references/workflows-and-dependencies.md) |
| Manage Dependabot alerts/access or repository security advisories | [Dependabot and security advisories](references/dependabot-and-advisories.md) |
| Inspect CodeQL databases, code scanning alerts, analyses, or SARIF | [Code scanning](references/code-scanning.md) |
| Configure GitHub security features or inspect credential-related audit events | [Security configuration and audit](references/security-configuration.md) |
| Manage GitHub secret-scanning alerts, push protection, Actions logs, or dangling commits | [GitHub-side secret scanning](references/github-secret-scanning.md) |
| Scan local Git content or Copilot logs, or manage local patterns and hooks | [Local secret scanning](references/local-secret-scanning.md) |
| Scan GitHub blob or alert URLs, or inspect scan history | [Secret scanning URLs and history](references/secret-scanning-urls-and-history.md) |
| Check, apply, or document recommended security settings | [Recommended security settings](references/recommended-settings.md) |

When a request spans multiple goals, read each applicable guide. Command availability and flags may differ by extension version; consult `gh secure-kit <command> --help` when the installed version is authoritative.

For opt-in Gitleaks TOML custom rules, use `--gitleaks-config` with the local
secret scanning commands and read the Local secret scanning guide for supported
fields, merge behavior, and compatibility limits. To honor
`secure-kit:allow <pattern-id>` or `gitleaks:allow` line comments, pass the
opt-in `--allow-comments` or `--allow-gitleaks-comments` flags (hooks:
`--hook-allow-comments`, `--hook-allow-gitleaks-comments`).

Use `--format markdown` (alias `md`) for shareable tables or fenced details and
findings on supported commands. Use JSON for structured processing; `--jq`
and `--template`, where available, require `--format json`.
