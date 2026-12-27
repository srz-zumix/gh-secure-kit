# Local Secret Scanning

## Contents

- [Local scan commands](#local-scan-commands)
  - [Scan local git content for secrets (gh secure-kit secret-scanning local check)](#scan-local-git-content-for-secrets-gh-secure-kit-secret-scanning-local-check)
  - [Scan GitHub Copilot session logs for secrets (gh secure-kit secret-scanning local copilot)](#scan-github-copilot-session-logs-for-secrets-gh-secure-kit-secret-scanning-local-copilot)
  - [List local secret scanning patterns (gh secure-kit secret-scanning local patterns)](#list-local-secret-scanning-patterns-gh-secure-kit-secret-scanning-local-patterns)
  - [Remove duplicate local secret scanning git hooks (gh secure-kit secret-scanning local hook dedupe)](#remove-duplicate-local-secret-scanning-git-hooks-gh-secure-kit-secret-scanning-local-hook-dedupe)
  - [Install git hooks that run local secret scanning (gh secure-kit secret-scanning local hook install)](#install-git-hooks-that-run-local-secret-scanning-gh-secure-kit-secret-scanning-local-hook-install)
  - [Show the local secret scanning git hook status (gh secure-kit secret-scanning local hook status)](#show-the-local-secret-scanning-git-hook-status-gh-secure-kit-secret-scanning-local-hook-status)
  - [Remove git hooks that run local secret scanning (gh secure-kit secret-scanning local hook uninstall)](#remove-git-hooks-that-run-local-secret-scanning-gh-secure-kit-secret-scanning-local-hook-uninstall)
  - [Shared secret detection](#shared-secret-detection)
  - [Local secret scanning configuration file](#local-secret-scanning-configuration-file)
  - [Suppress findings with source comments](#suppress-findings-with-source-comments)

## Local scan commands

### Scan local git content for secrets (gh secure-kit secret-scanning local check)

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
GitHub refresh tokens are unsupported. AWS Access Key IDs, Secret Access Keys,
and session tokens are detected independently; they are not paired, and
`--verify` does not send them to AWS. AWS findings therefore have
`unsupported` validity when verification is requested. To check credentials
under your control, select an AWS CLI profile explicitly and run
`aws sts get-caller-identity --profile <profile>`; this checks that profile,
not credentials discovered by the scan.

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

Scan GitHub Copilot session logs on this machine for secrets using built-in and user-defined patterns. By default the Copilot CLI session state (`cli-sessions`) and logs (`cli-logs`), and the VS Code chat sessions (`vscode-chat`) and Copilot Chat debug logs and transcripts (`vscode-debug`) are scanned; select a subset with `--source`. The Copilot CLI directory follows `COPILOT_HOME` (default `~/.copilot`) and VS Code is looked up under the user configuration directory (`Code/User`). Use `--path` to scan other directories or files instead (cannot be combined with `--source`), for example the logs of VS Code Insiders. JSON and JSON Lines files are decoded before scanning, so escaped values such as multi-line private keys are detected; the reported line is the line of the JSON(L) file. Use `--since` to skip files not modified recently and `--session` to keep only sessions whose ID starts with the given prefix. With `--show-secret` the full secret is printed; when this command is run by an agent, that output is recorded in the new session log.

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
[Suppress findings with source comments](#suppress-findings-with-source-comments).
Existing hooks are unchanged until reinstalled.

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
specified explicitly with `--config`. Gitleaks TOML is never auto-discovered;
pass `--gitleaks-config PATH` to opt in.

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

Independently of the configuration, a few well-known dummy credentials are always suppressed by exact value: the AWS documentation sample access keys (for example `AKIAIOSFODNN7EXAMPLE`) and the placeholder GitHub token `ghp_invalidinvalidinvalidinvalidinvalid00` used by coding agents. Similar-looking values are still reported. <!-- gitleaks:allow (documented placeholder token) -->

### Opt in to Gitleaks TOML custom rules

The explicit `--gitleaks-config` option accepts a limited TOML subset:

```toml
title = "Fixture custom rules"

[[rules]]
id = "fixture_service_token"
description = "Fixture Service Token"
regex = '''fixture_token_[A-Z0-9]{12}'''
keywords = ["fixture_token_"]
```

Only the optional top-level `title` and `[[rules]]` fields `id`, `description`,
`regex`, and `keywords` are supported. `description` becomes the displayed
name, and the rule ID is also used as its token type. TOML rules are merged
after YAML rules and built-ins, so a duplicate TOML ID overrides either one.
YAML auto-discovery still happens when `--config` is omitted, and its allowlist
continues to apply when both files are used. Gitleaks built-in rules are not
loaded.

Other fields are rejected with an error naming the unsupported item. This
includes `allowlist` and `allowlists` (global or per-rule), `secretGroup`,
`entropy`, `[extend]`/`useDefault`, and rule options such as `path`, `tags`, and
`stopwords`. Regular expressions use Go's RE2 syntax, so Gitleaks-specific
syntax or matching behavior may differ. This is not exact Gitleaks scan
compatibility. `.gitleaksignore` and Gitleaks baseline files are not supported.

### Suppress findings with source comments

`secret-scanning local check`, its git hooks, and `secret-scanning verify` can
ignore findings on lines annotated with a line comment. Both directives are
disabled by default (`false`) and must be enabled explicitly:

- `--allow-comments` honors `secure-kit:allow <pattern-id>`, which ignores only
  findings of that pattern (IDs as listed by `secret-scanning local patterns`).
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
recognized only in real comments of Go (`*.go`, `//`), JSON with comments
(`*.jsonc`, `//`), Python (`*.py`, `#`), shell (`*.sh`, `*.bash`, or
extensionless files with a `sh`/`bash`/`dash`/`ash` shebang, `#`), TOML
(`*.toml`, `#`), and YAML (`*.yml`, `*.yaml`, `#`) files. Markers inside
strings, heredocs, or block scalars do not count. Unparseable files, other
formats, and partial content (such as a diff hunk read through the GitHub API
when the full file is unavailable) are scanned without suppression. Anyone who
can commit such a comment can exempt a line, so enable these flags only where
that is acceptable and prefer the configuration allowlist for repository-wide
exceptions.
