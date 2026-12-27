# Secret Scanning URLs and History

## Contents

- [Commands](#commands)
  - [Get secret scanning scan history for a repository (gh secure-kit secret-scanning scan-history)](#get-secret-scanning-scan-history-for-a-repository-gh-secure-kit-secret-scanning-scan-history)
  - [Scan GitHub blob and Secret Scanning alert URLs](#scan-github-blob-and-secret-scanning-alert-urls)

## Commands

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
`url`). Results default to a plain-text table. Use `--format markdown` (`md` is
an alias) for a Markdown table, or `--format json` or `--format jsonl` for
machine-readable output. The selected format also applies to `--output`.

Commit page URLs (`/commit/<sha>`) are not accepted and are reported as
`invalid_input`; specify each file as a blob URL such as
`https://github.com/OWNER/REPO/blob/<commit-sha>/<path>` instead.

Blob refs must resolve uniquely; ambiguous refs, including branch/tag
conflicts, are rejected. A blob URL line anchor or alert location selects an
inclusive range; `--context` (default: `0`) adds surrounding lines.
`--whole-file` (default: `false`) scans the complete file. `--allow-comments`
and `--allow-gitleaks-comments` (both default: `false`) ignore findings on lines
of the fetched file annotated with `secure-kit:allow <pattern-id>` or
`gitleaks:allow` line comments; see the Local secret scanning guide for the
supported formats. Alert locations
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

See [shared secret detection](./local-secret-scanning.md#shared-secret-detection) for supported formats.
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
Detected credentials are used in authentication headers (Slack webhook URLs as the request URL), not uploaded as scan
contents. Use it to triage leaked credentials: it confirms whether a detected credential
is still live and, for GitHub tokens, which account owns it, so the credential can
be revoked. This is the same kind of check GitHub secret scanning validity checks
perform; each credential is sent only to the provider that issued it, using
read-only requests.
The command prints actual verification
destinations to stderr before checking tokens. JWT expiry checks are offline.
Verification network failures are `unknown`, not `inactive`; unsupported
patterns are `unsupported`. Non-401 HTTP responses cannot produce `inactive`
except when a Slack webhook returns `no_service`, `no_active_hooks`,
`invalid_token`, `no_team`, or `team_disabled`.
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
| `--format` | | `"table"` | Output: `table`, `json`, `jsonl`, `markdown`, or `md` |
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
