# GitHub-side Secret Scanning

## Contents

- [Secret Scanning](#secret-scanning)
  - [Disable secret scanning for an organization (gh secure-kit secret-scanning disable)](#disable-secret-scanning-for-an-organization-gh-secure-kit-secret-scanning-disable)
  - [Enable secret scanning for an organization (gh secure-kit secret-scanning enable)](#enable-secret-scanning-for-an-organization-gh-secure-kit-secret-scanning-enable)
  - [List secret scanning alerts (gh secure-kit secret-scanning alerts list)](#list-secret-scanning-alerts-gh-secure-kit-secret-scanning-alerts-list)
  - [Get a secret scanning alert (gh secure-kit secret-scanning alerts get)](#get-a-secret-scanning-alert-gh-secure-kit-secret-scanning-alerts-get)
  - [List locations for a secret scanning alert (gh secure-kit secret-scanning alerts locations)](#list-locations-for-a-secret-scanning-alert-gh-secure-kit-secret-scanning-alerts-locations)
  - [Update a secret scanning alert (gh secure-kit secret-scanning alerts update)](#update-a-secret-scanning-alert-gh-secure-kit-secret-scanning-alerts-update)
  - [Disable secret scanning push protection for an organization (gh secure-kit secret-scanning push-protection disable)](#disable-secret-scanning-push-protection-for-an-organization-gh-secure-kit-secret-scanning-push-protection-disable)
  - [Enable secret scanning push protection for an organization (gh secure-kit secret-scanning push-protection enable)](#enable-secret-scanning-push-protection-for-an-organization-gh-secure-kit-secret-scanning-push-protection-enable)
  - [List secret scanning push protection pattern configurations (gh secure-kit secret-scanning push-protection list)](#list-secret-scanning-push-protection-pattern-configurations-gh-secure-kit-secret-scanning-push-protection-list)
  - [Update secret scanning push protection pattern configurations (gh secure-kit secret-scanning push-protection update)](#update-secret-scanning-push-protection-pattern-configurations-gh-secure-kit-secret-scanning-push-protection-update)
  - [Scan GitHub Actions job logs (gh secure-kit secret-scanning actions)](#scan-github-actions-job-logs-gh-secure-kit-secret-scanning-actions)
  - [Scan dangling commits for secrets (gh secure-kit secret-scanning dangling-commits)](#scan-dangling-commits-for-secrets-gh-secure-kit-secret-scanning-dangling-commits)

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
[local configuration](./local-secret-scanning.md#local-secret-scanning-configuration-file).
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

The API fallback reads changed blobs for [shared secret detection](./local-secret-scanning.md#shared-secret-detection).
Only added lines can produce text findings for commit diffs. Changed key
containers are whole-file findings.
