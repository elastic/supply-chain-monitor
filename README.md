# Supply Chain Monitor

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Automated monitoring of **PyPI**, **npm** and **NuGet** packages for supply chain compromise. Polls the registries for new releases, diffs each release against its predecessor, and sends the diff to [Cursor Agent CLI](https://cursor.com/docs/cli/overview) (default) or the [Copilot SDK](https://github.com/github/copilot-sdk/tree/main/python) for review.

- **What is watched:** the top-N most downloaded PyPI and npm packages, plus your own [selected libraries](#selected-libraries) in any of the three ecosystems. NuGet covers selected packages only.
- **Alerts:** malicious findings go to Slack (`--slack`) and/or [e-mail](#e-mail-alerts) (`--mail`). With `--mail`, releases that could not be analyzed are also mailed, as a periodic digest.
- **Results:** every verdict, its analysis, and the (compressed) diff are stored in a [SQLite database](#results-database). A local [dashboard](#dashboard) lets you browse them and manage the selected libraries.

All three ecosystems are monitored by default. Use `--no-pypi`, `--no-npm` or `--no-nuget` to disable one.

**Ready to run?** Follow the [user guide](USER_GUIDE.md) to try a NuGet diff, start a watchlist, and review results and alerts.

## How It Works

Each ecosystem runs its own polling thread but shares the analysis, storage and alerting pipeline. The diagram shows PyPI and npm; the [NuGet](#nuget) thread works the same way after detection.

```
         ┌─── PyPI ──────────────────────┐   ┌─── npm ───────────────────────┐
         │                               │   │                               │
         │ changelog_since_serial()      │   │ CouchDB _changes feed         │
         │       │                       │   │       │                       │
         │       ▼                       │   │       ▼                       │
         │  ┌────────────┐               │   │  ┌────────────┐               │
         │  │ All PyPI   │─┐             │   │  │ All npm    │─┐             │
         │  │ events     │ │             │   │  │ changes    │ │             │
         │  └────────────┘ ▼             │   │  └────────────┘ ▼             │
         │ hugovk + selected ► Watchlist │   │ counts + selected ► Watchlist │
         │       │                       │   │       │                       │
         │ "new release" events only     │   │ new versions since last epoch │
         └───────────────┬───────────────┘   └───────────────┬───────────────┘
                         │                                   │
                         ▼                                   ▼
               ┌───────────────────┐               ┌───────────────────┐
               │ Download old + new│               │ Download old + new│
               │ (sdist + wheel)   │               │ (tarball)         │
               └───────────────────┘               └───────────────────┘
                         │                                   │
                         └─────────────────┬─────────────────┘
                                           ▼
                                   ┌───────────────┐
                                   │ Unified diff  │
                                   │ report (.md)  │
                                   └───────┬───────┘
                                           ▼
                                   ┌───────────────┐  ◄── LLM analysis
                                   │ Cursor CLI or │      (diff review)
                                   │ Copilot SDK   │
                                   └───────┬───────┘
                                           │ verdict
                                           ▼
                                  ┌─────────────────┐     ┌────────────────┐
                                  │ SQLite results  │ ──► │ Dashboard      │
                                  │ data/monitor.db │     │ 127.0.0.1:8765 │
                                  └────────┬────────┘     └────────────────┘
                                           │
                     malicious ────────────┴──────────── error / unknown
                     │                                           │
                     ▼                                           ▼
           ┌─────────────────────┐                     ┌─────────────────────┐
           │ Slack + e-mail      │                     │ E-mail digest       │
           │ (immediately)       │                     │ (every 30 min)      │
           └─────────────────────┘                     └─────────────────────┘
```

Each release is analyzed and alerted at most once: a release that already has a final verdict (`benign`, `malicious`, `skipped`) in the database is not processed again, and each channel sends at most one successful notification per release and verdict. Releases that ended in `error` are retried when they are seen again, without repeating the e-mail.

### Detection Targets

The LLM analysis is prompted to look for:

- Obfuscated code (base64, exec, eval, XOR, encoded strings)
- Network calls to unexpected hosts
- File system writes to startup/persistence locations
- Process spawning and shell commands
- Steganography or data hiding in media files
- Credential and token exfiltration
- Typosquatting indicators
- npm lifecycle scripts (`preinstall`, `install`, `postinstall`)
- NuGet build-time code: MSBuild `.targets`/`.props` with `Exec` or inline tasks, `tools/install.ps1`/`init.ps1`, new analyzers or source generators
- NuGet decompiled C#: `[ModuleInitializer]`, `Process.Start`, `Assembly.Load(byte[])`, P/Invoke to `VirtualAlloc`/`CreateRemoteThread`, unexpected `HttpClient`/`WebClient` calls

## Prerequisites

- **Python 3.9+** — install runtime dependencies with `pip install -r requirements.txt` (stdlib covers most of the tool; `requests` is used for Slack uploads)
- **One review provider:** the standalone Cursor `agent` binary (default), or Copilot SDK with Python 3.11+ (below).
- **ilspycmd** (optional, NuGet only) — decompiles changed .NET assemblies to C# so the LLM can review code instead of byte counts: `dotnet tool install -g ilspycmd` (needs the .NET SDK). Without it, changed `.dll` files are compared by size and the report says so.

### Installing Cursor Agent CLI

**Windows (PowerShell):**
```powershell
irm 'https://cursor.com/install?win32=true' | iex
```

**macOS / Linux:**
```bash
curl https://cursor.com/install -fsS | bash
```

Verify with:
```bash
agent --version
```

You must be authenticated with Cursor (`agent login` or set `CURSOR_API_KEY`).

### Using Copilot instead

In the monitor's Python 3.11+ environment, run `python -m pip install -r requirements-copilot.txt`, then stage the matching runtime with `python -m copilot download-runtime`. Configure [Copilot authentication](https://github.com/github/copilot-sdk/blob/main/docs/auth/authenticate.md) in the monitor's launch environment using a supported token in `COPILOT_GITHUB_TOKEN`. The isolated runtime does not use your desktop keychain or normal CLI config. Run `python analyze_diff.py --check-copilot-auth` in that environment to check login and catalog access without sending a diff.

Run `python monitor.py --selected-only --dashboard --provider copilot`. Optional `--model MODEL_ID` selects a model accessible to that account; otherwise Copilot chooses its default. This applies to the automatic monitor and the dashboard it starts. Only the chosen provider receives the diff, without automatic fallback. See the [user guide](USER_GUIDE.md) for standalone mode and retrying an analysis.

### Slack Configuration

Place your Slack bot token in `etc/slack.json`:

```json
{
    "url": "https://hooks.slack.com/services/...",
    "bot_token": "xoxb-...",
    "channel": "C01XXXXXXXX"
}
```

The bot needs `chat:write` scope on the target channel. The `channel` field is the Slack channel ID where alerts are posted.

## Quick Start

```bash
# One-shot: analyze releases from the last ~10 minutes
python monitor.py --once

# Continuous: monitor top 1000 packages (both ecosystems), poll every 5 min
python monitor.py --top 1000 --interval 300

# Production: monitor top 15000, alert to Slack
python monitor.py --top 15000 --interval 300 --slack

# npm only, top 5000
python monitor.py --no-pypi --no-nuget --npm-top 5000

# PyPI only
python monitor.py --no-npm --no-nuget

# Only your selected libraries (etc/watchlist.json / dashboard), with e-mail and the dashboard
python monitor.py --selected-only --mail --dashboard

# Browse results without running the monitor
python dashboard.py
```

## Selected libraries

Besides the top-N rankings you can pick libraries to watch in any ecosystem: internal dependencies, packages below the top-N cut-off, or NuGet packages (NuGet has no top-N list). There are two ways to manage them, which can be combined:

1. **`etc/watchlist.json`** — copy [`etc/watchlist.example.json`](etc/watchlist.example.json) and list package names per ecosystem:

   ```json
   {
       "pypi": ["requests", "my-internal-lib"],
       "npm": ["axios", "@types/node"],
       "nuget": ["Newtonsoft.Json", "Serilog"]
   }
   ```

   The monitor re-reads the file within ~10 seconds of a change, without a restart. A file that fails to parse is logged and ignored, keeping the previous selection. Entries from the file show as "managed in file" in the dashboard and can only be removed by editing the file.

2. **Dashboard → Selected libraries** — add a package by ecosystem and name. The dashboard checks that it exists on the registry and stores its canonical name (e.g. `newtonsoft.json` → `Newtonsoft.Json`). These entries can be removed in the dashboard.

Selections are stored in the database and picked up by every poll cycle. Matching uses each registry's name rules (PyPI names are [PEP 503](https://peps.python.org/pep-0503/)-normalized, NuGet ids are case-insensitive). By default the monitor watches the top-N **plus** the selected libraries; `--selected-only` skips downloading the rankings and watches just your selection.

`etc/watchlist.json` is git-ignored because a list of internal package names can be sensitive; remove the line from `.gitignore` if you want to version it.

## NuGet

NuGet monitoring covers **selected packages only**. Every `--interval` seconds the monitor fetches each selected package's version list from the nuget.org flat-container API and processes versions it has not seen before:

- The **first** time a package is checked, its existing versions are stored as a baseline and nothing is analyzed, so selecting a package does not trigger an analysis of its whole history. Removing a package forgets its baseline.
- New versions are diffed against the previous version in [NuGet/SemVer order](https://learn.microsoft.com/nuget/concepts/package-versioning) (pre-releases before their release).
- `--once` instead reads the [NuGet catalog](https://learn.microsoft.com/nuget/api/catalog-resource) for selected packages published in the last ~10 minutes.

The `.nupkg` archives are diffed like other packages, with packaging noise removed (signature, `[Content_Types].xml`, `_rels/`, `.psmdcp`). Identical changes repeated across target frameworks (e.g. `lib/net8.0` and `lib/netstandard2.0`) are shown once. If [`ilspycmd`](#prerequisites) is installed, each changed assembly is decompiled and diffed as C# (`*.decompiled.cs` entries in the report); `--no-decompile` on `package_diff.py` turns this off.

## E-mail alerts

`--mail` sends e-mail over SMTP, independently of Slack:

- **Malicious** verdicts: one mail per release, sent immediately.
- **Error / unknown** verdicts (the release could not be analyzed, e.g. download or LLM failure): collected and sent as a single digest at most every `--mail-error-interval` seconds (default 1800), and when the monitor exits.

Copy [`etc/mail.example.json`](etc/mail.example.json) to `etc/mail.json` (git-ignored):

| Key | Meaning |
|-----|---------|
| `host`, `from`, `to` | Required. `to` is an address or a list of addresses |
| `security` | `starttls` (default, port 587), `ssl` (port 465) or `none` (port 25) |
| `port` | Overrides the default port for `security` |
| `username`, `password` | Optional SMTP login. The `SCM_SMTP_PASSWORD` environment variable takes precedence over `password` |
| `subject_prefix` | Default `[supply-chain-monitor]` |
| `dashboard_url` | If set (e.g. `http://127.0.0.1:8765`), mails link to the release in the dashboard |
| `timeout` | SMTP timeout in seconds (default 30) |

Check the settings with `python mailer.py --test`. An invalid config stops `monitor.py --mail` at startup. Every delivery attempt, including failures, is recorded in the database and shown in the dashboard; a failed malicious alert is retried if the release is analyzed again.

Mails quote the LLM analysis, which may contain attacker-controlled code and URLs. Do not open links from it.

## Results database

All results are stored in SQLite at `data/monitor.db` (git-ignored; change with `--db`). Per release it keeps the ecosystem, package, version, previous version, rank and selected flag, status (`processing`, `benign`, `malicious`, `unknown`, `error`, `skipped`), LLM analysis, error details, timing, and the diff report. Other tables hold the selected libraries, notification history, NuGet baselines and per-ecosystem poll health.

- Diffs are stored zlib-compressed, up to 5 MB per release (larger diffs are truncated with a note).
- Diffs of `benign` and `skipped` releases are dropped after `--retain-diffs-days` days (default 30; `0` keeps everything). Diffs of `malicious`, `unknown` and `error` releases and all verdict rows are kept.
- Releases left in `processing` by a killed monitor are marked as `error` on the next start.
- `--reanalyze` processes releases again even if they already have a verdict (alerts are still not repeated for the same verdict).

The database uses WAL mode, so the dashboard can read it while the monitor writes. You can also query it directly:

```bash
sqlite3 data/monitor.db "SELECT ecosystem, package, version, status FROM releases WHERE status = 'malicious'"
```

## Dashboard

A single-page web UI over the database:

- **Overview** — per-ecosystem counts by verdict (all time, last 24 h, last 7 days) and poll health (last poll, last error, stale if no poll for 30 minutes).
- **Releases** — filter by ecosystem, verdict, selected/top-N and package name; malicious releases are highlighted. Click a release for its analysis, error, notification history and diff. Refreshes every 30 seconds.
- **Library results** — search by ecosystem and library name, then choose a package to see only its recorded releases, newest detected first. Libraries with past results remain searchable even after removal from the watchlist.
- **Selected libraries** — add and remove [selected libraries](#selected-libraries), or choose **View results** for a library's history. A selected library with no recorded releases has an empty history.
- **Analysis → Run analysis** — choose a selected PyPI, npm or NuGet library and review the exact target and comparison versions. **Analyse** queues an immediate review without waiting for a poll. The default is newest by publication date, including prereleases; an older version can be chosen. Existing results open without a new model call unless you explicitly **Re-analyse**. The result and diff use the normal release history and alert pipeline.
- **Settings → Notifications** — save mail and Slack enable switches for this database. Saved values apply in standalone and integrated modes; an explicit `--mail` or `--slack` enables that channel for the current process. The dashboard never stores credentials in the preferences or serves them to the browser.

Run it standalone (`python dashboard.py [--db PATH] [--port 8765] [--watchlist PATH]`) or inside the monitor with `--dashboard` / `--dashboard-port`. Then open <http://127.0.0.1:8765/>. Both modes support manual runs; standalone does not poll registries for new releases. One manual analysis runs per database, with up to ten waiting. Unfinished jobs from a stopped instance are not replayed automatically. Stop older instances before upgrading; an existing database is migrated in place. See the [walkthrough](USER_GUIDE.md#4-run-an-analysis-now).

The dashboard binds to `127.0.0.1` only and has **no authentication**. Anyone with local access can initiate a model call or change alert settings. It rejects requests with a non-local `Host` header (DNS rebinding) and cross-site changes, and sends a strict Content-Security-Policy. To use it from another machine, use an SSH tunnel rather than exposing the port:

```bash
ssh -L 8765:127.0.0.1:8765 monitor-host
```

## Tests

```bash
python -m unittest discover -s tests -t .
```

The tests run offline (registries, SMTP, Slack and the LLM are faked) and use temporary databases.

## File Overview

| File | Purpose |
|------|---------|
| `monitor.py` | **Main orchestrator** — poll PyPI, npm and NuGet, diff, analyze, store, alert (parallel threads) |
| `pypi_monitor.py` | Standalone PyPI changelog poller (used for exploration) |
| `package_diff.py` | Download and diff two versions of any PyPI, npm or NuGet package |
| `analyze_diff.py` | Send a diff to the selected review provider and parse its verdict |
| `analysis_service.py`, `manual_jobs.py` | Shared analysis/notification service and manual job worker |
| `registry_versions.py` | Publication dates and comparison versions for manual previews |
| `nuget_registry.py` | NuGet version lists, version ordering and catalog reader |
| `watchlist.py` | Package name rules, top-N + selected watchlists, `etc/watchlist.json` sync, registry lookups |
| `db.py` | SQLite results database |
| `mailer.py` | SMTP alerts and error digests (`python mailer.py --test`) |
| `dashboard.py`, `web/` | Local results dashboard (HTTP server + static HTML/JS/CSS) |
| `top_pypi_packages.py` | Fetch and list top N PyPI packages by download count |
| `slack.py` | Slack API client (SendMessage, PostFile) |
| `etc/slack.json` | Slack bot credentials |
| `etc/mail.json` | SMTP settings (from `etc/mail.example.json`) |
| `etc/watchlist.json` | Selected libraries (from `etc/watchlist.example.json`) |
| `data/monitor.db` | Results database |
| `tests/` | Offline unit tests |
| `last_serial.yaml` | Persisted polling state (PyPI serial + npm sequence/epoch) |
| `logs/` | Daily log files (`monitor_YYYYMMDD.log`) |

## Usage Details

### monitor.py — Main Orchestrator

```
python monitor.py [OPTIONS]

Options:
  --top N          Number of top packages to watch per ecosystem (default: 15000)
  --interval SECS  Poll interval in seconds (default: 300)
  --once           Single pass over recent events, then exit
  --slack          Enable Slack alerts for malicious findings
  --provider NAME  Review provider: cursor (default) or copilot
  --copilot-max-parts N  Max Copilot requests per review (1–16; default 1).
                         Raise to allow multipart review of diffs over 512 KiB.
  --model MODEL    Override model (Cursor: composer-2-fast; Copilot: account default)
  --debug          Enable DEBUG logging

Selected libraries and results:
  --selected-only          Watch only the selected libraries (skip the top-N rankings)
  --watchlist PATH         Selected libraries file (default: etc/watchlist.json)
  --db PATH                SQLite results database (default: data/monitor.db)
  --retain-diffs-days N    Drop stored diffs of benign/skipped releases after N days;
                           malicious/unknown/error diffs are kept. 0 keeps all (default: 30)
  --reanalyze              Re-analyze releases that already have a verdict in the database

E-mail alerts:
  --mail                   E-mail malicious findings immediately and error/unknown verdicts as a digest
  --mail-config PATH       SMTP settings (default: etc/mail.json)
  --mail-error-interval S  Send the error/unknown digest at most every S seconds (default: 1800)

Dashboard:
  --dashboard              Also serve the results dashboard on 127.0.0.1 (not with --once)
  --dashboard-port PORT    Dashboard port (default: 8765)

PyPI options:
  --no-pypi        Disable PyPI monitoring
  --serial N       PyPI changelog serial to start from

npm options:
  --no-npm         Disable npm monitoring
  --npm-top N      Top N npm packages to watch (default: same as --top)
  --npm-seq N      npm replication sequence to start from

NuGet options:
  --no-nuget       Disable NuGet monitoring (NuGet covers selected packages only)
```

PyPI, npm and NuGet each run in their own polling thread. Polling state (PyPI serial, npm sequence + epoch) is persisted to `last_serial.yaml` so the monitor resumes where it left off after a restart; NuGet's known versions are kept in the database.

**PyPI pipeline:**
1. Loads the top N packages from the [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) dataset as a watchlist, plus the selected PyPI libraries (only the latter with `--selected-only`)
2. Connects to PyPI's XML-RPC API and gets the current serial number
3. Every `--interval` seconds, calls `changelog_since_serial()` — a single API call that returns all events since the last check
4. Filters for `"new release"` events matching the watchlist
5. For each new release: downloads old + new versions (sdist and wheel when both exist), diffs, analyzes via LLM, stores the result, and alerts if malicious

**npm pipeline:**
1. Loads the top N packages from the [download-counts](https://www.npmjs.com/package/download-counts) dataset (falls back to npm search API), plus the selected npm libraries
2. Reads the current CouchDB replication sequence from `replicate.npmjs.com`
3. Every `--interval` seconds, fetches the `_changes` feed for all registry changes since the last sequence
4. Filters changed packages against the watchlist and checks for versions published after the last poll epoch
5. For each new release: downloads old + new tarballs from the npm registry, diffs, analyzes via LLM, stores the result, and alerts if malicious

**NuGet pipeline:** see [NuGet](#nuget).

All output is logged to both the console and `logs/monitor_YYYYMMDD.log`.

### package_diff.py — Package Differ

```bash
# Compare two versions from PyPI
python package_diff.py requests 2.31.0 2.32.0

# Compare two versions from npm
python package_diff.py --npm express 4.18.2 4.19.0

# Compare two versions from nuget.org (decompiles changed assemblies if ilspycmd is installed)
python package_diff.py --nuget Newtonsoft.Json 13.0.2 13.0.3
python package_diff.py --nuget --no-decompile Serilog 4.0.0 4.0.1

# Save to file
python package_diff.py telnyx 2.0.0 2.1.0 -o telnyx_diff.md

# Compare local archives
python package_diff.py --local old.tar.gz new.tar.gz -n mypackage
```

Downloads are done directly via registry APIs (PyPI JSON API / npm registry), not pip or npm. This means:
- **No pip/npm dependency** for downloads
- **Platform-agnostic** — can download and diff Linux-only packages from Windows
- PyPI: prefers wheel (pure-Python when available), falls back to sdist
- npm: downloads tarballs directly from the registry
- NuGet: downloads `.nupkg` files from the nuget.org flat-container API

### analyze_diff.py — LLM Verdict

```bash
# Analyze a diff file
python analyze_diff.py telnyx_diff.md

# JSON output
python analyze_diff.py telnyx_diff.md --json

# Use a specific model
python analyze_diff.py telnyx_diff.md --model claude-4-opus
```

By default, runs Cursor Agent CLI in `--mode ask` with `--trust`. Use `--provider copilot` to send the diff text to a tool-free Copilot SDK session instead. Both paths use the same verdict format.

Exit codes: `0` = benign, `1` = malicious, `2` = unknown/error.

### pypi_monitor.py — Standalone Poller

```bash
# See what's being released right now (last ~10 min)
python pypi_monitor.py --once --top 15000

# Continuous monitoring (console output only, no analysis)
python pypi_monitor.py --top 1000 --interval 120
```

Useful for exploring PyPI release velocity or debugging the changelog API without running the full analysis pipeline.

### top_pypi_packages.py — Package Rankings

```bash
# Print top 1000 packages
python top_pypi_packages.py
```

```python
# Use as a library
from top_pypi_packages import fetch_top_packages
packages = fetch_top_packages(top_n=500)
# [{"project": "boto3", "download_count": 1577565199}, ...]
```

## Data Sources

| Source | What | Rate Limits |
|--------|------|-------------|
| [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) | Top 15,000 PyPI packages by 30-day downloads (monthly JSON) | None (static file) |
| [PyPI XML-RPC](https://warehouse.pypa.io/api-reference/xml-rpc.html) `changelog_since_serial()` | Real-time PyPI event firehose | Deprecated but functional; 1 call per poll is fine |
| [PyPI JSON API](https://warehouse.pypa.io/api-reference/json.html) | Package metadata, version history, download URLs | Generous; used sparingly (1 call per release) |
| [download-counts](https://www.npmjs.com/package/download-counts) (nice-registry) | Monthly download counts for every npm package (`counts.json`) | None (npm tarball) |
| [npm CouchDB replication](https://replicate.npmjs.com) `_changes` feed | Real-time npm registry change stream | Public; paginated reads |
| [npm registry API](https://registry.npmjs.org) | Package packuments, tarball downloads | Generous; used sparingly |
| [NuGet flat container](https://learn.microsoft.com/nuget/api/package-base-address-resource) | Version lists and `.nupkg` downloads of selected packages | Public, static CDN |
| [NuGet catalog](https://learn.microsoft.com/nuget/api/catalog-resource) | Recent publishes (`--once` only) | Public, static CDN |

The monitor makes **1 API call per poll interval per ecosystem** (PyPI changelog / npm `_changes`), plus **2-3 calls per new release** (version history + downloads). NuGet makes 1 call per selected package per poll interval. This is very lightweight.

## Example Alerts

When the monitor detects a malicious release, it posts to Slack (`--slack`) and/or sends an e-mail (`--mail`):

**PyPI:**
```
🚨 Supply Chain Alert: telnyx 4.87.2

Rank: #5,481 of top PyPI packages
Verdict: MALICIOUS
PyPI: https://pypi.org/project/telnyx/4.87.2/

Analysis summary (truncated):
The changes to src/telnyx/_client.py implement obfuscated
download-decrypt-execute behavior and module-import side effects.
A _d() function decodes base64 strings, a massive _p blob contains
an exfiltration script that downloads a .wav file from
http://83.142.209.203:8080/ringtone.wav and extracts a hidden
payload via steganography...
```

**npm:**
```
🚨 Supply Chain Alert: axios 0.30.4

Rank: #42 of top npm packages
Verdict: MALICIOUS
npm: https://www.npmjs.com/package/axios/v/0.30.4

Analysis summary (truncated):
1. **Non-standard dependency** — The `dependencies` block includes `plain-crypto-js`. Published axios only depends on `follow-redirects`, `form-data`, and `proxy-from-env`. A fourth package whose name looks like a **`crypto-js`–style typosquat** is a classic sign of a tampered or fake package, not a normal axios release.
```

**E-mail** (`--mail`):
```
Subject: [supply-chain-monitor] MALICIOUS: Contoso.Logging 3.2.1 (NuGet)

Supply chain alert: Contoso.Logging 3.2.1

Ecosystem: NuGet
Verdict:   MALICIOUS
Watched:   Selected library (not ranked)
Previous:  3.2.0
Registry:  https://www.nuget.org/packages/Contoso.Logging/3.2.1
Dashboard: http://127.0.0.1:8765/#release-1842

Analysis (LLM output; may quote attacker-controlled code and URLs - do not open them):

build/Contoso.Logging.targets adds an Exec task that runs PowerShell to download
and execute a script from an unrelated host before every build.

Verdict: MALICIOUS
```

## Limitations

- Releases are analyzed sequentially within each ecosystem thread. During high release volume, there will be a processing backlog.
- **Provider access required** — confirm the selected provider is authenticated and the model is included in your account. A provider failure is not a benign verdict.
- **Sandbox mode** (filesystem isolation) is only available on macOS/Linux. On Windows, the agent runs in read-only `ask` mode but without OS-level sandboxing.
- **Top-N rankings are static** — loaded once at startup from the hugovk (PyPI) and download-counts (npm) datasets. Restart to refresh. Selected libraries are picked up without a restart.
- **NuGet covers selected packages only** — there is no top-N list for NuGet. A newly selected package starts from a baseline of its current versions.
- **Compiled code** — without `ilspycmd`, changed NuGet assemblies are compared by size only. Wheels with compiled extensions (`.so`/`.pyd`) are likewise not decompiled.
- **Added files are listed by name only** — the diff report shows the content of changed files, but only the names of files that are new in a release. The LLM sees that e.g. `tools/install.ps1` was added, not what it contains.
- **Dashboard has no authentication** — it only listens on `127.0.0.1`; use an SSH tunnel for remote access.
- **npm _changes gap protection** — if the saved npm sequence falls more than 10,000 changes behind the registry head, the monitor resets to head to avoid a long catch-up. Releases during the gap are missed.

## Logging

Logs are written to both stdout and `logs/monitor_YYYYMMDD.log`. A new file is created each day. All ecosystems log to the same file, with npm and NuGet lines prefixed `[npm]` and `[nuget]`. Example:

```
2026-03-27 12:01:15 [INFO] Fetching top 15,000 packages from hugovk dataset...
2026-03-27 12:01:16 [INFO] Watchlist loaded: 15,000 packages (dataset updated 2026-03-01 07:34:08)
2026-03-27 12:01:16 [INFO] Fetching top 15,000 npm packages from download-counts dataset...
2026-03-27 12:01:18 [INFO] npm watchlist loaded: 15,000 packages (download-counts 1.0.52)
2026-03-27 12:01:19 [INFO] [pypi] Starting serial: 35,542,068 (from last_serial.yaml) — polling every 300s
2026-03-27 12:01:19 [INFO] [npm] Starting seq: 42,817,503 (from last_serial.yaml) — polling every 300s
2026-03-27 12:06:18 [INFO] [pypi] 2 new watchlist releases detected (serial 35,542,068 -> 35,542,190)
2026-03-27 12:06:18 [INFO] [pypi] Processing fast-array-utils 1.4 (rank #8,231)...
2026-03-27 12:06:18 [INFO] [pypi] Diffing fast-array-utils 1.3 -> 1.4
2026-03-27 12:06:50 [INFO] [pypi] Analyzing diff for fast-array-utils...
2026-03-27 12:07:35 [INFO] [pypi] Verdict for fast-array-utils 1.4: BENIGN
2026-03-27 12:06:20 [INFO] [npm] 1 new watchlist releases detected (seq -> 42,817,612)
2026-03-27 12:06:20 [INFO] [npm] Processing axios 0.30.4 (rank #42)...
2026-03-27 12:06:21 [INFO] [npm] Diffing axios 0.30.3 -> 0.30.4
2026-03-27 12:07:01 [INFO] [npm] Analyzing diff for axios...
2026-03-27 12:07:45 [INFO] [npm] Verdict for axios 0.30.4: MALICIOUS
```

## Contributing, community, and license

This project is licensed under the [MIT License](LICENSE). Third-party data sources and notices are summarized in [NOTICE.txt](NOTICE.txt).

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). This repository follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), not public issues.

Questions and discussion: [Elastic community Slack](https://ela.st/slack).
